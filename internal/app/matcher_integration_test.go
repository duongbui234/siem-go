//go:build integration

package app_test

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	alertv1 "github.com/duongbui234/siem-go/gen/siem/alert/v1"
	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: tiến trình -target=matcher thật. Luật vào bảng bằng detect.Create như api làm, sự kiện vào events.norm như
// normalizer ghi, tín hiệu đọc từ topic alert.

// realtimeRuleFile là một luật tức thời mã id, khớp lần xoá nhật ký của máy host.
func realtimeRuleFile(id, host string) []byte {
	return []byte(fmt.Sprintf(`id: %s
version: 1
name: Nhật ký bị xoá trên %s
severity: high
mode: record
kind: realtime
entity: [device.hostname]
query: class_uid=1003 device.hostname=%s
`, id, host, host))
}

// Một luật tức thời trong bảng làm matcher ghi tín hiệu cho sự kiện khớp; luật thêm lúc đang chạy có hiệu lực mà
// không phải khởi động lại, qua số phiên bản mà trigger tăng.
func TestMatcher_SignalsFromRuleTable(t *testing.T) {
	t.Parallel()
	db := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, db)
	conn, err := pgx.Connect(t.Context(), db.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	create := func(id, host string) {
		t.Helper()
		if err := pgx.BeginFunc(t.Context(), conn, func(tx pgx.Tx) error {
			_, _, err := detect.Create(t.Context(), tx, realtimeRuleFile(id, host), "test")
			return err
		}); err != nil {
			t.Fatalf("tạo luật %s: %v", id, err)
		}
	}
	create("xoa-nhat-ky", "dc-01")

	prefix := testkit.Name(t, "match") + "-"
	names := kafkax.NewNames(prefix)
	createTopics(t, identity.Profile, names, nil, names.EventsNorm, names.Alert)
	t.Cleanup(func() {
		if _, err := testkit.Admin(t).DeleteGroups(context.Background(), kafkax.Group(prefix, "matcher")); err != nil {
			t.Logf("xoá nhóm đọc: %v", err)
		}
	})
	env := normalizerEnv(t, identity, prefix, testkit.PostgresDSNAs(t, db, "siem_app", testkit.PostgresServicePassword).Reveal())
	logs := &logBuffer{}
	l := newPipeListener()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- app.Run(ctx, []string{"-target=matcher"}, env, logs,
			app.WithListen(func(string) (net.Listener, error) { return l, nil }))
		_ = l.Close()
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run khi tắt = %v, muốn nil\n%s", err, logs.lines())
		}
	})

	producer, err := kafkax.NewProducer(kafkax.Config{Brokers: testkit.KafkaBrokers()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(producer.Close)
	seq := byte(0)
	send := func(host string) {
		t.Helper()
		seq++
		now := timestamppb.Now()
		value, err := proto.Marshal(&eventv1.NormalizedEvent{
			SchemaVersion: 1, EventId: bytes.Repeat([]byte{seq}, 16), SourceId: "win-01", Time: now, ReceivedAt: now,
			ExpiresAt: timestamppb.New(time.Now().AddDate(0, 0, 30)), ClassUid: 1003,
			Columns: &eventv1.Columns{DeviceHostname: host}, RawData: []byte("log cleared"), OcsfJson: []byte("{}"),
			InstallId: identity.ID[:], SourceAuth: ingestv1.SourceAuth_SOURCE_AUTH_TOKEN,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := producer.ProduceSync(t.Context(), &kafkax.Record{Topic: names.EventsNorm, Value: value}); err != nil {
			t.Fatalf("ghi events.norm: %v", err)
		}
	}

	consumer := testkit.Consumer(t, names.Alert)
	var rules []string // mã luật của từng tín hiệu, theo thứ tự đọc
	// poll đọc thêm tín hiệu, nhiều nhất trong wait.
	poll := func(wait time.Duration) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), wait)
		defer cancel()
		for _, r := range consumer.PollFetches(ctx).Records() {
			var sig alertv1.Signal
			if err := proto.Unmarshal(r.Value, &sig); err != nil {
				t.Fatal(err)
			}
			rules = append(rules, sig.GetRuleId())
		}
	}

	send("dc-01")
	for deadline := time.Now().Add(30 * time.Second); len(rules) == 0; poll(time.Second) {
		if time.Now().After(deadline) {
			t.Fatalf("sau 30 giây chưa có tín hiệu\n%s", logs.lines())
		}
	}
	if rules[0] != "xoa-nhat-ky" {
		t.Fatalf("tín hiệu của luật %q", rules[0])
	}

	create("xoa-nhat-ky-2", "dc-02")
	// Bản chụp làm mới mỗi 5 giây: gửi lại tới khi luật mới khớp.
	for deadline := time.Now().Add(30 * time.Second); len(rules) == 1; poll(time.Second) {
		if time.Now().After(deadline) {
			t.Fatalf("sau 30 giây luật mới chưa có hiệu lực\n%s", logs.lines())
		}
		send("dc-02")
	}
	if got := rules[1]; got != "xoa-nhat-ky-2" {
		t.Errorf("tín hiệu thứ hai của luật %q", got)
	}
}
