//go:build integration

package app_test

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/duongbui234/siem-go/content"
	alertv1 "github.com/duongbui234/siem-go/gen/siem/alert/v1"
	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/lookup"
	"github.com/duongbui234/siem-go/internal/lookup/lookuptest"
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

// runningMatcher là một tiến trình -target=matcher thật cùng những gì bài test đưa vào và đọc ra.
type runningMatcher struct {
	conn *pgx.Conn         // PostgreSQL bằng tài khoản quản trị, để thêm luật và nạp bảng như api và siemctl
	send func(host string) // ghi một sự kiện xoá nhật ký của host vào events.norm
	// sendFrom ghi một sự kiện đăng nhập đến từ địa chỉ ip vào events.norm.
	sendFrom func(ip string)
	signals  []*alertv1.Signal // mọi tín hiệu đã đọc, theo thứ tự
	poll     func(wait time.Duration)
	logs     *logBuffer
}

// recordKind trả loại của một bản ghi trong topic alert, đọc từ header như bộ đọc của jobs; rỗng khi thiếu header.
func recordKind(r *kafkax.Record) string {
	for _, h := range r.Headers {
		if h.Key == contract.AlertKindHeader {
			return string(h.Value)
		}
	}
	return ""
}

// waitFor đọc tín hiệu tới khi done trả true, gọi again (nil được) giữa hai lần đọc. Hỏng bài sau 30 giây, kèm what.
func (m *runningMatcher) waitFor(t *testing.T, what string, done func() bool, again func()) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !done(); m.poll(time.Second) {
		if time.Now().After(deadline) {
			t.Fatalf("sau 30 giây %s\n%s", what, m.logs.lines())
		}
		if again != nil {
			again()
		}
	}
}

// create thêm luật từ tệp như api làm.
func (m *runningMatcher) create(t *testing.T, file []byte) {
	t.Helper()
	if err := pgx.BeginFunc(t.Context(), m.conn, func(tx pgx.Tx) error {
		_, _, err := detect.Create(t.Context(), tx, file, "test")
		return err
	}); err != nil {
		t.Fatalf("tạo luật: %v", err)
	}
}

// startMatcher dựng một bản cài trống, chạy prepare (nil được) trước khi matcher khởi động, rồi chạy matcher thật trên
// topic riêng của bài. Matcher tắt và nhóm đọc bị xoá lúc bài xong.
func startMatcher(t *testing.T, prepare func(m *runningMatcher)) *runningMatcher {
	t.Helper()
	db := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, db)
	conn, err := pgx.Connect(t.Context(), db.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	m := &runningMatcher{conn: conn, logs: &logBuffer{}}
	if prepare != nil {
		prepare(m)
	}

	prefix := testkit.Name(t, "match") + "-"
	names := kafkax.NewNames(prefix)
	createTopics(t, identity.Profile, names, nil, names.EventsNorm, names.Alert)
	t.Cleanup(func() {
		if _, err := testkit.Admin(t).DeleteGroups(context.Background(), kafkax.Group(prefix, "matcher")); err != nil {
			t.Logf("xoá nhóm đọc: %v", err)
		}
	})
	env := normalizerEnv(t, identity, prefix, testkit.PostgresDSNAs(t, db, "siem_app", testkit.PostgresServicePassword).Reveal())
	l := newPipeListener()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- app.Run(ctx, []string{"-target=matcher"}, env, m.logs,
			app.WithListen(func(string) (net.Listener, error) { return l, nil }))
		_ = l.Close()
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run khi tắt = %v, muốn nil\n%s", err, m.logs.lines())
		}
	})

	producer, err := kafkax.NewProducer(kafkax.Config{Brokers: testkit.KafkaBrokers()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(producer.Close)
	seq := byte(0)
	// emit ghi một sự kiện lớp class mang các cột cols.
	emit := func(class uint32, cols *eventv1.Columns) {
		t.Helper()
		seq++
		now := timestamppb.Now()
		value, err := proto.Marshal(&eventv1.NormalizedEvent{
			SchemaVersion: 1, EventId: bytes.Repeat([]byte{seq}, 16), SourceId: "win-01", Time: now, ReceivedAt: now,
			ExpiresAt: timestamppb.New(time.Now().AddDate(0, 0, 30)), ClassUid: class,
			Columns: cols, RawData: []byte("log line"), OcsfJson: []byte("{}"),
			InstallId: identity.ID[:], SourceAuth: ingestv1.SourceAuth_SOURCE_AUTH_TOKEN,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := producer.ProduceSync(t.Context(), &kafkax.Record{Topic: names.EventsNorm, Value: value}); err != nil {
			t.Fatalf("ghi events.norm: %v", err)
		}
	}
	m.send = func(host string) { t.Helper(); emit(1003, &eventv1.Columns{DeviceHostname: host}) }
	m.sendFrom = func(ip string) {
		t.Helper()
		address := netip.MustParseAddr(ip).As16()
		emit(3002, &eventv1.Columns{SrcIp: address[:]})
	}

	consumer := testkit.Consumer(t, names.Alert)
	m.poll = func(wait time.Duration) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), wait)
		defer cancel()
		for _, r := range consumer.PollFetches(ctx).Records() {
			// Topic alert còn mang bản tin sức khoẻ của luật: máy đang nặng tải thì bộ ngắt có thể báo giữa bài. Đọc nó như một
			// tín hiệu là đỏ oan với lỗi giải mã.
			if kind := recordKind(r); kind != contract.AlertKindSignal {
				t.Logf("bỏ qua một bản ghi %q của topic alert, luật %s", kind, r.Key)
				continue
			}
			sig := &alertv1.Signal{}
			if err := proto.Unmarshal(r.Value, sig); err != nil {
				t.Fatal(err)
			}
			m.signals = append(m.signals, sig)
		}
	}
	return m
}

// Một luật tức thời trong bảng làm matcher ghi tín hiệu cho sự kiện khớp; luật thêm lúc đang chạy có hiệu lực mà
// không phải khởi động lại, qua số phiên bản mà trigger tăng.
func TestMatcher_SignalsFromRuleTable(t *testing.T) {
	t.Parallel()
	m := startMatcher(t, func(m *runningMatcher) { m.create(t, realtimeRuleFile("xoa-nhat-ky", "dc-01")) })

	m.send("dc-01")
	m.waitFor(t, "chưa có tín hiệu", func() bool { return len(m.signals) > 0 }, nil)
	if got := m.signals[0].GetRuleId(); got != "xoa-nhat-ky" {
		t.Fatalf("tín hiệu của luật %q", got)
	}

	m.create(t, realtimeRuleFile("xoa-nhat-ky-2", "dc-02"))
	// Bản chụp làm mới mỗi 5 giây: gửi lại tới khi luật mới khớp.
	m.waitFor(t, "luật mới chưa có hiệu lực", func() bool { return len(m.signals) > 1 }, func() { m.send("dc-02") })
	if got := m.signals[1].GetRuleId(); got != "xoa-nhat-ky-2" {
		t.Errorf("tín hiệu thứ hai của luật %q", got)
	}
}

// Luật tức thời tra bảng chỉ khớp máy có trong bảng, tín hiệu ghi số bản đã tra, và bảng nạp lại lúc đang chạy có hiệu
// lực mà không phải khởi động lại: máy vừa bỏ khỏi bảng không còn khớp, máy vừa thêm thì khớp.
func TestMatcher_LookupRule_INV08(t *testing.T) {
	t.Parallel()
	var publish func(rows string)
	m := startMatcher(t, func(m *runningMatcher) {
		store := lookup.NewStore(m.conn, nil)
		publish = func(rows string) {
			t.Helper()
			table, err := lookup.ReadCSV(strings.NewReader("may,ghi_chu\n"+rows), "may_quan_trong", lookup.KindDomain)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.Publish(t.Context(), table); err != nil {
				t.Fatalf("nạp bảng: %v", err)
			}
			// Bài không chạy jobs: đưa bản lên "ready" như jobs sẽ làm, rồi matcher mới thấy nó.
			lookuptest.Promote(t, m.conn)
		}
		publish("dc-01,miền\n")
		m.create(t, []byte(`id: may-quan-trong
version: 1
name: Nhật ký bị xoá trên máy quan trọng
severity: critical
mode: record
kind: realtime
entity: [device.hostname]
query: class_uid=1003 | lookup may_quan_trong device.hostname as quan | where quan.ghi_chu=*
`))
	})
	uses := func(sig *alertv1.Signal) string {
		var out []string
		for _, u := range sig.GetLookups() {
			out = append(out, fmt.Sprintf("%s@%d", u.GetTable(), u.GetVersion()))
		}
		return strings.Join(out, ",")
	}

	// dc-02 gửi trước: nó không có trong bảng, nên tín hiệu đầu tiên đọc được phải của dc-01.
	m.send("dc-02")
	m.send("dc-01")
	m.waitFor(t, "chưa có tín hiệu", func() bool { return len(m.signals) > 0 }, nil)
	first := m.signals[0]
	if !bytes.Contains(first.GetEvent(), []byte("dc-01")) || uses(first) != "may_quan_trong@1" {
		t.Fatalf("tín hiệu đầu: bảng %q, sự kiện có dc-01 = %v", uses(first), bytes.Contains(first.GetEvent(), []byte("dc-01")))
	}

	publish("dc-02,miền mới\n")
	m.waitFor(t, "bản bảng mới chưa có hiệu lực", func() bool {
		return slices.ContainsFunc(m.signals, func(s *alertv1.Signal) bool { return uses(s) == "may_quan_trong@2" })
	}, func() { m.send("dc-02") })
	old := len(m.signals)
	m.send("dc-01")
	m.send("dc-02")
	m.waitFor(t, "chưa có tín hiệu sau khi đổi bảng", func() bool { return len(m.signals) > old }, nil)
	for _, s := range m.signals {
		if uses(s) == "may_quan_trong@2" && !bytes.Contains(s.GetEvent(), []byte("dc-02")) {
			t.Errorf("bản 2 của bảng không có dc-01 mà vẫn khớp nó")
		}
	}
}

// TestFeed_AlertKeepsRow: tín hiệu của luật tra bảng danh sách tải chép khoá, nguồn và ngày thêm của dòng đã khớp. Danh
// sách đổi rồi thì tín hiệu đã ra vẫn mang giá trị cũ, chỉ tín hiệu mới mang giá trị mới. Luật dùng ở đây là tệp đi kèm.
func TestFeed_AlertKeepsRow(t *testing.T) {
	t.Parallel()
	var publish func(row string)
	m := startMatcher(t, func(m *runningMatcher) {
		shipped, err := lookup.Shipped(content.Lookups)
		if err != nil {
			t.Fatal(err)
		}
		store := lookup.NewStore(m.conn, shipped)
		publish = func(row string) {
			t.Helper()
			table, err := lookup.ReadCSV(strings.NewReader("dia_chi,nguon,ngay_them\n"+row+"\n"), "ip_xau", lookup.KindIP)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.Publish(t.Context(), table); err != nil {
				t.Fatalf("nạp bảng: %v", err)
			}
			lookuptest.Promote(t, m.conn)
		}
		publish("45.9.1.0/24,spamhaus_drop,2026-12-01")
		rule, err := content.Rules.ReadFile("rules/ket-noi-ip-xau.yaml")
		if err != nil {
			t.Fatal(err)
		}
		m.create(t, rule)
	})
	hits := func(sig *alertv1.Signal) string {
		var out []string
		for _, h := range sig.GetFeedHits() {
			out = append(out, h.GetTable()+" "+h.GetKey()+" "+h.GetSources()+" "+h.GetAdded())
		}
		return strings.Join(out, ";")
	}
	const old, renewed = "ip_xau 45.9.1.0/24 spamhaus_drop 2026-12-01", "ip_xau 45.9.1.0/24 spamhaus_dropv6 2026-12-05"

	m.sendFrom("10.0.1.5") // ngoài danh sách: không ra tín hiệu
	m.sendFrom("45.9.1.2")
	m.waitFor(t, "chưa có tín hiệu", func() bool { return len(m.signals) > 0 }, nil)
	if got := hits(m.signals[0]); got != old {
		t.Fatalf("tín hiệu đầu mang %q, muốn %q", got, old)
	}

	publish("45.9.1.0/24,spamhaus_dropv6,2026-12-05")
	m.waitFor(t, "bản bảng mới chưa có hiệu lực", func() bool {
		return slices.ContainsFunc(m.signals, func(s *alertv1.Signal) bool { return hits(s) == renewed })
	}, func() { m.sendFrom("45.9.1.2") })
	if got := hits(m.signals[0]); got != old {
		t.Errorf("tín hiệu cũ đã đổi: %q", got)
	}
}
