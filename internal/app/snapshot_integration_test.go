//go:build integration

package app_test

import (
	"context"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/source"
)

// Bản chụp nguồn trong tiến trình thật (LLD 03 mục 3.4). Phần chính sách có bài riêng ở normalize và
// snapshot; ở đây thử phần nối dây của app.

// seedSource tạo nguồn src cùng một token, bằng tài khoản quản trị, như `siemctl source create` rồi
// `siemctl token create`. Bản chụp chỉ được nhận khi có ít nhất một nguồn và một danh tính. Lớp thời
// hạn khác 0 được khai với 365 ngày, việc người vận hành làm bằng psql.
func seedSource(t *testing.T, admin logging.Secret, src source.Source) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), admin.Reveal())
	if err != nil {
		t.Fatalf("nối PostgreSQL: %v", err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	if _, err := conn.Exec(t.Context(),
		"INSERT INTO siem.storage_classes (class, retention_days) VALUES ($1, 365) ON CONFLICT DO NOTHING", src.StorageClass); err != nil {
		t.Fatalf("khai lớp thời hạn %d: %v", src.StorageClass, err)
	}
	store := source.NewStore(conn, normalize.ParserNames())
	if err := store.CreateSource(t.Context(), src); err != nil {
		t.Fatalf("tạo nguồn %s: %v", src.ID, err)
	}
	if err := store.AddIdentity(t.Context(), source.KindToken, source.Sum([]byte(source.NewToken())), src.ID); err != nil {
		t.Fatalf("tạo token của %s: %v", src.ID, err)
	}
}

// web01 là nguồn mà các bài -target=all dùng.
var web01 = source.Source{ID: "web-01", Parser: "sshd", Timezone: "UTC"}

// firstEvent đọc sự kiện đầu tiên của topic events.norm.
func firstEvent(t *testing.T, topic string) *eventv1.NormalizedEvent {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	fetches := testkit.Consumer(t, topic).PollFetches(ctx)
	if err := fetches.Err(); err != nil {
		t.Fatalf("đọc %s: %v", topic, err)
	}
	var ev eventv1.NormalizedEvent
	if err := proto.Unmarshal(fetches.Records()[0].Value, &ev); err != nil {
		t.Fatalf("%s không phải NormalizedEvent: %v", topic, err)
	}
	return &ev
}

// PostgreSQL chết lúc khởi động và bảng còn trống: normalizer chờ, không thoát, không đọc; /readyz nói
// đang chờ "snapshot" chứ không phải target nào. PostgreSQL sống lại và có nguồn thì log đang nằm trong
// Kafka được xử lý. Khởi động lại khi PostgreSQL chết thì đọc bản chụp trong state_dir và chạy ngay.
func TestReadyz_NormalizerWaitsForSources(t *testing.T) {
	t.Parallel()
	db := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, db)
	dsn, postgres := behind(t, testkit.PostgresDSNAs(t, db, "siem_app", testkit.PostgresServicePassword).Reveal())
	postgres.Cut()
	prefix := testkit.Name(t, "snap") + "-"
	names := kafkax.NewNames(prefix)
	createTopics(t, identity.Profile, names, nil, names.IngestRaw, names.EventsNorm, names.IngestRawDLQ)
	t.Cleanup(func() {
		if _, err := testkit.Admin(t).DeleteGroups(context.Background(), kafkax.Group(prefix, "normalizer")); err != nil {
			t.Logf("xoá nhóm đọc: %v", err)
		}
	})
	env := []string{
		"SIEM_INSTALL_ID=" + identity.ID.String(),
		"SIEM_INSTALL_PROFILE=" + string(identity.Profile),
		"SIEM_INSTALL_DESIGN_EPS=5",
		"SIEM_INSTALL_DESIGN_LOG_BYTES=310",
		"SIEM_KAFKA_BROKERS=" + strings.Join(testkit.KafkaBrokers(), ","),
		"SIEM_KAFKA_TOPIC_PREFIX=" + prefix,
		"SIEM_STATE_DIR=" + t.TempDir(),
		"SIEM_POSTGRES_DSN=" + dsn,
	}

	// Một bản ghi của web-09 nằm sẵn trong ingest.raw, đúng dạng cửa nhận ghi.
	eventID := ids.SyslogEventID(identity.ID, "web-09", "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b", 0)
	value, err := proto.Marshal(&ingestv1.RawRecord{
		EnvelopeVersion: 1, EventId: eventID[:], SourceId: "web-09", Channel: ingestv1.Channel_CHANNEL_SYSLOG_TLS,
		ReceivedAt: timestamppb.Now(), InstallId: identity.ID[:], SourceAuth: ingestv1.SourceAuth_SOURCE_AUTH_MTLS,
		Payload: []byte("<86>Nov 25 09:15:12 web-09 sshd[1]: Failed password for root from 45.9.1.2 port 1 ssh2"),
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err := kafkax.NewProducer(kafkax.Config{Brokers: testkit.KafkaBrokers()})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.ProduceSync(t.Context(), &kgo.Record{Topic: names.IngestRaw, Value: value}); err != nil {
		t.Fatalf("ghi ingest.raw: %v", err)
	}

	start := func() (*admin, *logBuffer, func()) {
		ctx, cancel := context.WithCancel(t.Context())
		logs := &logBuffer{}
		l := newPipeListener()
		done := make(chan error, 1)
		go func() {
			done <- app.Run(ctx, []string{"-target=normalizer"}, env, logs,
				app.WithListen(func(string) (net.Listener, error) { return l, nil }))
			_ = l.Close()
		}()
		stop := func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("Run khi tắt = %v, muốn nil", err)
			}
		}
		return newAdmin(t, l), logs, stop
	}
	waiting := func(a *admin) bool {
		code, body := a.get("/readyz")
		return code == http.StatusServiceUnavailable && strings.Contains(body, `"waiting":["snapshot"]`)
	}

	adm, logs, stop := start()
	waitUntil(t, `/readyz 503 chờ "snapshot" khi PostgreSQL chết`, func() bool { return waiting(adm) })
	waitUntil(t, "log nói không đọc được PostgreSQL", func() bool {
		return logValue(logs, "cannot refresh snapshot", "error") != ""
	})
	if n := endOffsets(t, names.EventsNorm); n != 0 {
		t.Fatalf("events.norm có %d bản ghi khi chưa có bản chụp", n)
	}

	postgres.Restore()
	waitUntil(t, "log nói chưa có nguồn nào", func() bool {
		return logValue(logs, "snapshot rejected, nothing to serve yet", "reason") == "empty"
	})
	if !waiting(adm) || endOffsets(t, names.EventsNorm) != 0 {
		t.Fatal("bảng trống mà normalizer đã sẵn sàng hay đã đọc")
	}

	// Lớp 2 và múi giờ +07: cả hai phải đi từ PostgreSQL qua bản chụp tới sự kiện.
	seedSource(t, db, source.Source{ID: "web-09", Parser: "sshd", Timezone: "Asia/Ho_Chi_Minh", StorageClass: 2})
	waitUntil(t, "/readyz 200 khi đã có nguồn", func() bool {
		code, _ := adm.get("/readyz")
		return code == http.StatusOK
	})
	waitUntil(t, "bản ghi đang chờ được chuẩn hoá", func() bool { return endOffsets(t, names.EventsNorm) == 1 })
	ev := firstEvent(t, names.EventsNorm)
	// "Nov 25 09:15:12" không ghi múi giờ: đọc theo +07 của nguồn.
	if got := ev.GetTime().AsTime().UTC().Format("01-02T15:04:05Z"); ev.GetClassUid() != 3002 || got != "11-25T02:15:12Z" {
		t.Errorf("class_uid, time = %d, %s; muốn 3002 lúc 02:15:12 UTC", ev.GetClassUid(), got)
	}
	y, m, d := ev.GetReceivedAt().AsTime().UTC().Date()
	if want := time.Date(y, m, d+366, 0, 0, 0, 0, time.UTC); ev.GetStorageClass() != 2 || !ev.GetExpiresAt().AsTime().Equal(want) {
		t.Errorf("storage_class, expires_at = %d, %s; muốn lớp 2 giữ 365 ngày (%s)", ev.GetStorageClass(), ev.GetExpiresAt().AsTime(), want)
	}
	if _, body := adm.get("/metrics"); !strings.Contains(body, "siem_normalizer_unknown_source_total 0") {
		t.Errorf("web-09 bị coi là nguồn lạ:\n%s", grep(body, "siem_normalizer_unknown_source_total"))
	}
	stop()

	postgres.Cut()
	adm, _, stop = start()
	defer stop()
	begin := time.Now()
	waitUntil(t, "/readyz 200 từ bản chụp trên đĩa khi PostgreSQL chết", func() bool {
		code, _ := adm.get("/readyz")
		return code == http.StatusOK
	})
	t.Logf("sẵn sàng lại sau %s", time.Since(begin))
}
