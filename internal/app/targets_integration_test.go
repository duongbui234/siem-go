//go:build integration

package app_test

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Bảng target thật của Phase 1 khởi động được với -target=all: không trùng tên target hay tên
// metric giữa các target (quy-tac-code mục 10). Cần lab vì api kiểm PostgreSQL và event-sink
// kiểm kho lúc khởi động; kho là một database riêng đã migrate, vì kho không trả lời thì event-sink
// báo chưa sẵn sàng.
//
// Kafka trỏ vào cổng không ai nghe: client chưa kết nối khi tạo, nên mọi target vẫn khởi động, và test không
// đụng topic dùng chung của lab. Chỉ ingest chưa sẵn sàng, vì nó chưa đo được hàng đợi. Đường Kafka có test
// integration riêng.
//
// Cùng tiến trình đó giữ luôn đường của chứng chỉ (LLD 10 mục 3.4): ingest và api ghi ba cổng vào siem.cert_status, và
// jobs chạy việc certs trên đó. Việc dò lùi (ADR-0062) phải chạy được một lượt bằng đúng role của jobs: thiếu một quyền
// đọc hay ghi thì nó không bao giờ có last_ok_at.
func TestRun_RealTargetsStartAndStop(t *testing.T) {
	t.Parallel()
	pki := testkit.NewPKI(t)
	server := pki.Server(t)
	admin := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, admin)
	dsn := testkit.PostgresDSNAs(t, admin, "siem_app", testkit.PostgresServicePassword)
	seedSource(t, admin, web01) // thiếu nguồn thì /readyz chờ "snapshot" mãi
	env := []string{
		"SIEM_INSTALL_ID=" + identity.ID.String(),
		"SIEM_INSTALL_PROFILE=" + string(identity.Profile),
		// Bản cài của bài không có máy cân bằng tải: không chờ 8 giây của kiểu lab mỗi lần tắt (LLD 15c mục 3.5).
		"SIEM_SHUTDOWN_DRAIN_DELAY=0s",
		"SIEM_INSTALL_DESIGN_EPS=5",
		"SIEM_INSTALL_DESIGN_LOG_BYTES=310",
		"SIEM_KAFKA_BROKERS=127.0.0.1:1",
		"SIEM_CLICKHOUSE_ADDR=" + strings.Join(testkit.ClickHouseAddr(), ","),
		"SIEM_CLICKHOUSE_DATABASE=" + chtest.Database(t),
		"SIEM_SINK_CLICKHOUSE_PASSWORD=" + chtest.Password.Reveal(),
		"SIEM_JOBS_CLICKHOUSE_PASSWORD=" + chtest.Password.Reveal(),
		"SIEM_JOBS_LOOKUP_CLICKHOUSE_PASSWORD=" + chtest.Password.Reveal(),
		"SIEM_JOBS_LOOKUP_SOURCE_PASSWORD=" + chtest.Password.Reveal(),
		"SIEM_API_CLICKHOUSE_PASSWORD=" + chtest.Password.Reveal(),
		"SIEM_INGEST_SYSLOG_TLS_ADDR=127.0.0.1:0",
		"SIEM_INGEST_HTTP_ADDR=127.0.0.1:0",
		"SIEM_INGEST_TLS_CERT=" + server.CertFile,
		"SIEM_INGEST_TLS_KEY=" + server.KeyFile,
		"SIEM_INGEST_CLIENT_CA=" + pki.CAFile,
		"SIEM_STATE_DIR=" + t.TempDir(),
		"SIEM_POSTGRES_DSN=" + dsn.Reveal(),
		"SIEM_API_LISTEN_ADDR=127.0.0.1:0",
		"SIEM_API_TLS_CERT=" + server.CertFile,
		"SIEM_API_TLS_KEY=" + server.KeyFile,
		"SIEM_INSTALL_KEY=" + strings.Repeat("1ab0", 16),
		"SIEM_API_POSTGRES_DSN=" + testkit.PostgresDSNAs(t, admin, "siem_api", testkit.PostgresServicePassword).Reveal(),
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	l := newPipeListener()
	done := make(chan error, 1)
	go func() {
		err := app.Run(ctx, []string{"-target=all"}, env, io.Discard,
			app.WithListen(func(string) (net.Listener, error) { return l, nil }))
		if ctx.Err() == nil {
			t.Errorf("Run(-target=all) trả về sớm: %v", err)
		}
		_ = l.Close() // để GET đang chờ cổng quản trị không treo khi Run hỏng lúc khởi động
		done <- err
	}()
	a := newAdmin(t, l)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		code, body := a.get("/readyz")
		if strings.Contains(body, `"waiting":["ingest"]`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("/readyz = %d %q sau 10 s với -target=all, muốn chỉ còn ingest phải chờ", code, body)
		}
	}
	awaitCertificates(t, admin)
	awaitJob(t, admin, detect.RetroJobName)
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run(-target=all) = %v, muốn nil", err)
	}
}

// awaitCertificates chờ tới khi ba cổng đã ghi chứng chỉ của mình và việc certs đã chạy xong một lượt; quá 30 giây thì
// dừng bài. Đọc bằng tài khoản quản trị.
func awaitCertificates(t *testing.T, admin logging.Secret) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), admin.Reveal())
	if err != nil {
		t.Fatalf("nối PostgreSQL: %v", err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		var ports string
		var ran bool
		if err := conn.QueryRow(t.Context(), `SELECT coalesce((SELECT string_agg(port, ' ' ORDER BY port) FROM siem.cert_status), ''),
			EXISTS (SELECT FROM siem.job_state WHERE job = 'certs' AND last_ok_at IS NOT NULL)`).Scan(&ports, &ran); err != nil {
			t.Fatalf("đọc trạng thái chứng chỉ: %v", err)
		}
		if ports == "ingest_http syslog_tls web" && ran {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("sau 30 giây: cổng đã ghi %q, việc certs đã chạy %v", ports, ran)
		}
	}
}

// awaitJob chờ tới khi việc nền name đã chạy xong một lượt không lỗi; quá 30 giây thì dừng bài, kèm lỗi gần nhất của nó.
// Đọc bằng tài khoản quản trị.
func awaitJob(t *testing.T, admin logging.Secret, name string) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), admin.Reveal())
	if err != nil {
		t.Fatalf("nối PostgreSQL: %v", err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		var ran bool
		var lastError string
		if err := conn.QueryRow(t.Context(), `SELECT coalesce(bool_or(last_ok_at IS NOT NULL), false), coalesce(max(last_error), '')
			FROM siem.job_state WHERE job = $1`, name).Scan(&ran, &lastError); err != nil {
			t.Fatalf("đọc trạng thái việc %s: %v", name, err)
		}
		if ran {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("sau 30 giây việc %s chưa chạy xong lượt nào; lỗi gần nhất %q", name, lastError)
		}
	}
}
