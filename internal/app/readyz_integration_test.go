//go:build integration

package app_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// apiKey là khoá API của REST trong các bài ở tệp này, đúng dạng khoá thật nhưng không ngẫu nhiên; seedKey ghi nó.
var apiKey = "sgk_" + strings.Repeat("A", 43)

// seedKey ghi người "truc-1" và khoá apiKey của họ bằng tài khoản quản trị, như `siemctl user create` rồi
// `siemctl apikey create`, nhưng với khoá biết trước.
func seedKey(t *testing.T, admin logging.Secret) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), admin.Reveal())
	if err != nil {
		t.Fatalf("nối PostgreSQL: %v", err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{sql: `INSERT INTO siem.users (user_id, login, role_id, password_hash)
			VALUES (gen_random_uuid(), 'truc-1', 'analyst', '$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$a2V5')`},
		{sql: `INSERT INTO siem.api_keys (key_id, token_sha256, name, owner_id, permissions, expires_at)
			SELECT gen_random_uuid(), sha256(convert_to($1, 'UTF8')), 'script-1', user_id, '{alerts.read}', now() + interval '1 day'
			FROM siem.users WHERE login = 'truc-1'`, args: []any{apiKey}},
	} {
		if _, err := conn.Exec(t.Context(), statement.sql, statement.args...); err != nil {
			t.Fatalf("ghi khoá: %v", err)
		}
	}
}

// allTargets là cấu hình một tiến trình -target=all: nguồn web-01 gửi qua syslog TLS, cổng nghe
// đều do hệ điều hành chọn.
type allTargets struct {
	env []string
	pki *testkit.PKI
	web testkit.Pair
}

// newAllTargets soạn chứng chỉ và phần cấu hình chung; extra là phần riêng của bài (bản cài, topic,
// kho). Nguồn web-01 và chứng chỉ của nó thì bài tự ghi vào PostgreSQL (seedSource, seedCert).
func newAllTargets(t *testing.T, extra ...string) allTargets {
	t.Helper()
	a := allTargets{pki: testkit.NewPKI(t)}
	server := a.pki.Server(t)
	a.web = a.pki.Client(t, "web-01", time.Now().Add(24*time.Hour))
	a.env = append([]string{
		"SIEM_INSTALL_DESIGN_EPS=5",
		"SIEM_INSTALL_DESIGN_LOG_BYTES=310",
		// Bản cài của bài không có máy cân bằng tải: không chờ 8 giây của kiểu lab mỗi lần tắt (LLD 15c mục 3.5).
		"SIEM_SHUTDOWN_DRAIN_DELAY=0s",
		"SIEM_KAFKA_BROKERS=" + strings.Join(testkit.KafkaBrokers(), ","),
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
		"SIEM_INGEST_CLIENT_CA=" + a.pki.CAFile,
		"SIEM_STATE_DIR=" + t.TempDir(),
		"SIEM_API_LISTEN_ADDR=127.0.0.1:0",
		"SIEM_INSTALL_KEY=" + strings.Repeat("1ab0", 16),
	}, extra...)
	return a
}

// database trả tên database ClickHouse riêng của bài.
func (a allTargets) database() string {
	for _, kv := range a.env {
		if name, ok := strings.CutPrefix(kv, "SIEM_CLICKHOUSE_DATABASE="); ok {
			return name
		}
	}
	return ""
}

// run chạy app.Run với -target=all trong một goroutine. Trả cổng quản trị, log, và stop: tắt tiến
// trình rồi trả lỗi của Run. Bài hỏng giữa chừng thì Cleanup tắt.
func (a allTargets) run(t *testing.T, opts ...app.Option) (adm *admin, logs *logBuffer, stop func() error) {
	t.Helper()
	logs = &logBuffer{}
	l := newPipeListener()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	var runErr error
	go func() {
		defer close(done)
		runErr = app.Run(ctx, []string{"-target=all"}, a.env, logs,
			append(opts, app.WithListen(func(string) (net.Listener, error) { return l, nil }))...)
		_ = l.Close()
	}()
	stop = func() error {
		cancel()
		<-done
		return runErr
	}
	t.Cleanup(func() { _ = stop() })
	return newAdmin(t, l), logs, stop
}

// behind trả DSN trỏ qua proxy thay vì thẳng tới PostgreSQL.
func behind(t *testing.T, dsn string) (proxied string, proxy *testkit.Proxy) {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("DSN không phải URL: %v", err)
	}
	proxy = testkit.NewProxy(t, u.Host)
	u.Host = proxy.Addr()
	return u.String(), proxy
}

// apiDSN đổi dsn (tới PostgreSQL, có thể qua proxy) sang đăng nhập bằng siem_api, giữ nguyên máy và
// database: target api có role riêng nên cần DSN riêng (ADR-0046).
func apiDSN(t *testing.T, dsn string) string {
	t.Helper()
	return testkit.PostgresDSNAs(t, logging.Secret(dsn), "siem_api", testkit.PostgresServicePassword).Reveal()
}

// listAlerts gọi GET /v1/alerts và trả mã.
func listAlerts(t *testing.T, addr string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+"/v1/alerts", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /v1/alerts: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// PostgreSQL chết lúc khởi động: tiến trình không thoát, nói postgres "down", REST cảnh báo trả 503.
// Máy này chưa có bản chụp nguồn, parser hay luật nào trên đĩa, nên /readyz 503 chờ "parsers", "rules" và "snapshot", và cửa syslog đóng kết
// nối với lý do "unsure" thay vì nhận bừa (LLD 03 mục 6). PostgreSQL sống lại thì api tự kiểm
// kho rồi phục vụ, bản chụp đọc được và log được nhận, không cần khởi động lại (LLD 02 mục 3.11).
func TestReadyz_PostgresDownAtStart(t *testing.T) {
	t.Parallel()
	db := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, db)
	seedSource(t, db, web01)
	seedKey(t, db)
	dsn, postgres := behind(t, testkit.PostgresDSNAs(t, db, "siem_app", testkit.PostgresServicePassword).Reveal())
	postgres.Cut()
	names := kafkax.NewNames(testkit.Name(t, "pgdown") + "-")
	createTopics(t, identity.Profile, names, nil,
		names.IngestRaw, names.EventsNorm, names.Alert, names.IngestRawDLQ, names.EventsNormDLQ)
	a := newAllTargets(t,
		"SIEM_INSTALL_ID="+identity.ID.String(),
		"SIEM_INSTALL_PROFILE="+string(identity.Profile),
		"SIEM_KAFKA_TOPIC_PREFIX="+strings.TrimSuffix(names.IngestRaw, "ingest.raw"),
		"SIEM_CLICKHOUSE_ADDR="+strings.Join(testkit.ClickHouseAddr(), ","),
		"SIEM_POSTGRES_DSN="+dsn,
		"SIEM_API_POSTGRES_DSN="+apiDSN(t, dsn))
	seedCert(t, db, "web-01", a.web)
	adm, logs, stop := a.run(t)

	waitUntil(t, `/readyz 503 chờ ba bản chụp với postgres "down"`, func() bool {
		code, body := adm.get("/readyz")
		return code == http.StatusServiceUnavailable && strings.Contains(body, `"waiting":["parsers","rules","snapshot"]`) &&
			strings.Contains(body, `"postgres":"down"`)
	})
	if _, body := adm.get("/metrics"); !strings.Contains(body, `siem_dependency_up{dependency="postgres",target="api"} 0`) {
		t.Errorf("số đo phụ thuộc:\n%s", grep(body, "siem_dependency_up"))
	}
	api := logValue(logs, "api listening", "addr")
	if code := listAlerts(t, api); code != http.StatusServiceUnavailable {
		t.Errorf("GET /v1/alerts khi PostgreSQL chưa kiểm = %d, muốn 503", code)
	}
	syslog := logValue(logs, "syslog tls listening", "addr")
	wantClosed(t, dialSyslog(t, syslog, a.pki, a.web))
	if _, body := adm.get("/metrics"); !strings.Contains(body, `siem_ingest_auth_rejected_total{door="syslog",reason="unsure"} 1`) {
		t.Errorf("số đo từ chối:\n%s", grep(body, "siem_ingest_auth_rejected_total"))
	}

	postgres.Restore()
	waitUntil(t, `/readyz 200 và postgres "up" trở lại`, func() bool {
		code, body := adm.get("/readyz")
		return code == http.StatusOK && strings.Contains(body, `"postgres":"up"`)
	})
	if code := listAlerts(t, api); code != http.StatusOK {
		t.Errorf("GET /v1/alerts sau khi PostgreSQL sống lại = %d, muốn 200", code)
	}
	conn := dialSyslog(t, syslog, a.pki, a.web)
	for i := range 3 {
		sendLine(t, conn, i)
	}
	waitUntil(t, "3 bản ghi vào ingest.raw", func() bool { return endOffsets(t, names.IngestRaw) == 3 })
	if err := stop(); err != nil {
		t.Errorf("Run khi tắt = %v, muốn nil", err)
	}
}

// Kafka, ClickHouse và PostgreSQL cùng treo (kết nối mở, không byte nào đi): cổng quản trị vẫn trả
// lời ngay (/readyz 503 vì chưa đọc được bản chụp nguồn), vì nó không hỏi hệ nào. Hỏi mỗi đường vài lần và lấy lần nhanh nhất, để máy CI khựng một
// nhịp không làm đỏ; một lời gọi ra ngoài thì lần nào cũng chậm vài giây.
func TestHealthz_NeverAsksDependencies(t *testing.T) {
	t.Parallel()
	kafka := testkit.NewDialer(t)
	kafka.Stall()
	clickhouse := testkit.NewProxy(t, testkit.ClickHouseAddr()[0])
	clickhouse.Stall()
	dsn, postgres := behind(t, testkit.MigratedPostgres(t).Reveal())
	postgres.Stall()
	a := newAllTargets(t,
		"SIEM_INSTALL_ID=6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e11",
		"SIEM_INSTALL_PROFILE=lab",
		"SIEM_KAFKA_TOPIC_PREFIX="+testkit.Name(t, "hung")+"-",
		"SIEM_CLICKHOUSE_ADDR="+clickhouse.Addr(),
		"SIEM_POSTGRES_DSN="+dsn,
		"SIEM_API_POSTGRES_DSN="+apiDSN(t, dsn))
	adm, _, _ := a.run(t, app.WithKafkaDial(kafka.Dial))
	// Chạy trước khi tắt tiến trình (Cleanup gọi ngược): cắt để lời gọi đang treo trả về ngay.
	t.Cleanup(func() { kafka.Cut(); clickhouse.Cut(); postgres.Cut() })
	// Mọi target đã chạy khi chỉ còn bốn thứ phải chờ: ba bản chụp, và lần đo hàng đợi đầu tiên của ingest.
	waitUntil(t, `/readyz chỉ còn chờ "ingest" và ba bản chụp khi mọi hệ treo`, func() bool {
		_, body := adm.get("/readyz")
		return strings.Contains(body, `"waiting":["ingest","parsers","rules","snapshot"]`)
	})
	time.Sleep(time.Second) // để các target thật sự đang kẹt trong lời gọi của chúng

	for _, path := range []string{"/healthz", "/readyz"} {
		fastest := time.Hour
		for range 5 {
			start := time.Now()
			code, _ := adm.get(path)
			fastest = min(fastest, time.Since(start))
			want := http.StatusOK
			if path == "/readyz" {
				want = http.StatusServiceUnavailable
			}
			if code != want {
				t.Errorf("%s = %d khi mọi hệ treo, muốn %d", path, code, want)
			}
		}
		if fastest >= 50*time.Millisecond {
			t.Errorf("%s mất ít nhất %v, muốn dưới 50 ms", path, fastest)
		}
	}
}
