//go:build integration

package app_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// apiToken là token tĩnh của REST cảnh báo trong các bài ở tệp này.
const apiToken = "integration-only-token-0123456789ab"

// allTargets là cấu hình một tiến trình -target=all: nguồn web-01 gửi qua syslog TLS, cổng nghe
// đều do hệ điều hành chọn.
type allTargets struct {
	env []string
	pki *testkit.PKI
	web testkit.Pair
}

// newAllTargets soạn Registry, chứng chỉ và phần cấu hình chung; extra là phần riêng của bài
// (bản cài, topic, kho).
func newAllTargets(t *testing.T, extra ...string) allTargets {
	t.Helper()
	a := allTargets{pki: testkit.NewPKI(t)}
	server := a.pki.Server(t)
	a.web = a.pki.Client(t, "web-01", time.Now().Add(24*time.Hour))
	registry := filepath.Join(t.TempDir(), "registry.yaml")
	sources := "storage_classes:\n  - {storage_class: 0, name: thuong, retention_days: 30}\nsources:\n" +
		"  - {source_id: web-01, kind: linux-syslog, allowed_channels: [syslog_tls], parser: sshd, storage_class: 0, cert_fingerprint_sha256: " +
		strconv.Quote(a.web.Fingerprint) + "}\n"
	if err := os.WriteFile(registry, []byte(sources), 0o600); err != nil {
		t.Fatal(err)
	}
	a.env = append([]string{
		"SIEM_INSTALL_DESIGN_EPS=5",
		"SIEM_INSTALL_DESIGN_LOG_BYTES=310",
		"SIEM_KAFKA_BROKERS=" + strings.Join(testkit.KafkaBrokers(), ","),
		"SIEM_CLICKHOUSE_DATABASE=" + chtest.Database(t),
		"SIEM_SINK_CLICKHOUSE_PASSWORD=" + chtest.Password.Reveal(),
		"SIEM_INGEST_SYSLOG_TLS_ADDR=127.0.0.1:0",
		"SIEM_INGEST_TLS_CERT=" + server.CertFile,
		"SIEM_INGEST_TLS_KEY=" + server.KeyFile,
		"SIEM_INGEST_CLIENT_CA=" + a.pki.CAFile,
		"SIEM_INGEST_REGISTRY_FILE=" + registry,
		"SIEM_STATE_DIR=" + t.TempDir(),
		"SIEM_ALERTCASE_LISTEN_ADDR=127.0.0.1:0",
		"SIEM_ALERTCASE_API_TOKEN=" + apiToken,
	}, extra...)
	return a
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

// listAlerts gọi GET /v1/alerts và trả mã.
func listAlerts(t *testing.T, addr string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+"/v1/alerts", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+apiToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /v1/alerts: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// PostgreSQL chết lúc khởi động: tiến trình không thoát, nói postgres "down", cửa nhận vẫn nhận log,
// REST cảnh báo trả 503. /readyz 503 chờ "snapshot" vì máy này chưa có bản chụp nguồn nào trên đĩa
// (LLD 03 mục 6). PostgreSQL sống lại thì alert-case tự kiểm kho rồi phục vụ, và bản chụp đọc được,
// không cần khởi động lại (LLD 02 mục 3.11).
func TestReadyz_PostgresDownAtStart(t *testing.T) {
	t.Parallel()
	db := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, db)
	seedSource(t, db, web01)
	dsn, postgres := behind(t, testkit.PostgresDSNAs(t, db, "siem_app", testkit.PostgresServicePassword).Reveal())
	postgres.Cut()
	names := kafkax.NewNames(testkit.Name(t, "pgdown") + "-")
	createTopics(t, identity.Profile, names, nil,
		names.IngestRaw, names.EventsNorm, names.IngestRawDLQ, names.EventsNormDLQ, names.Alert)
	a := newAllTargets(t,
		"SIEM_INSTALL_ID="+identity.ID.String(),
		"SIEM_INSTALL_PROFILE="+string(identity.Profile),
		"SIEM_KAFKA_TOPIC_PREFIX="+strings.TrimSuffix(names.IngestRaw, "ingest.raw"),
		"SIEM_CLICKHOUSE_ADDR="+strings.Join(testkit.ClickHouseAddr(), ","),
		"SIEM_POSTGRES_DSN="+dsn,
		"SIEM_ALERTCASE_POSTGRES_DSN="+dsn)
	adm, logs, stop := a.run(t)

	waitUntil(t, `/readyz 503 chờ "snapshot" với postgres "down"`, func() bool {
		code, body := adm.get("/readyz")
		return code == http.StatusServiceUnavailable && strings.Contains(body, `"waiting":["snapshot"]`) &&
			strings.Contains(body, `"postgres":"down"`)
	})
	if _, body := adm.get("/metrics"); !strings.Contains(body, `siem_dependency_up{dependency="postgres",target="alert-case"} 0`) {
		t.Errorf("số đo phụ thuộc:\n%s", grep(body, "siem_dependency_up"))
	}
	api := logValue(logs, "alert api listening", "addr")
	if code := listAlerts(t, api); code != http.StatusServiceUnavailable {
		t.Errorf("GET /v1/alerts khi PostgreSQL chưa kiểm = %d, muốn 503", code)
	}
	conn := dialSyslog(t, logValue(logs, "syslog tls listening", "addr"), a.pki, a.web)
	for i := range 3 {
		line := "<86>1 2026-12-24T10:00:00Z web-01 sshd 100 - - Failed password for root from 10.0.0." + strconv.Itoa(i) + " port 22 ssh2\n"
		if _, err := io.WriteString(conn, line); err != nil {
			t.Fatalf("gửi log: %v", err)
		}
	}
	waitUntil(t, "3 bản ghi vào ingest.raw khi PostgreSQL chết", func() bool { return endOffsets(t, names.IngestRaw) == 3 })

	postgres.Restore()
	waitUntil(t, `/readyz 200 và postgres "up" trở lại`, func() bool {
		code, body := adm.get("/readyz")
		return code == http.StatusOK && strings.Contains(body, `"postgres":"up"`)
	})
	if code := listAlerts(t, api); code != http.StatusOK {
		t.Errorf("GET /v1/alerts sau khi PostgreSQL sống lại = %d, muốn 200", code)
	}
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
		"SIEM_ALERTCASE_POSTGRES_DSN="+dsn)
	adm, _, _ := a.run(t, app.WithKafkaDial(kafka.Dial))
	// Chạy trước khi tắt tiến trình (Cleanup gọi ngược): cắt để lời gọi đang treo trả về ngay.
	t.Cleanup(func() { kafka.Cut(); clickhouse.Cut(); postgres.Cut() })
	// Mọi target đã chạy khi thứ duy nhất còn chờ là bản chụp nguồn.
	waitUntil(t, `/readyz chỉ còn chờ "snapshot" khi mọi hệ treo`, func() bool {
		_, body := adm.get("/readyz")
		return strings.Contains(body, `"waiting":["snapshot"]`)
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
