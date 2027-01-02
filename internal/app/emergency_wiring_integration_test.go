//go:build integration

package app_test

import (
	"context"
	"encoding/base32"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Seam: trình duyệt → target api thật do app.Run ghép → PostgreSQL của lab. Bài duy nhất thấy được app có nối hàm báo
// của tài khoản khẩn cấp vào trang đăng nhập hay không: quên nối thì người vẫn vào được và chỉ tin là mất.

// TestRun_APIAnnouncesEmergencyLogin_T62: đăng nhập tài khoản khẩn cấp qua hai trang của target api đang chạy thì hộp
// thư chờ có một tin gấp cho kênh, và dòng kiểm toán không nói là xếp tin hỏng.
func TestRun_APIAnnouncesEmergencyLogin_T62(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	admin := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, admin)
	conn, err := pgx.Connect(ctx, admin.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	if _, err := conn.Exec(ctx, `INSERT INTO siem.notify_channels (id, name, kind, target, secret_sealed, urgent_only)
		VALUES (gen_random_uuid(), 'truc', 'webhook', '{}', '\x00', true)`); err != nil {
		t.Fatal(err)
	}
	installKey := logging.Secret(strings.Repeat("1ab0", 16))
	key, err := secretbox.ParseKey(installKey)
	if err != nil {
		t.Fatal(err)
	}
	kit, err := auth.NewEmergencyKit("khan-cap")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.NewStore(conn).CreateEmergency(ctx, "khan-cap", kit, key); err != nil {
		t.Fatal(err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(kit.TOTPKey.Reveal())
	if err != nil {
		t.Fatal(err)
	}

	// Target api tự mở cổng của nó, không có đường tiêm listener: xin hệ điều hành một cổng trống rồi trả lại.
	var lc net.ListenConfig
	probe, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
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
		"SIEM_API_CLICKHOUSE_PASSWORD=" + chtest.Password.Reveal(),
		"SIEM_STATE_DIR=" + t.TempDir(),
		"SIEM_POSTGRES_DSN=" + testkit.PostgresDSNAs(t, admin, "siem_app", testkit.PostgresServicePassword).Reveal(),
		"SIEM_API_POSTGRES_DSN=" + testkit.PostgresDSNAs(t, admin, "siem_api", testkit.PostgresServicePassword).Reveal(),
		"SIEM_API_LISTEN_ADDR=" + addr,
		"SIEM_INSTALL_KEY=" + installKey.Reveal(),
	}
	l := newPipeListener()
	done := make(chan error, 1)
	go func() {
		done <- app.Run(ctx, []string{"-target=api"}, env, io.Discard,
			app.WithListen(func(string) (net.Listener, error) { return l, nil }))
		_ = l.Close()
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run(-target=api) = %v", err)
		}
	}()

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// send gửi một yêu cầu tới target api và trả mã, đích chuyển hướng và các cookie.
	send := func(method, path string, form url.Values, cookies []*http.Cookie) (int, string, []*http.Cookie, error) {
		req, err := http.NewRequestWithContext(ctx, method, "http://"+addr+path, strings.NewReader(form.Encode()))
		if err != nil {
			return 0, "", nil, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		res, err := client.Do(req)
		if err != nil {
			return 0, "", nil, err
		}
		defer func() { _ = res.Body.Close() }()
		_, _ = io.Copy(io.Discard, res.Body)
		return res.StatusCode, res.Header.Get("Location"), res.Cookies(), nil
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		code, _, _, err := send(http.MethodGet, "/login", nil, nil)
		if code == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET /login = %d, %v sau 10 s", code, err)
		}
	}

	code, location, step, err := send(http.MethodPost, "/login",
		url.Values{"login": {"khan-cap"}, "password": {kit.Password.Reveal()}}, nil)
	if err != nil || code != http.StatusSeeOther || location != "/login/code" {
		t.Fatalf("mật khẩu: %d %q %v", code, location, err)
	}
	code, location, _, err = send(http.MethodPost, "/login/code", url.Values{"code": {auth.TOTPCode(secret, time.Now())}}, step)
	if err != nil || code != http.StatusSeeOther || location == "/login/code" || strings.HasPrefix(location, "/login?") {
		t.Fatalf("mã: %d %q %v", code, location, err)
	}

	var queued int
	err = conn.QueryRow(ctx, "SELECT count(*) FROM siem.outbox WHERE payload->>'key' = 'emergency-login:khan-cap'").Scan(&queued)
	if err != nil || queued != 1 {
		t.Errorf("%d tin trong hộp chờ, %v; muốn 1", queued, err)
	}
	var detail string
	err = conn.QueryRow(ctx, "SELECT detail FROM siem.audit_log WHERE action = 'auth.login' AND actor = 'khan-cap'").Scan(&detail)
	if err != nil || !strings.Contains(detail, `"emergency"`) || strings.Contains(detail, "alarm") {
		t.Errorf("dòng kiểm toán = %s, %v", detail, err)
	}
}
