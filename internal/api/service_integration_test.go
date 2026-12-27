//go:build integration

package api_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: target api trên PostgreSQL thật của lab: vào là dòng trong siem.alerts, ra là REST và
// /readyz (LLD 04 mục 3.5, ADR-0029). Mỗi bài một database riêng đã migrate.

// waitLimit là hạn của mọi việc chờ trong các bài ở tệp này.
const waitLimit = 30 * time.Second

// targetEnv dựng database đã migrate và ghi danh tính bản cài, trả DSN quản trị và cấu hình target
// đăng nhập bằng siem_api, đúng role của bản cài thật: câu nào của REST thiếu quyền thì bài đỏ.
func targetEnv(t *testing.T) (admin logging.Secret, cfg api.Config) {
	t.Helper()
	admin = testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, admin)
	return admin, api.Config{
		Install:     identity,
		PostgresDSN: testkit.PostgresDSNAs(t, admin, "siem_api", testkit.PostgresServicePassword),
		ListenAddr:  "127.0.0.1:0",
		Token:       token,
	}
}

// running là một target api đang chạy.
type running struct {
	url    string
	ready  http.Handler // /readyz
	cancel context.CancelFunc
	done   chan error
}

// start dựng và chạy target tới khi nó mở cổng; lúc bài xong thì tắt. Không chờ kho được kiểm.
func start(t *testing.T, cfg api.Config) *running {
	t.Helper()
	svc, err := api.New(t.Context(), cfg, slog.New(slog.DiscardHandler), prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("api.New: %v", err)
	}
	checker := health.NewChecker(nil)
	probe := checker.Probe("api")
	ctx, cancel := context.WithCancel(t.Context())
	r := &running{ready: checker.Handler(), cancel: cancel, done: make(chan error, 1)}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		err := svc.Run(ctx, probe)
		if cerr := svc.Close(context.WithoutCancel(ctx)); cerr != nil {
			t.Errorf("Close: %v", cerr)
		}
		r.done <- err
	}()
	t.Cleanup(func() { cancel(); <-stopped })
	eventually(t, "cổng REST mở", func() bool { return svc.Addr() != nil })
	r.url = "http://" + svc.Addr().String()
	return r
}

// wait chờ Run trả về và trả lỗi của nó.
func (r *running) wait(t *testing.T) error {
	t.Helper()
	select {
	case err := <-r.done:
		return err
	case <-time.After(waitLimit):
		t.Fatalf("target không dừng sau %s", waitLimit)
		return nil
	}
}

// readyz trả mã của /readyz và trạng thái postgres trong thân.
func (r *running) readyz(t *testing.T) (code int, postgres string) {
	t.Helper()
	w := httptest.NewRecorder()
	r.ready.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/readyz", nil))
	var body struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("/readyz không phải JSON: %v: %s", err, w.Body)
	}
	return w.Code, body.Dependencies["postgres"]
}

// alerts gọi GET /v1/alerts qua mạng, trả mã, header Retry-After và thân.
func (r *running) alerts(t *testing.T) (code int, retryAfter, body string) {
	t.Helper()
	code, header, body := r.call(t, http.MethodGet, "/v1/alerts", "")
	return code, header.Get("Retry-After"), body
}

// call gửi một yêu cầu có token đúng tới target qua mạng, trả mã, header và thân. body rỗng là không
// có thân.
func (r *running) call(t *testing.T, method, path, body string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, r.url+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("đọc phản hồi: %v", err)
	}
	return resp.StatusCode, resp.Header, string(b)
}

// eventually hỏi ok mỗi 20 ms tới khi nó đúng; quá waitLimit thì hỏng bài và nói đang chờ gì.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(waitLimit); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("quá %s mà chưa: %s", waitLimit, what)
		}
	}
}

// behindProxy đổi DSN của cfg sang đi qua một proxy, để bài cắt đường tới PostgreSQL.
func behindProxy(t *testing.T, cfg *api.Config) *testkit.Proxy {
	t.Helper()
	u, err := url.Parse(cfg.PostgresDSN.Reveal())
	if err != nil {
		t.Fatalf("DSN không phải URL: %v", err)
	}
	proxy := testkit.NewProxy(t, u.Host)
	u.Host = proxy.Addr()
	cfg.PostgresDSN = logging.Secret(u.String())
	return proxy
}

// recordAlert ghi một cảnh báo vào database của admin bằng role siem_app, như target jobs sẽ làm, và
// trả mã của nó. siem_api không ghi được cảnh báo nên không dùng DSN của target.
func recordAlert(t *testing.T, admin logging.Secret) string {
	t.Helper()
	pool, err := pgxpool.New(t.Context(), testkit.PostgresDSNAs(t, admin, "siem_app", testkit.PostgresServicePassword).Reveal())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	defer pool.Close()
	window := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	id, _, err := alert.NewStore(pool).Record(t.Context(), testkit.InstallID, alert.Firing{
		RuleID: "do-mat-khau", RuleVersion: 1, RuleName: "Dò mật khẩu SSH", Severity: alert.SeverityHigh, RuleQuery: "*",
		Entity:      []ids.EntityField{{Name: "src_endpoint.ip", Value: "45.9.1.2"}},
		WindowStart: window, WindowEnd: window.Add(5 * time.Minute), EventCount: 31,
		FirstEventTime: window, LastEventTime: window, SourceIDs: []string{"bastion"},
	})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	return id.String()
}

// TestService_AlertToAPI: cảnh báo ghi vào kho đọc được qua REST.
func TestService_AlertToAPI(t *testing.T) {
	t.Parallel()
	admin, cfg := targetEnv(t)
	id := recordAlert(t, admin)
	r := start(t, cfg)
	eventually(t, "kho được kiểm", func() bool { _, pg := r.readyz(t); return pg == "up" })
	code, _, body := r.alerts(t)
	if code != http.StatusOK || !strings.Contains(body, `"alert_id":"`+id+`"`) {
		t.Errorf("GET /v1/alerts = %d %s; muốn 200 có cảnh báo %s", code, body, id)
	}
}

// TestAPI_CloseTwice: đóng một cảnh báo hai lần y như nhau ra 200 rồi 200 với cùng một thân (người
// gọi thử lại khi mất phản hồi); đóng khác đi hay nhận sau khi đóng ra 409, và cảnh báo giữ nguyên
// lần đóng đầu.
func TestAPI_CloseTwice(t *testing.T) {
	t.Parallel()
	admin, cfg := targetEnv(t)
	id := recordAlert(t, admin)
	r := start(t, cfg)
	eventually(t, "kho được kiểm", func() bool { _, pg := r.readyz(t); return pg == "up" })
	path := "/v1/alerts/" + id

	if code, _, body := r.call(t, http.MethodPost, path+"/ack", ""); code != http.StatusOK ||
		!strings.Contains(body, `"status":"acknowledged"`) {
		t.Fatalf("ack = %d %s; muốn 200 acknowledged", code, body)
	}
	const verdict = `{"verdict":"false_positive","note":"máy quét nội bộ"}`
	code, _, first := r.call(t, http.MethodPost, path+"/close", verdict)
	if code != http.StatusOK || !strings.Contains(first, `"status":"closed","verdict":"false_positive"`) {
		t.Fatalf("close lần 1 = %d %s; muốn 200 closed", code, first)
	}
	code, _, again := r.call(t, http.MethodPost, path+"/close", verdict)
	if code != http.StatusOK || again != first {
		t.Errorf("close lần 2 = %d %s; muốn 200 với thân y lần 1 %s", code, again, first)
	}
	for _, tt := range []struct{ name, path, body string }{
		{"verdict khác", path + "/close", `{"verdict":"true_positive","note":"máy quét nội bộ"}`},
		{"note khác", path + "/close", `{"verdict":"false_positive","note":"khác"}`},
		{"nhận sau khi đóng", path + "/ack", ""},
	} {
		code, _, body := r.call(t, http.MethodPost, tt.path, tt.body)
		if code != http.StatusConflict || !strings.Contains(body, "urn:siem:problem:conflict") {
			t.Errorf("%s = %d %s; muốn 409 conflict", tt.name, code, body)
		}
	}
	code, _, detail := r.call(t, http.MethodGet, path, "")
	if code != http.StatusOK || !strings.Contains(detail, `"note":"máy quét nội bộ"`) ||
		!strings.Contains(detail, `"reason":"Luật \"Dò mật khẩu SSH\"`) {
		t.Errorf("chi tiết = %d %s; muốn 200 còn note lần đầu và có reason", code, detail)
	}
	if code, _, body := r.call(t, http.MethodPost, "/v1/alerts/"+strings.Repeat("0", 64)+"/close", verdict); code != http.StatusNotFound {
		t.Errorf("close cảnh báo không có = %d %s; muốn 404", code, body)
	}
}

// TestService_PostgresOutage: PostgreSQL mất rồi có lại. Lúc mất: 503 kèm Retry-After, /readyz vẫn
// 200 và thân nói postgres "down". Lúc có lại: phục vụ tiếp, không cần khởi động lại.
func TestService_PostgresOutage(t *testing.T) {
	t.Parallel()
	_, cfg := targetEnv(t)
	proxy := behindProxy(t, &cfg)
	r := start(t, cfg)
	eventually(t, "kho được kiểm", func() bool { _, pg := r.readyz(t); return pg == "up" })

	proxy.Cut()
	code, retry, body := r.alerts(t)
	if code != http.StatusServiceUnavailable || retry == "" {
		t.Errorf("GET khi PostgreSQL chết = %d, Retry-After %q, %s; muốn 503 có Retry-After", code, retry, body)
	}
	if code, pg := r.readyz(t); code != http.StatusOK || pg != "down" {
		t.Errorf("/readyz khi PostgreSQL chết = %d, postgres %q; muốn 200, down", code, pg)
	}

	proxy.Restore()
	eventually(t, "200 sau khi PostgreSQL trở lại", func() bool { code, _, _ := r.alerts(t); return code == http.StatusOK })
	if _, pg := r.readyz(t); pg != "up" {
		t.Errorf("postgres trong /readyz sau hồi phục = %q, muốn up", pg)
	}
}

// TestService_StopDuringOutage: tắt khi đang chờ PostgreSQL lúc khởi động thì thoát sạch.
func TestService_StopDuringOutage(t *testing.T) {
	t.Parallel()
	_, cfg := targetEnv(t)
	behindProxy(t, &cfg).Cut()
	r := start(t, cfg)
	eventually(t, "/readyz 200, postgres down", func() bool {
		code, pg := r.readyz(t)
		return code == http.StatusOK && pg == "down"
	})
	if code, _, _ := r.alerts(t); code != http.StatusServiceUnavailable {
		t.Errorf("GET khi kho chưa được kiểm = %d, muốn 503", code)
	}
	r.cancel()
	if err := r.wait(t); err != nil {
		t.Errorf("Run khi tắt giữa sự cố = %v, muốn nil", err)
	}
}

// TestStartup_RejectsDatabase: danh tính trong cấu hình khác database, database chưa cài hay chưa
// migrate thì Run trả lỗi ngay sau khi PostgreSQL trả lời, lỗi nói phải sửa gì.
func TestStartup_RejectsDatabase(t *testing.T) {
	t.Parallel()
	_, base := targetEnv(t)
	other := uuid.MustParse("0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516")
	blank := testkit.MigratedPostgres(t) // đã migrate nhưng chưa ghi danh tính
	empty, _ := testkit.PostgresDatabase(t)
	tests := []struct {
		name string
		edit func(*api.Config)
		want []string
	}{
		{"mã khác", func(c *api.Config) { c.Install.ID = other }, []string{other.String(), base.Install.ID.String()}},
		{"kiểu cài khác", func(c *api.Config) { c.Install.Profile = install.Cluster }, []string{`"cluster"`, `"lab"`}},
		{"chưa cài", func(c *api.Config) {
			c.PostgresDSN = testkit.PostgresDSNAs(t, blank, "siem_api", testkit.PostgresServicePassword)
		}, []string{"siemctl migrate up"}},
		{"chưa migrate", func(c *api.Config) { c.PostgresDSN = empty }, []string{"siemctl migrate up"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := base
			tt.edit(&cfg)
			err := start(t, cfg).wait(t)
			if err == nil {
				t.Fatal("Run = nil, muốn lỗi")
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("Run = %q, muốn nêu %s", err, w)
				}
			}
		})
	}
}
