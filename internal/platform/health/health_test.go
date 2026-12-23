package health_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/duongbui234/siem-go/internal/platform/health"
)

// readyz trả mã và thân của một lần hỏi /readyz.
func readyz(t *testing.T, c *health.Checker) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	c.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/readyz", nil))
	return rec.Code, rec.Body.String()
}

// /readyz chỉ 200 khi có target đã đăng ký, mọi target đã báo sẵn sàng và tiến trình chưa tắt. Ca
// "chưa đăng ký" là khe lúc khởi động: cổng quản trị đã phục vụ mà chưa target nào chạy, trả 200 ở
// đó là mời bộ cân bằng tải gửi log vào một cổng chưa mở.
func TestReadyz(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		setup func(*health.Checker)
		code  int
		body  string
	}{
		{"chưa target nào đăng ký", func(*health.Checker) {}, http.StatusServiceUnavailable, "not ready: no target registered\n"},
		{"có target chưa sẵn sàng", func(c *health.Checker) {
			c.Probe("b")
			c.Probe("a")
		}, http.StatusServiceUnavailable, "not ready: a,b\n"},
		{"mọi target sẵn sàng", func(c *health.Checker) { c.Probe("a").SetReady(true) }, http.StatusOK, "ready\n"},
		{"đang tắt", func(c *health.Checker) {
			c.Probe("a").SetReady(true)
			c.ShuttingDown()
		}, http.StatusServiceUnavailable, "shutting down\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := health.NewChecker(nil)
			tt.setup(c)
			if code, body := readyz(t, c); code != tt.code || body != tt.body {
				t.Errorf("/readyz = %d %q, muốn %d %q", code, body, tt.code, tt.body)
			}
		})
	}
}
