package api_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/duongbui234/siem-go/internal/api"
)

// TestHost_CertificateNames_T49 giữ phép kiểm header Host khi cổng mở ra mạng: ngoài tên loopback, chỉ tên và địa chỉ có
// trong chứng chỉ mới vào. Trang lạ trỏ DNS của nó tới máy này thì Host mang tên của nó, không có trong chứng chỉ. Cổng
// không có TLS thì như cũ: chỉ loopback.
func TestHost_CertificateNames_T49(t *testing.T) {
	t.Parallel()
	// covers giả chứng chỉ mang may-siem.lan, 192.168.1.10 và fd00::5; nó nhận tên trần, không cổng, không ngoặc.
	covers := func(host string) bool {
		return host == "may-siem.lan" || host == "192.168.1.10" || host == "fd00::5"
	}
	for _, tt := range []struct {
		host   string
		tls    bool
		wanted int
	}{
		{host: "localhost:8086", tls: true, wanted: http.StatusOK},
		{host: "127.0.0.1:8086", tls: true, wanted: http.StatusOK},
		{host: "[::1]:8086", tls: true, wanted: http.StatusOK},
		{host: "may-siem.lan:8086", tls: true, wanted: http.StatusOK},
		{host: "may-siem.lan", tls: true, wanted: http.StatusOK},
		{host: "192.168.1.10:8086", tls: true, wanted: http.StatusOK},
		{host: "[fd00::5]:8086", tls: true, wanted: http.StatusOK},
		{host: "[fd00::5]", tls: true, wanted: http.StatusOK},
		{host: "evil.example:8086", tls: true, wanted: http.StatusMisdirectedRequest},
		{host: "192.168.1.11:8086", tls: true, wanted: http.StatusMisdirectedRequest},
		{host: "may-siem.lan.evil.example", tls: true, wanted: http.StatusMisdirectedRequest},
		{host: "", tls: true, wanted: http.StatusMisdirectedRequest},
		{host: "may-siem.lan:8086", wanted: http.StatusMisdirectedRequest},
		{host: "192.168.1.10", wanted: http.StatusMisdirectedRequest},
		{host: "localhost:8086", wanted: http.StatusOK},
	} {
		h := newHandler(t, &fakeStore{}, func(c *api.HandlerConfig) {
			if tt.tls {
				c.CertCovers = covers
			}
		})
		r := newRequest(t, http.MethodGet, "/v1/alerts", nil)
		r.Host = tt.host
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tt.wanted {
			t.Errorf("Host %q (TLS %v) = %d, muốn %d", tt.host, tt.tls, w.Code, tt.wanted)
		}
		if got := w.Header().Get("Strict-Transport-Security"); got != "" {
			t.Errorf("Host %q: có HSTS %q; nó ép https lên mọi cổng của tên máy này", tt.host, got)
		}
	}
}
