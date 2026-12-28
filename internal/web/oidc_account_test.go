package web_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/auth"
)

// Seam: như web_test.go. Trang của người không dùng mật khẩu được nữa vì bản cài đăng nhập qua nhà cung cấp.

// passwordless là truc-1 đăng nhập qua nhà cung cấp; enrolled thì họ đã có mã hai lớp.
func passwordless(enrolled bool) auth.Principal {
	p := principal("truc-1", auth.RoleAnalyst)
	p.NoPassword, p.HasTOTP = true, enrolled
	return p
}

// TestWeb_NoPasswordPages: người không có mật khẩu không thấy form đổi mật khẩu, và không trang nào hỏi mật khẩu hiện
// tại: hỏi một thứ họ không có là chặn họ gỡ hay đăng ký mã. Người có mật khẩu thì như cũ.
func TestWeb_NoPasswordPages(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, path string
		who        auth.Principal
		asks       bool // trang có ô mật khẩu hiện tại
	}{
		{"của tôi, có mật khẩu, có mã", "/me", func() auth.Principal { p := passwordless(true); p.NoPassword = false; return p }(), true},
		{"của tôi, không mật khẩu, có mã", "/me", passwordless(true), false},
		{"của tôi, không mật khẩu, chưa mã", "/me", passwordless(false), false},
		{"đăng ký, có mật khẩu", "/me/totp", principal("truc-1", auth.RoleAnalyst), true},
		{"đăng ký, không mật khẩu", "/me/totp", passwordless(false), false},
	} {
		code, _, body := page(t, newHandler(t, sessionOf(tt.who)), tt.path)
		if code != http.StatusOK {
			t.Fatalf("%s: %d %s", tt.name, code, body)
		}
		if got := strings.Contains(body, `name="current"`); got != tt.asks {
			t.Errorf("%s: hỏi mật khẩu = %v, muốn %v", tt.name, got, tt.asks)
		}
		if tt.path != "/me" {
			continue
		}
		if got := strings.Contains(body, `action="/me/password"`); got != !tt.who.NoPassword {
			t.Errorf("%s: form đổi mật khẩu = %v", tt.name, got)
		}
		if got := strings.Contains(body, "tài khoản công ty"); got != tt.who.NoPassword {
			t.Errorf("%s: câu về tài khoản công ty = %v", tt.name, got)
		}
	}
}

// TestWeb_EnrolStaleSession: phiên của người không mật khẩu đã quá cũ thì trang đăng ký, cả lúc mở lẫn lúc gửi, trả 403
// nói đăng nhập lại, chứ không hiện khoá hay đẩy về /me (từ đó họ lại bị đẩy sang đây, thành vòng).
func TestWeb_EnrolStaleSession(t *testing.T) {
	t.Parallel()
	for name, post := range map[string]bool{"mở trang": false, "gửi form": true} {
		f := sessionOf(passwordless(false))
		f.beginErr, f.enrolErr = auth.ErrStaleSession, auth.ErrStaleSession
		var (
			code int
			body string
		)
		if post {
			w := serve(newHandler(t, f), request(t, http.MethodPost, "/me/totp", url.Values{"sealed": {sealed}, "code": {"123456"}}, signedIn))
			code, body = w.Code, w.Body.String()
		} else {
			code, _, body = page(t, newHandler(t, f), "/me/totp")
		}
		if code != http.StatusForbidden || !strings.Contains(body, "Đăng nhập lại") || strings.Contains(body, totpKey) {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
}
