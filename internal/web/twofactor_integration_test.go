//go:build integration

package web_test

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // G505: TOTP của RFC 6238 dùng HMAC-SHA-1
	"encoding/base32"
	"encoding/binary"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
)

// Seam: trình duyệt → api.Handler → web → auth → PostgreSQL thật. Mã sáu số được tính lại ở đây bằng một bản RFC 6238
// riêng, đóng vai ứng dụng trên điện thoại.

// installKey là khoá bản cài của các bài.
func installKey(t *testing.T) secretbox.Key {
	t.Helper()
	key, err := secretbox.ParseKey(logging.Secret(strings.Repeat("1ab0", 16)))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// phoneCode là mã mà ứng dụng cầm khoá base32 hiện ra lúc at.
func phoneCode(t *testing.T, key string, at time.Time) string {
	t.Helper()
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(key, " ", ""))
	if err != nil {
		t.Fatalf("khoá trên trang không phải base32: %v", err)
	}
	mac := hmac.New(sha1.New, secret)
	_ = binary.Write(mac, binary.BigEndian, at.Unix()/30)
	sum := mac.Sum(nil)
	n := binary.BigEndian.Uint32(sum[sum[len(sum)-1]&0x0f:])&0x7fffffff%1_000_000 + 1_000_000
	return strconv.FormatUint(uint64(n), 10)[1:]
}

// enrolPage đọc khoá và ô niêm của trang đăng ký.
var enrolPage = struct{ key, sealed *regexp.Regexp }{
	regexp.MustCompile(`<code>([A-Z2-7 ]{32,})</code>`), regexp.MustCompile(`name="sealed" value="([^"]+)"`),
}

// enrol đăng ký mã hai lớp cho người của cookie qua đúng hai yêu cầu như trên trình duyệt, trả cách gắn phiên mới và
// khoá để tính các mã sau.
func (s stack) enrol(t *testing.T, cookie func(*http.Request), password string) (func(*http.Request), string) {
	t.Helper()
	w := serve(s.handler, request(t, http.MethodGet, "/me/totp", nil, cookie))
	key, sealed := enrolPage.key.FindStringSubmatch(w.Body.String()), enrolPage.sealed.FindStringSubmatch(w.Body.String())
	if w.Code != http.StatusOK || key == nil || sealed == nil {
		t.Fatalf("trang đăng ký = %d %s", w.Code, w.Body)
	}
	form := url.Values{"sealed": {sealed[1]}, "current": {password}, "code": {phoneCode(t, key[1], time.Now())}}
	w = serve(s.handler, request(t, http.MethodPost, "/me/totp", form, cookie))
	got := cookies(w)
	if w.Code != http.StatusOK || len(got) != 1 {
		t.Fatalf("đăng ký = %d %s", w.Code, w.Body)
	}
	for _, c := range got {
		cookie = func(r *http.Request) { r.AddCookie(c) }
	}
	return cookie, key[1]
}

// TestWeb_TwoFactor đi hết luồng trên PostgreSQL thật bằng siem_api: đăng ký, đăng xuất, đăng nhập lại thì chỉ tới
// trang hỏi mã (chưa mở được gì), gõ sai thì ở lại, gõ đúng thì tới đúng đường đã định; rồi gỡ mã ở /me.
func TestWeb_TwoFactor(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	const password = "mot cau khac cung dai" //nolint:gosec // G101: mật khẩu bịa của bài thử
	mine, key := s.enrol(t, s.login(t), password)
	if w := serve(s.handler, request(t, http.MethodPost, "/logout", url.Values{}, mine)); w.Code != http.StatusSeeOther {
		t.Fatalf("đăng xuất = %d", w.Code)
	}

	w := serve(s.handler, request(t, http.MethodPost, "/login", credentials("/search?q=a")))
	got := cookies(w)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login/code" || len(got) != 1 || got[stepCookie] == nil {
		t.Fatalf("đăng nhập = %d %q %v", w.Code, w.Header().Get("Location"), w.Header().Values("Set-Cookie"))
	}
	step := func(r *http.Request) { r.AddCookie(got[stepCookie]) }
	// Cookie bước chờ, kể cả đem đặt vào tên cookie phiên, không mở được trang nào.
	forged := func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: cookie, Value: got[stepCookie].Value}) //nolint:gosec // G124: cookie của yêu cầu
	}
	if w := serve(s.handler, request(t, http.MethodGet, "/me", nil, forged)); w.Code != http.StatusSeeOther {
		t.Errorf("token bước chờ dùng làm phiên = %d, muốn về trang đăng nhập", w.Code)
	}

	// Mã của bước kế: bước đang chạy đã dùng lúc đăng ký.
	next := phoneCode(t, key, time.Now().Add(30*time.Second))
	wrong := "000000"
	if next == wrong {
		wrong = "000001"
	}
	w = serve(s.handler, request(t, http.MethodPost, "/login/code", url.Values{"code": {wrong}}, step))
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "Giờ máy chủ") {
		t.Fatalf("mã sai = %d %s", w.Code, w.Body)
	}
	w = serve(s.handler, request(t, http.MethodPost, "/login/code", url.Values{"code": {next}}, step))
	session := cookies(w)[cookie]
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/search?q=a" || session == nil {
		t.Fatalf("mã đúng = %d %q %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	mine = func(r *http.Request) { r.AddCookie(session) }
	w = serve(s.handler, request(t, http.MethodGet, "/me", nil, mine))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `action="/me/totp/remove"`) {
		t.Errorf("/me = %d %s", w.Code, w.Body)
	}
}
