//go:build integration

package web_test

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Seam: trình duyệt → api.Handler → web → auth.Directory → PostgreSQL thật bằng siem_api.

// signIn đăng nhập login bằng password qua form và trả cách gắn cookie phiên vào yêu cầu sau.
func (s stack) signIn(t *testing.T, login, password string) func(*http.Request) {
	t.Helper()
	form := url.Values{"login": {login}, "password": {password}}
	w := serve(s.handler, request(t, http.MethodPost, "/login", form))
	cookies := w.Result().Cookies()
	if w.Code != http.StatusSeeOther || len(cookies) != 1 {
		t.Fatalf("đăng nhập %s = %d %s", login, w.Code, w.Body)
	}
	return func(r *http.Request) { r.AddCookie(cookies[0]) }
}

// newAdminStack dựng newStack có thêm quản trị qt-1 đã đăng nhập.
func newAdminStack(t *testing.T) (stack, func(*http.Request)) {
	t.Helper()
	s := newStack(t)
	const password = "mat khau cua quan tri" //nolint:gosec // G101: mật khẩu bịa của bài thử
	hash, err := auth.HashPassword("qt-1", logging.Secret(password))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.CreateUser(t.Context(), "qt-1", auth.RoleAdmin, hash); err != nil {
		t.Fatal(err)
	}
	// Quản trị phải đăng ký mã hai lớp trước khi làm việc khác (LLD 10 mục 3.1).
	admin, _ := s.enrol(t, s.signIn(t, "qt-1", password), password)
	return s, admin
}

// shown đọc bí mật trong ô chép của trang.
var shown = regexp.MustCompile(`<pre class="copy">([^<]+)</pre>`)

// TestWeb_Admin_AddForceChangeDisable: quản trị thêm người trên /admin, người đó đăng nhập bằng mật khẩu đầu và chỉ đổi
// được mật khẩu, đổi xong thì tạo và dùng được khoá API; quản trị thu hồi khoá rồi khoá người đó, và thấy từng việc
// trên /audit.
func TestWeb_Admin_AddForceChangeDisable(t *testing.T) {
	t.Parallel()
	s, admin := newAdminStack(t)
	get := func(path string, who func(*http.Request)) (int, string) {
		w := serve(s.handler, request(t, http.MethodGet, path, nil, who))
		return w.Code, w.Body.String()
	}
	post := func(path string, form url.Values, who func(*http.Request)) (int, string) {
		w := serve(s.handler, request(t, http.MethodPost, path, form, who))
		return w.Code, w.Body.String()
	}

	code, body := post("/admin/users", url.Values{"login": {"moi-1"}, "role": {"analyst"}}, admin)
	match := shown.FindStringSubmatch(body)
	if code != http.StatusOK || match == nil {
		t.Fatalf("thêm người = %d %s", code, body)
	}
	first := match[1]
	newcomer := s.signIn(t, "moi-1", first)
	if code, _ := get("/alerts", newcomer); code != http.StatusSeeOther {
		t.Errorf("người mới mở /alerts = %d, muốn 303 về /me", code)
	}
	const own = "mat khau cua rieng moi mot"
	change := url.Values{"current": {first}, "password": {own}, "again": {own}}
	w := serve(s.handler, request(t, http.MethodPost, "/me/password", change, newcomer))
	cookies := w.Result().Cookies()
	if w.Code != http.StatusSeeOther || len(cookies) != 1 {
		t.Fatalf("đổi mật khẩu đầu = %d %s", w.Code, w.Body)
	}
	newcomer = func(r *http.Request) { r.AddCookie(cookies[0]) }
	if code, _ := get("/alerts", newcomer); code != http.StatusOK {
		t.Errorf("sau khi đổi mở /alerts = %d", code)
	}

	code, body = post("/me/keys", url.Values{"name": {"bot"}, "perm": {"alerts.read"}, "days": {"7"}}, newcomer)
	if match = shown.FindStringSubmatch(body); code != http.StatusOK || match == nil {
		t.Fatalf("tạo khoá = %d %s", code, body)
	}
	key := func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+match[1]) }
	if code, _ := get("/v1/alerts", key); code != http.StatusOK {
		t.Errorf("khoá gọi REST = %d", code)
	}
	if code, body := get("/admin", admin); code != http.StatusOK || !strings.Contains(body, "moi-1") || strings.Contains(body, match[1]) {
		t.Errorf("/admin = %d, hoặc lộ khoá", code)
	}
	if code, _ := post("/admin/keys/moi-1/bot/revoke", url.Values{}, admin); code != http.StatusSeeOther {
		t.Errorf("thu hồi = %d", code)
	}
	if code, _ := get("/v1/alerts", key); code != http.StatusUnauthorized {
		t.Errorf("khoá đã thu hồi = %d, muốn 401", code)
	}

	if code, _ := post("/admin/users/moi-1/disable", url.Values{}, admin); code != http.StatusSeeOther {
		t.Errorf("khoá người = %d", code)
	}
	if code, _ := get("/me", newcomer); code != http.StatusSeeOther {
		t.Errorf("người bị khoá còn mở được /me: %d", code)
	}

	code, body = get("/audit?actor=qt-1", admin)
	if code != http.StatusOK || !strings.Contains(body, "Chuỗi kiểm toán liền") {
		t.Fatalf("/audit = %d", code)
	}
	for _, action := range []string{"user.create", "apikey.revoke", "user.disable"} {
		if !strings.Contains(body, "<td>"+action+"</td>") {
			t.Errorf("/audit thiếu %s", action)
		}
	}
	for _, secret := range []string{first, own, match[1]} {
		if strings.Contains(body, secret) {
			t.Error("kiểm toán mang bí mật")
		}
	}
}

// TestUsers_LastAdmin_Nano17: qua trang, khoá hay hạ quản trị viên cuối ra 409 và không đổi gì (ca nano số 17).
func TestUsers_LastAdmin_Nano17(t *testing.T) {
	t.Parallel()
	s, admin := newAdminStack(t)
	for path, form := range map[string]url.Values{
		"/admin/users/qt-1/disable": {},
		"/admin/users/qt-1/role":    {"role": {"viewer"}},
	} {
		w := serve(s.handler, request(t, http.MethodPost, path, form, admin))
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "quản trị viên cuối cùng") {
			t.Errorf("%s = %d, muốn 409", path, w.Code)
		}
	}
	user, err := s.store.User(t.Context(), "qt-1")
	if err != nil || user.Disabled || user.Role != auth.RoleAdmin {
		t.Errorf("quản trị cuối sau khi bị từ chối = %+v, %v", user, err)
	}
}
