package web_test

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Seam: như web_test.go. Trang "của tôi": phiên đang mở, đóng phiên khác, đổi mật khẩu. Luật thật ở gói auth.

// Sessions cài web.Auth: trả list đã đặt.
func (f *fakeAuth) Sessions(_ context.Context, _ logging.Secret, _ auth.Principal) ([]auth.SessionInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.list, f.listErr
}

// CloseOtherSessions cài web.Auth: ghi lại token được giữ.
func (f *fakeAuth) CloseOtherSessions(_ context.Context, token logging.Secret, _ auth.Principal, _ auth.Origin) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.kept = append(f.kept, token)
	return f.err
}

// ChangePassword cài web.Auth: ghi "tên/cũ/mới", rồi trả err đã đặt hay phiên "token-moi".
func (f *fakeAuth) ChangePassword(_ context.Context, by auth.Principal, current, next logging.Secret, _ auth.Origin) (auth.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.changes = append(f.changes, by.Actor+"/"+current.Reveal()+"/"+next.Reveal())
	if f.err != nil {
		return auth.Session{}, f.err
	}
	return auth.Session{Token: "token-moi", Expires: time.Now().Add(auth.SessionLife)}, nil
}

// twoSessions là phiên đang dùng và một phiên khác có tên trình duyệt do kẻ xấu đặt.
func twoSessions() []auth.SessionInfo {
	at := time.Date(2026, 12, 28, 2, 6, 0, 0, time.UTC)
	return []auth.SessionInfo{
		{Current: true, Created: at, LastSeen: at.Add(time.Minute), ClientIP: netip.MustParseAddr("127.0.0.1"), UserAgent: "Firefox"},
		{Created: at, LastSeen: at, UserAgent: "<script>x</script>\u202Etxt.exe\x1b"},
	}
}

// TestWeb_MySessions: trang "của tôi" liệt kê phiên, đánh dấu phiên đang dùng, và tên trình duyệt, vốn là chữ của
// người ngoài, không thành thẻ cũng không giấu được ký tự đảo chiều (T-04). Nút đóng chỉ hiện khi có phiên khác.
func TestWeb_MySessions(t *testing.T) {
	t.Parallel()
	f := &fakeAuth{list: twoSessions()}
	code, doc, body := page(t, newHandler(t, f), "/me")
	if code != http.StatusOK {
		t.Fatalf("/me = %d %s", code, body)
	}
	got := rows(doc)
	want := [][]string{
		{"127.0.0.1 (phiên này)", "Firefox", "28/12 02:06 +00:00", "28/12 02:07 +00:00"},
		{"không rõ", "<script>x</script>⟨U+202E⟩txt.exe⟨U+001B⟩", "28/12 02:06 +00:00", "28/12 02:06 +00:00"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("bảng phiên = %q, muốn %q", got, want)
	}
	if len(elements(doc, "script")) != 0 && strings.Contains(body, "<script>x") {
		t.Error("tên trình duyệt thành thẻ")
	}
	if !strings.Contains(body, `action="/me/sessions/close"`) {
		t.Error("thiếu nút đóng phiên khác")
	}

	// Giờ của phiên theo múi giờ của bản cài, như mọi giờ in cho người (ADR-0048).
	who := principal("truc-1", auth.RoleAnalyst)
	who.TimeZone = "Asia/Ho_Chi_Minh"
	f = &fakeAuth{list: twoSessions(), sessions: map[logging.Secret]auth.Principal{"token-cu": who}}
	if _, doc, _ := page(t, newHandler(t, f), "/me"); rows(doc)[0][2] != "28/12 09:06 +07:00" {
		t.Errorf("giờ đăng nhập = %q", rows(doc)[0][2])
	}

	f = &fakeAuth{list: twoSessions()[:1]}
	if _, _, body := page(t, newHandler(t, f), "/me"); strings.Contains(body, "/me/sessions/close") {
		t.Error("chỉ có một phiên mà vẫn có nút đóng")
	}
}

// TestWeb_CloseSessions: đóng phiên khác giữ đúng phiên của cookie rồi quay lại trang "của tôi" nói đã đóng.
func TestWeb_CloseSessions(t *testing.T) {
	t.Parallel()
	f := &fakeAuth{}
	h := newHandler(t, f)
	w := serve(h, request(t, http.MethodPost, "/me/sessions/close", url.Values{}, signedIn))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/me?closed=1" || len(f.kept) != 1 || f.kept[0] != "token-cu" {
		t.Fatalf("= %d %q, giữ %d phiên", w.Code, w.Header().Get("Location"), len(f.kept))
	}
	if _, _, body := page(t, h, "/me?closed=1"); !strings.Contains(body, "Đã đóng các phiên khác.") {
		t.Errorf("không báo đã đóng: %s", body)
	}
}

// TestWeb_ChangePassword: đổi được thì nhận cookie mới; mỗi kiểu từ chối một câu và một mã; mật khẩu không bao giờ
// in lại lên trang; hai lần gõ khác nhau thì không gọi tới phần đăng nhập.
func TestWeb_ChangePassword(t *testing.T) {
	t.Parallel()
	form := func(again string) url.Values {
		return url.Values{"current": {"mat khau cu cua toi day"}, "password": {"mat khau moi rat dai day"}, "again": {again}}
	}
	for name, tt := range map[string]struct {
		err   error
		again string
		code  int
		text  string
		calls int
	}{
		"gõ lại khác":  {again: "khac han", code: http.StatusUnprocessableEntity, text: "không giống nhau"},
		"sai cũ":       {err: auth.ErrDenied, code: http.StatusUnprocessableEntity, text: "Mật khẩu đang dùng không đúng", calls: 1},
		"mới sai luật": {err: fmt.Errorf("%w: short", auth.ErrBadPassword), code: http.StatusUnprocessableEntity, text: "từ 15 tới 128 ký tự", calls: 1},
		"phải chờ":     {err: &auth.ThrottledError{Wait: 1500 * time.Millisecond}, code: http.StatusTooManyRequests, text: "Đợi 2 giây", calls: 1},
		"đang bận":     {err: auth.ErrBusy, code: http.StatusServiceUnavailable, text: "đang bận", calls: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if tt.again == "" {
				tt.again = "mat khau moi rat dai day"
			}
			f := &fakeAuth{err: tt.err}
			w := serve(newHandler(t, f), request(t, http.MethodPost, "/me/password", form(tt.again), signedIn))
			body := w.Body.String()
			if w.Code != tt.code || !strings.Contains(body, tt.text) || len(f.changes) != tt.calls {
				t.Errorf("= %d, %d lần gọi, muốn %d, %d lần, có %q: %s", w.Code, len(f.changes), tt.code, tt.calls, tt.text, body)
			}
			if strings.Contains(body, "mat khau") || len(w.Result().Cookies()) != 0 {
				t.Errorf("trang in lại mật khẩu hay đổi cookie: %s", body)
			}
		})
	}

	f := &fakeAuth{}
	h := newHandler(t, f)
	w := serve(h, request(t, http.MethodPost, "/me/password", form("mat khau moi rat dai day"), signedIn))
	c := w.Result().Cookies()
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/me?changed=1" || len(c) != 1 || c[0].Value != "token-moi" {
		t.Fatalf("= %d %q %v", w.Code, w.Header().Get("Location"), w.Header().Values("Set-Cookie"))
	}
	if want := "truc-1/mat khau cu cua toi day/mat khau moi rat dai day"; len(f.changes) != 1 || f.changes[0] != want {
		t.Errorf("ChangePassword nhận %q", f.changes)
	}
	if _, _, body := page(t, h, "/me?changed=1"); !strings.Contains(body, "Đã đổi mật khẩu.") {
		t.Errorf("không báo đã đổi: %s", body)
	}
}
