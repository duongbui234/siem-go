package web_test

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Seam: như web_test.go. Lớp thứ hai trên trang: hỏi mã sau mật khẩu, đăng ký, gỡ. Luật thật ở gói auth.

// stepCookie là tên cookie của bước chờ mã trên bản cài của các bài.
const stepCookie = "siem_step_5f3a90c1"

// sealed và totpKey là ô niêm và khoá giả của một lần đăng ký.
const (
	sealed  = "o-niem-gia"
	totpKey = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
)

// mfaFake là phần lớp thứ hai của fakeAuth: kết quả bài đặt sẵn và những gì trang đã gọi.
type mfaFake struct {
	pending  logging.Secret // khác rỗng: mật khẩu đúng chỉ ra một bước chờ
	nexts    []string       // next mà Login nhận
	codeErr  error
	codeNext string // next cất cùng bước chờ
	codes    []string
	beginErr error
	enrolErr error
	enrols   []string
	removes  []string
}

// recovery là mười mã khôi phục giả.
func recovery() []logging.Secret {
	out := make([]logging.Secret, 10)
	for i := range out {
		out[i] = logging.Secret("MAKHOI-PHU" + string(rune('A'+i)))
	}
	return out
}

// CompleteLogin cài web.Auth: ghi "bước/mã", trả codeErr hay phiên "token-moi". Múi giờ có cả khi sai, như bản thật.
func (f *fakeAuth) CompleteLogin(_ context.Context, step, code logging.Secret, _ auth.Origin) (auth.CodeLogin, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.codes = append(f.codes, step.Reveal()+"/"+code.Reveal())
	if f.codeErr != nil {
		return auth.CodeLogin{TimeZone: "Asia/Ho_Chi_Minh"}, f.codeErr
	}
	return auth.CodeLogin{
		Session: auth.Session{Token: "token-moi", Expires: time.Now().Add(auth.SessionLife)}, Next: f.codeNext,
		TimeZone: "Asia/Ho_Chi_Minh",
	}, nil
}

// BeginEnrolment cài web.Auth.
func (f *fakeAuth) BeginEnrolment(by auth.Principal) (auth.Enrolment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.beginErr != nil:
		return auth.Enrolment{}, f.beginErr
	case by.MustChangePassword:
		return auth.Enrolment{}, auth.ErrCannotGrant
	case by.HasTOTP:
		return auth.Enrolment{}, auth.ErrEnrolled
	}
	return auth.Enrolment{Key: totpKey, URL: logging.Secret("otpauth://totp/siem-go:" + by.Actor + "?secret=" + totpKey), Sealed: sealed}, nil
}

// ResumeEnrolment cài web.Auth: cùng khoá với ô niêm đã đưa ra.
func (f *fakeAuth) ResumeEnrolment(by auth.Principal, box string) (auth.Enrolment, error) {
	if box != sealed {
		return auth.Enrolment{}, auth.ErrEnrolExpired
	}
	return f.BeginEnrolment(by)
}

// Enrol cài web.Auth: ghi "ô/mật khẩu/mã". Lỗi pgdb.ErrCommitUnknown đi kèm mã khôi phục, như bản thật.
func (f *fakeAuth) Enrol(_ context.Context, _ auth.Principal, box string, password, code logging.Secret, _ auth.Origin) (auth.Session, []logging.Secret, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enrols = append(f.enrols, box+"/"+password.Reveal()+"/"+code.Reveal())
	switch {
	case f.enrolErr == nil:
		return auth.Session{Token: "token-moi"}, recovery(), nil
	case errorsIsCommitUnknown(f.enrolErr):
		return auth.Session{}, recovery(), f.enrolErr
	}
	return auth.Session{}, nil, f.enrolErr
}

// RemoveTOTP cài web.Auth: ghi "tên/mật khẩu/mã".
func (f *fakeAuth) RemoveTOTP(_ context.Context, by auth.Principal, password, code logging.Secret, _ auth.Origin) (auth.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removes = append(f.removes, by.Actor+"/"+password.Reveal()+"/"+code.Reveal())
	if f.err != nil {
		return auth.Session{}, f.err
	}
	return auth.Session{Token: "token-moi"}, nil
}

// errorsIsCommitUnknown cho biết err có bọc pgdb.ErrCommitUnknown không.
func errorsIsCommitUnknown(err error) bool {
	return err != nil && strings.Contains(err.Error(), pgdb.ErrCommitUnknown.Error())
}

// withStep gắn cookie của bước chờ.
func withStep(r *http.Request) {
	r.AddCookie(&http.Cookie{Name: stepCookie, Value: "buoc-1"}) //nolint:gosec // G124: cookie của yêu cầu
}

// cookies trả cookie của phản hồi theo tên.
func cookies(w interface{ Result() *http.Response }) map[string]*http.Cookie {
	out := map[string]*http.Cookie{}
	res := w.Result()
	defer func() { _ = res.Body.Close() }()
	for _, c := range res.Cookies() {
		out[c.Name] = c
	}
	return out
}

// sessionOf đặt phiên "token-cu" là p.
func sessionOf(p auth.Principal) *fakeAuth {
	return &fakeAuth{sessions: map[logging.Secret]auth.Principal{"token-cu": p}}
}

// unenrolledAdmin là quản trị chưa có mã hai lớp.
func unenrolledAdmin() auth.Principal {
	return auth.UserPrincipal(auth.User{ID: uuid.New(), Login: "sep", NoSecondFactor: true},
		auth.NewRole(auth.RoleAdmin, nil, nil, true))
}

// TestWeb_PasswordThenCode: người có mã hai lớp gõ đúng mật khẩu thì KHÔNG nhận cookie phiên, chỉ cookie của bước chờ,
// và được chuyển tới trang hỏi mã; đường định tới đi cùng bước chờ.
func TestWeb_PasswordThenCode(t *testing.T) {
	t.Parallel()
	f := &fakeAuth{pending: "buoc-1"}
	w := serve(newHandler(t, f), request(t, http.MethodPost, "/login", credentials("/search?q=a")))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login/code" {
		t.Fatalf("= %d %q, muốn 303 /login/code", w.Code, w.Header().Get("Location"))
	}
	got := cookies(w)
	step := got[stepCookie]
	if len(got) != 1 || step == nil || step.Value != "buoc-1" || !step.HttpOnly || step.Path != "/" ||
		step.SameSite != http.SameSiteLaxMode || step.MaxAge != int(auth.StepLifetime.Seconds()) {
		t.Errorf("cookie = %v", w.Header().Values("Set-Cookie"))
	}
	if !slices.Equal(f.nexts, []string{"/search?q=a"}) {
		t.Errorf("next đưa cho Login = %q", f.nexts)
	}
}

// TestWeb_CodeStep: trang hỏi mã trả đúng trang cho từng kết quả; lần sai nào cũng in giờ máy chủ, và mã không bao giờ
// được in lại.
func TestWeb_CodeStep(t *testing.T) {
	t.Parallel()
	form := url.Values{"code": {"123456"}}

	t.Run("mở trang", func(t *testing.T) {
		t.Parallel()
		h := newHandler(t, &fakeAuth{})
		w := serve(h, request(t, http.MethodGet, "/login/code", nil, withStep))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `name="code"`) {
			t.Errorf("= %d %s", w.Code, w.Body)
		}
		w = serve(h, request(t, http.MethodGet, "/login/code", nil))
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
			t.Errorf("không cookie = %d %q, muốn 303 /login", w.Code, w.Header().Get("Location"))
		}
	})
	t.Run("đúng", func(t *testing.T) {
		t.Parallel()
		f := &fakeAuth{codeNext: "/search?q=a"}
		w := serve(newHandler(t, f), request(t, http.MethodPost, "/login/code", form, withStep))
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/search?q=a" {
			t.Fatalf("= %d %q", w.Code, w.Header().Get("Location"))
		}
		got := cookies(w)
		if s := got[cookie]; s == nil || s.Value != "token-moi" {
			t.Errorf("cookie phiên = %v", w.Header().Values("Set-Cookie"))
		}
		if s := got[stepCookie]; s == nil || s.MaxAge >= 0 {
			t.Errorf("cookie bước chờ chưa bị bỏ: %v", w.Header().Values("Set-Cookie"))
		}
		if !slices.Equal(f.codes, []string{"buoc-1/123456"}) {
			t.Errorf("CompleteLogin nhận %q", f.codes)
		}
	})
	t.Run("next lạ trong bước chờ", func(t *testing.T) {
		t.Parallel()
		f := &fakeAuth{codeNext: "//evil.example.com"}
		w := serve(newHandler(t, f), request(t, http.MethodPost, "/login/code", form, withStep))
		if w.Header().Get("Location") != "/alerts" {
			t.Errorf("Location = %q, muốn /alerts", w.Header().Get("Location"))
		}
	})
	t.Run("không có cookie", func(t *testing.T) {
		t.Parallel()
		f := &fakeAuth{}
		w := serve(newHandler(t, f), request(t, http.MethodPost, "/login/code", form))
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login?again=1" || len(f.codes) != 0 {
			t.Errorf("= %d %q, %d lần kiểm", w.Code, w.Header().Get("Location"), len(f.codes))
		}
	})
	t.Run("bước chờ đã hết", func(t *testing.T) {
		t.Parallel()
		h := newHandler(t, &fakeAuth{codeErr: auth.ErrNoStep})
		w := serve(h, request(t, http.MethodPost, "/login/code", form, withStep))
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login?again=1" {
			t.Fatalf("= %d %q", w.Code, w.Header().Get("Location"))
		}
		if s := cookies(w)[stepCookie]; s == nil || s.MaxAge >= 0 {
			t.Errorf("cookie bước chờ chưa bị bỏ: %v", w.Header().Values("Set-Cookie"))
		}
		w = serve(h, request(t, http.MethodGet, "/login?again=1", nil))
		if !strings.Contains(w.Body.String(), "Gõ lại mật khẩu") {
			t.Errorf("trang đăng nhập không nói vì sao: %s", w.Body)
		}
	})
	for name, tt := range map[string]struct {
		err       error
		status    int
		text, not string
	}{
		"mã sai":          {auth.ErrDenied, http.StatusUnauthorized, "Giờ máy chủ", "lệch"},
		"lệch giờ":        {auth.ErrClockSkew, http.StatusUnauthorized, "lệch nhau", ""},
		"phải chờ":        {&auth.ThrottledError{Wait: 90 * time.Second}, http.StatusTooManyRequests, "90 giây", ""},
		"PostgreSQL chết": {context.DeadlineExceeded, http.StatusServiceUnavailable, "Tạm thời", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHandler(t, &fakeAuth{codeErr: tt.err})
			w := serve(h, request(t, http.MethodPost, "/login/code", form, withStep))
			body := w.Body.String()
			if w.Code != tt.status || !strings.Contains(body, tt.text) || (tt.not != "" && strings.Contains(body, tt.not)) {
				t.Errorf("= %d %s", w.Code, body)
			}
			if strings.Contains(body, "123456") {
				t.Errorf("trang in lại mã: %s", body)
			}
			if _, ok := cookies(w)[cookie]; ok {
				t.Error("có cookie phiên dù chưa vào")
			}
		})
	}
}

// TestWeb_MustEnrollGoesToSetup: quản trị chưa có mã hai lớp bị đưa thẳng tới trang đăng ký; trang "của tôi" chỉ còn
// lối đăng ký và đổi mật khẩu; thanh đầu không có mục nào.
func TestWeb_MustEnrollGoesToSetup(t *testing.T) {
	t.Parallel()
	h := newHandler(t, sessionOf(unenrolledAdmin()))
	for _, path := range []string{"/alerts", "/admin", "/search", "/"} {
		w := serve(h, request(t, http.MethodGet, path, nil, signedIn))
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/me/totp" {
			t.Errorf("%s = %d %q, muốn 303 /me/totp", path, w.Code, w.Header().Get("Location"))
		}
	}
	code, _, body := page(t, h, "/me")
	if code != http.StatusOK || !strings.Contains(body, `href="/me/totp"`) || strings.Contains(body, "Phiên đang mở") ||
		strings.Contains(body, `href="/alerts"`) {
		t.Errorf("/me = %d %s", code, body)
	}
}

// TestWeb_EnrolPage: trang đăng ký có mã QR vẽ bằng SVG, khoá để gõ tay, ô niêm đi theo form và hai ô phải gõ. Không
// có script hay style viết trong trang, nên CSP không chặn gì.
func TestWeb_EnrolPage(t *testing.T) {
	t.Parallel()
	code, doc, body := page(t, newHandler(t, sessionOf(unenrolledAdmin())), "/me/totp")
	if code != http.StatusOK {
		t.Fatalf("= %d %s", code, body)
	}
	paths := elements(doc, "path")
	if len(elements(doc, "svg")) != 1 || len(paths) != 1 || !strings.HasPrefix(attr(paths[0], "d"), "M4 4h") {
		t.Errorf("không có mã QR bắt đầu ở góc trên trái (sau lề 4 ô): %s", body)
	}
	if !strings.Contains(body, "ABCD EFGH IJKL MNOP") || !strings.Contains(body, `value="`+sealed+`"`) ||
		!strings.Contains(body, `name="current"`) || !strings.Contains(body, `name="code"`) {
		t.Errorf("thiếu khoá, ô niêm hay ô nhập: %s", body)
	}
	if strings.Contains(body, "otpauth") || strings.Contains(body, " style=") {
		t.Errorf("địa chỉ otpauth chỉ được nằm trong mã QR: %s", body)
	}
	// Người đã có mã không đăng ký lại được từ đây.
	who := auth.UserPrincipal(auth.User{ID: uuid.New(), Login: "sep", HasTOTP: true}, auth.NewRole(auth.RoleAnalyst, nil, nil, true))
	w := serve(newHandler(t, sessionOf(who)), request(t, http.MethodGet, "/me/totp", nil, signedIn))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/me" {
		t.Errorf("đã có mã = %d %q, muốn 303 /me", w.Code, w.Header().Get("Location"))
	}
}

// enrolForm là form đăng ký.
func enrolForm() url.Values {
	return url.Values{"sealed": {sealed}, "current": {"mat khau dang dung"}, "code": {"123456"}}
}

// TestWeb_EnrolSubmit: đăng ký xong thì nhận phiên mới và thấy mười mã khôi phục; sai thì hiện lại ĐÚNG khoá đó, không
// sinh khoá mới (người dùng đã quét rồi); không biết đã ghi chưa thì vẫn hiện mã.
func TestWeb_EnrolSubmit(t *testing.T) {
	t.Parallel()
	post := func(t *testing.T, f *fakeAuth, form url.Values) (int, string, map[string]*http.Cookie) {
		t.Helper()
		f.sessions = map[logging.Secret]auth.Principal{"token-cu": unenrolledAdmin()}
		w := serve(newHandler(t, f), request(t, http.MethodPost, "/me/totp", form, signedIn))
		return w.Code, w.Body.String(), cookies(w)
	}
	t.Run("đúng", func(t *testing.T) {
		t.Parallel()
		f := &fakeAuth{}
		code, body, got := post(t, f, enrolForm())
		if code != http.StatusOK || !strings.Contains(body, "MAKHOI-PHUA\nMAKHOI-PHUB") || !strings.Contains(body, "MAKHOI-PHUJ") {
			t.Fatalf("= %d %s", code, body)
		}
		if s := got[cookie]; s == nil || s.Value != "token-moi" {
			t.Errorf("không nhận phiên mới: %v", got)
		}
		if !slices.Equal(f.enrols, []string{sealed + "/mat khau dang dung/123456"}) {
			t.Errorf("Enrol nhận %q", f.enrols)
		}
	})
	t.Run("không biết đã ghi chưa", func(t *testing.T) {
		t.Parallel()
		code, body, got := post(t, &fakeAuth{enrolErr: pgdb.ErrCommitUnknown}, enrolForm())
		if code != http.StatusServiceUnavailable || !strings.Contains(body, "MAKHOI-PHUA") || !strings.Contains(body, "Không chắc") {
			t.Errorf("= %d %s", code, body)
		}
		if len(got) != 0 {
			t.Errorf("không được đổi cookie: %v", got)
		}
	})
	for name, tt := range map[string]struct {
		err    error
		status int
		text   string
	}{
		"mã hay mật khẩu sai": {auth.ErrDenied, http.StatusUnprocessableEntity, "Giờ máy chủ"},
		"lệch giờ":            {auth.ErrClockSkew, http.StatusUnprocessableEntity, "lệch nhau"},
		"phải chờ":            {&auth.ThrottledError{Wait: time.Minute}, http.StatusTooManyRequests, "60 giây"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			code, body, got := post(t, &fakeAuth{enrolErr: tt.err}, enrolForm())
			if code != tt.status || !strings.Contains(body, tt.text) || !strings.Contains(body, "ABCD EFGH") {
				t.Errorf("= %d %s", code, body)
			}
			if strings.Contains(body, "mat khau dang dung") || len(got) != 0 {
				t.Errorf("trang in lại mật khẩu hay đổi cookie: %v %s", got, body)
			}
		})
	}
	t.Run("ô niêm đã hết hạn", func(t *testing.T) {
		t.Parallel()
		form := enrolForm()
		form.Set("sealed", "cu")
		code, body, _ := post(t, &fakeAuth{enrolErr: auth.ErrEnrolExpired}, form)
		if code != http.StatusUnprocessableEntity || !strings.Contains(body, "quét lại") || !strings.Contains(body, "ABCD EFGH") {
			t.Errorf("= %d %s", code, body)
		}
	})
	t.Run("đã bật rồi", func(t *testing.T) {
		t.Parallel()
		code, _, _ := post(t, &fakeAuth{enrolErr: auth.ErrEnrolled}, enrolForm())
		if code != http.StatusSeeOther {
			t.Errorf("= %d, muốn 303", code)
		}
	})
}

// TestWeb_RemoveTOTP: trang "của tôi" của người đã có mã hiện form gỡ; gỡ xong thì nhận phiên mới; bị từ chối thì ở lại
// và thấy vì sao.
func TestWeb_RemoveTOTP(t *testing.T) {
	t.Parallel()
	who := auth.UserPrincipal(auth.User{ID: uuid.New(), Login: "truc-1", HasTOTP: true},
		auth.NewRole(auth.RoleAnalyst, nil, nil, true))
	form := url.Values{"current": {"mat khau dang dung"}, "code": {"123456"}}

	code, _, body := page(t, newHandler(t, sessionOf(who)), "/me")
	if code != http.StatusOK || !strings.Contains(body, `action="/me/totp/remove"`) || strings.Contains(body, `href="/me/totp"`) {
		t.Errorf("/me của người có mã = %d %s", code, body)
	}
	_, _, body = page(t, newHandler(t, &fakeAuth{}), "/me")
	if !strings.Contains(body, `href="/me/totp"`) || strings.Contains(body, `action="/me/totp/remove"`) {
		t.Errorf("/me của người chưa có mã: %s", body)
	}

	f := sessionOf(who)
	w := serve(newHandler(t, f), request(t, http.MethodPost, "/me/totp/remove", form, signedIn))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/me?mfa=removed" || cookies(w)[cookie] == nil {
		t.Errorf("= %d %q %v", w.Code, w.Header().Get("Location"), w.Header().Values("Set-Cookie"))
	}
	if !slices.Equal(f.removes, []string{"truc-1/mat khau dang dung/123456"}) {
		t.Errorf("RemoveTOTP nhận %q", f.removes)
	}
	f = sessionOf(who)
	f.err = auth.ErrDenied
	w = serve(newHandler(t, f), request(t, http.MethodPost, "/me/totp/remove", form, signedIn))
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "Giờ máy chủ") || len(w.Result().Cookies()) != 0 {
		t.Errorf("sai mã = %d %s", w.Code, w.Body)
	}
	f = sessionOf(who)
	f.err = auth.ErrEmergency
	w = serve(newHandler(t, f), request(t, http.MethodPost, "/me/totp/remove", form, signedIn))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "tài khoản khẩn cấp") || len(w.Result().Cookies()) != 0 {
		t.Errorf("tài khoản khẩn cấp gỡ mã = %d %s", w.Code, w.Body)
	}
}
