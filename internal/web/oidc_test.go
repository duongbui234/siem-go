package web_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Seam: trang đăng nhập qua nhà cung cấp trên phần đăng nhập giả. Phép nhận ra người và nhà cung cấp thật nằm ở
// internal/auth; ở đây là cookie, chuyển hướng và câu nói cho người dùng.

// oidcCookie là tên cookie của một lượt đăng nhập qua nhà cung cấp ở bản cài của các bài.
const oidcCookie = "siem_oidc_5f3a90c1"

// oidcFake là phần OIDC của fakeAuth: bật hay tắt, kết quả bài đặt sẵn, và những gì trang đã đưa vào.
type oidcFake struct {
	sso       bool
	startErr  error
	finishErr error
	next      string // đường mà FinishOIDC trả, như thể đã cất cùng lượt
	pendStep  logging.Secret
	starts    []string
	backs     []auth.OIDCCallback
}

// OIDCEnabled cài web.Auth.
func (f *fakeAuth) OIDCEnabled() bool { return f.sso }

// StartOIDC cài web.Auth: chuyển tới một địa chỉ giả, bí mật trình duyệt "bi-mat".
func (f *fakeAuth) StartOIDC(_ context.Context, next string, _ auth.Origin) (auth.OIDCStart, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts = append(f.starts, next)
	if !f.sso {
		return auth.OIDCStart{}, auth.ErrNoProvider
	}
	if f.startErr != nil {
		return auth.OIDCStart{}, f.startErr
	}
	return auth.OIDCStart{URL: "https://id.example.org/auth?state=abc", Browser: "bi-mat"}, nil
}

// FinishOIDC cài web.Auth: ghi lại những gì nhận, trả finishErr, một bước chờ mã hay phiên "token-moi".
func (f *fakeAuth) FinishOIDC(_ context.Context, back auth.OIDCCallback, _ auth.Origin) (auth.OIDCLogin, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.backs = append(f.backs, back)
	if !f.sso {
		return auth.OIDCLogin{}, auth.ErrNoProvider
	}
	if f.finishErr != nil {
		return auth.OIDCLogin{}, f.finishErr
	}
	out := auth.OIDCLogin{Next: f.next}
	if f.pendStep != "" {
		out.Pending = f.pendStep
		return out, nil
	}
	out.Session = auth.Session{Token: "token-moi", Expires: time.Now().Add(auth.SessionLife)}
	return out, nil
}

// flowCookie gắn cookie của lượt vào một yêu cầu.
func flowCookie(r *http.Request) {
	r.AddCookie(&http.Cookie{Name: oidcCookie, Value: "bi-mat"}) //nolint:gosec // G124: cookie của yêu cầu, không có thuộc tính nào
}

// TestLogin_SSOLinkOnlyWhenEnabled: nút đăng nhập qua nhà cung cấp chỉ có khi bật, còn cả ở trang báo sai mật khẩu, và
// giữ đường sẽ tới.
func TestLogin_SSOLinkOnlyWhenEnabled(t *testing.T) {
	t.Parallel()
	off := serve(newHandler(t, &fakeAuth{}), request(t, http.MethodGet, "/login", nil))
	if strings.Contains(off.Body.String(), "/login/oidc") {
		t.Errorf("tắt OIDC mà trang vẫn có nút:\n%s", off.Body)
	}
	h := newHandler(t, &fakeAuth{sso: true, err: auth.ErrDenied})
	for name, w := range map[string]string{
		"mở trang":     serve(h, request(t, http.MethodGet, "/login?next=/rules", nil)).Body.String(),
		"sai mật khẩu": serve(h, request(t, http.MethodPost, "/login", credentials("/rules"))).Body.String(),
	} {
		if !strings.Contains(w, `href="/login/oidc?next=%2frules"`) {
			t.Errorf("%s: không có nút giữ next:\n%s", name, w)
		}
	}
}

// TestOIDC_StartSendsToProvider: /login/oidc ghi cookie của lượt (HttpOnly, Lax, sống đúng hạn lượt) rồi chuyển tới
// nhà cung cấp; next lạ bị thay bằng trang đầu ngay từ đây.
func TestOIDC_StartSendsToProvider(t *testing.T) {
	t.Parallel()
	f := &fakeAuth{sso: true}
	h := newHandler(t, f)
	w := serve(h, request(t, http.MethodGet, "/login/oidc?next=/rules", nil))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "https://id.example.org/auth?state=abc" {
		t.Fatalf("= %d %q", w.Code, w.Header().Get("Location"))
	}
	c := w.Result().Cookies()
	if len(c) != 1 || c[0].Name != oidcCookie || c[0].Value != "bi-mat" || !c[0].HttpOnly || c[0].Path != "/" ||
		c[0].SameSite != http.SameSiteLaxMode || c[0].MaxAge != int(auth.FlowLifetime.Seconds()) {
		t.Errorf("cookie = %v", w.Header().Values("Set-Cookie"))
	}
	serve(h, request(t, http.MethodGet, "/login/oidc?next=https://ke-xau.example/", nil))
	if diff := cmp.Diff([]string{"/rules", "/alerts"}, f.starts); diff != "" {
		t.Errorf("next đưa cho StartOIDC (-muốn +nhận):\n%s", diff)
	}
}

// TestOIDC_NextStaysInside_T49: đường quay lại sau đăng nhập qua nhà cung cấp không bao giờ ra khỏi trang, kể cả khi
// dòng cất trong bảng mang địa chỉ khác máy.
func TestOIDC_NextStaysInside_T49(t *testing.T) {
	t.Parallel()
	for next, want := range map[string]string{
		"/rules": "/rules", "": "/alerts", "//ke-xau.example/": "/alerts", `/\ke-xau.example`: "/alerts", "https://ke-xau.example/": "/alerts",
	} {
		f := &fakeAuth{sso: true, next: next}
		w := serve(newHandler(t, f), request(t, http.MethodGet, "/login/oidc/callback?state=s&code=c", nil, flowCookie))
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != want {
			t.Errorf("next %q: = %d %q, muốn 303 %q", next, w.Code, w.Header().Get("Location"), want)
		}
	}
}

// TestOIDC_CallbackCarriesFlow: lượt quay về đưa đúng state, code, error và cookie cho auth, đặt cookie phiên hay cookie
// bước chờ, và luôn bỏ cookie của lượt.
func TestOIDC_CallbackCarriesFlow(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		fake     oidcFake
		location string
		set      map[string]string // tên cookie → giá trị; "" là bỏ cookie
	}{
		"có phiên":   {oidcFake{sso: true}, "/alerts", map[string]string{oidcCookie: "", cookie: "token-moi"}},
		"còn chờ mã": {oidcFake{sso: true, pendStep: "buoc"}, "/login/code", map[string]string{oidcCookie: "", "siem_step_5f3a90c1": "buoc"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := &fakeAuth{oidcFake: tt.fake}
			w := serve(newHandler(t, f), request(t, http.MethodGet, "/login/oidc/callback?state=s1&code=c1", nil, flowCookie))
			got := map[string]string{}
			for _, c := range w.Result().Cookies() {
				got[c.Name] = c.Value
			}
			if w.Header().Get("Location") != tt.location {
				t.Errorf("Location = %q, muốn %q", w.Header().Get("Location"), tt.location)
			}
			if diff := cmp.Diff(tt.set, got); diff != "" {
				t.Errorf("cookie (-muốn +nhận):\n%s", diff)
			}
			want := []auth.OIDCCallback{{State: "s1", Code: "c1", Browser: "bi-mat"}}
			if diff := cmp.Diff(want, f.backs); diff != "" {
				t.Errorf("FinishOIDC nhận (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// TestOIDC_FailurePages: mỗi kiểu hỏng ra đúng mã và đúng câu; không câu nào nói lý do của lời từ chối, không lượt nào
// đặt cookie phiên, và cookie của lượt bị bỏ.
func TestOIDC_FailurePages(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		err    error
		status int
		text   string
	}{
		"lượt không còn":           {auth.ErrNoFlow, http.StatusBadRequest, "Bắt đầu lại"},
		"không có quyền":           {auth.ErrNoAccess, http.StatusForbidden, "Bạn không có quyền vào"},
		"lệch giờ":                 {auth.ErrTokenTime, http.StatusBadGateway, "lệch nhau"},
		"nhà cung cấp từ chối":     {auth.ErrProviderRefused, http.StatusBadGateway, "không được nhận"},
		"không tới được":           {auth.ErrProviderUnreachable, http.StatusServiceUnavailable, "Không tới được nhà cung cấp"},
		"PostgreSQL không trả lời": {context.DeadlineExceeded, http.StatusServiceUnavailable, "không tới được kho"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := &fakeAuth{sso: true, finishErr: tt.err}
			w := serve(newHandler(t, f), request(t, http.MethodGet, "/login/oidc/callback?state=s&code=c", nil, flowCookie))
			if w.Code != tt.status || !strings.Contains(w.Body.String(), tt.text) {
				t.Errorf("= %d %s; muốn %d có %q", w.Code, w.Body, tt.status, tt.text)
			}
			c := w.Result().Cookies()
			if len(c) != 1 || c[0].Name != oidcCookie || c[0].MaxAge >= 0 {
				t.Errorf("cookie = %v, muốn chỉ bỏ cookie của lượt", w.Header().Values("Set-Cookie"))
			}
		})
	}
}

// TestOIDC_DisabledHasNoPages: tắt OIDC thì hai đường trả 404 như không tồn tại.
func TestOIDC_DisabledHasNoPages(t *testing.T) {
	t.Parallel()
	h := newHandler(t, &fakeAuth{})
	for _, path := range []string{"/login/oidc", "/login/oidc/callback?state=s&code=c"} {
		if w := serve(h, request(t, http.MethodGet, path, nil)); w.Code != http.StatusNotFound {
			t.Errorf("%s = %d, muốn 404", path, w.Code)
		}
	}
}
