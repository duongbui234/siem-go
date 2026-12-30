package web_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/web"
)

// Seam: api.Handler có web.Site làm phần trang, với phần đăng nhập giả. Bài trên PostgreSQL thật ở
// web_integration_test.go.

// install là mã bản cài của các bài.
var install = uuid.MustParse("5f3a90c1-7b2e-4d51-9a0f-3c2b1a4d5e6f")

// cookie là tên cookie phiên của bản cài đó.
const cookie = "siem_session_5f3a90c1"

// fakeAuth là web.Auth giả: token nào có trong sessions là người đó; Login trả err đã đặt, hay phiên "token-moi".
type fakeAuth struct {
	mu       sync.Mutex
	sessions map[logging.Secret]auth.Principal
	err      error // lỗi của Login và Logout
	logins   []string
	logouts  []logging.Secret
	// sessionsAsked và peeks đếm số lần hỏi phiên có và không kéo dài.
	sessionsAsked, peeks int
	// Của trang "của tôi": phiên trả về, lỗi khi đọc chúng, token được giữ khi đóng, các lần đổi mật khẩu.
	list    []auth.SessionInfo
	listErr error
	kept    []logging.Secret
	changes []string
	mfaFake
	oidcFake
}

// Login cài web.Auth: phiên "token-moi", hay một bước chờ mã khi bài đặt pending.
func (f *fakeAuth) Login(_ context.Context, login string, password logging.Secret, next string, _ auth.Origin) (auth.SignIn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logins = append(f.logins, login+"/"+password.Reveal())
	f.nexts = append(f.nexts, next)
	if f.err != nil {
		return auth.SignIn{}, f.err
	}
	if f.pending != "" {
		return auth.SignIn{Pending: f.pending}, nil
	}
	return auth.SignIn{Session: auth.Session{Token: "token-moi", Expires: time.Now().Add(auth.SessionLife)}}, nil
}

// Session cài web.Auth.
func (f *fakeAuth) Session(_ context.Context, token logging.Secret) (auth.Principal, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessionsAsked++
	return f.sessions[token], nil
}

// Peek cài web.Auth.
func (f *fakeAuth) Peek(_ context.Context, token logging.Secret) (auth.Principal, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.peeks++
	return f.sessions[token], nil
}

// Logout cài web.Auth.
func (f *fakeAuth) Logout(_ context.Context, token logging.Secret, _ auth.Principal, _ auth.Origin) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logouts = append(f.logouts, token)
	return f.err
}

// Check cài web.Auth.
func (f *fakeAuth) Check(context.Context) error { return nil }

// emptyStore là kho cảnh báo rỗng, để đường REST trong bảng gọi được.
type emptyStore struct{}

// List cài api.Alerts.
func (emptyStore) List(context.Context, contract.Scope, alert.Status, alert.Position, int) ([]alert.Alert, error) {
	return nil, nil
}

// Get cài api.Alerts.
func (emptyStore) Get(context.Context, contract.Scope, string) (alert.Alert, error) {
	return alert.Alert{}, alert.ErrNotFound
}

// Acknowledge cài api.Triage.
func (emptyStore) Acknowledge(context.Context, api.Caller, string) (alert.Alert, error) {
	return alert.Alert{}, alert.ErrNotFound
}

// CloseAlert cài api.Triage.
func (emptyStore) CloseAlert(context.Context, api.Caller, string, alert.Verdict, string, []string) (alert.Alert, error) {
	return alert.Alert{}, alert.ErrNotFound
}

// principal dựng một người có vai trò dựng sẵn role, xem được sources (không đưa gì là mọi nguồn).
func principal(login, role string, sources ...string) auth.Principal {
	return auth.UserPrincipal(auth.User{ID: uuid.New(), Login: login}, auth.NewRole(role, nil, sources, true))
}

// newHandler dựng cổng có phần trang trên f, với một phiên "token-cu" của truc-1.
func newHandler(t *testing.T, f *fakeAuth) *api.Handler {
	t.Helper()
	return newHandlerOn(t, f, prometheus.NewRegistry())
}

// newHandlerOn là newHandler với metric ghi vào reg.
func newHandlerOn(t *testing.T, f *fakeAuth, reg prometheus.Registerer) *api.Handler {
	t.Helper()
	if f.sessions == nil {
		f.sessions = map[logging.Secret]auth.Principal{"token-cu": principal("truc-1", auth.RoleAnalyst)}
	}
	site, err := web.New(web.Config{
		Dashboards: &fakeDashboards{}, Coverage: noCoverage(),
		Sources: noSources(), Parsers: noParsers(), Health: noHealth(), People: noPeople(), Channels: noChannels(), Feeds: noFeeds(), Chain: noChain{},
		Rules:      api.NewRuleDesk(&fakeRules{}, nil, noDenials{}),
		Exceptions: noExceptions(),
		Auth:       f, Alerts: &fakeAlerts{}, Triage: &fakeTriage{}, History: &fakeHistory{}, Searches: &fakeSearches{}, InstallID: install, Metrics: reg,
		Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := api.NewHandler(api.HandlerConfig{Web: site, Alerts: emptyStore{}, Triage: emptyStore{}, Denials: noDenials{}, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// noDenials là api.Denials bỏ hết: bài của trang không xét kiểm toán.
type noDenials struct{}

// Denied cài api.Denials.
func (noDenials) Denied(context.Context, string, audit.Entry) {}

// request dựng một yêu cầu như từ trình duyệt ở http://localhost:8086. form khác nil thì là thân của một POST form.
func request(t *testing.T, method, target string, form url.Values, edit ...func(*http.Request)) *http.Request {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequestWithContext(t.Context(), method, target, body)
	r.Host = "localhost:8086"
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, f := range edit {
		f(r)
	}
	return r
}

// signedIn gắn cookie phiên của truc-1.
func signedIn(r *http.Request) {
	r.AddCookie(&http.Cookie{Name: cookie, Value: "token-cu"}) //nolint:gosec // G124: cookie của yêu cầu, không có thuộc tính nào
}

// serve chạy một yêu cầu qua h.
func serve(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// credentials là form đăng nhập đúng dạng.
func credentials(next string) url.Values {
	return url.Values{"login": {"truc-1"}, "password": {"mot cau khac cung dai"}, "next": {next}}
}

// TestLogin_Answers: form đăng nhập trả đúng trang cho từng kết quả, không bao giờ in lại mật khẩu, và mật khẩu chỉ
// được nhận từ thân.
func TestLogin_Answers(t *testing.T) {
	t.Parallel()
	t.Run("đúng", func(t *testing.T) {
		t.Parallel()
		f := &fakeAuth{}
		w := serve(newHandler(t, f), request(t, http.MethodPost, "/login", credentials("")))
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/alerts" {
			t.Fatalf("= %d %q, muốn 303 /alerts", w.Code, w.Header().Get("Location"))
		}
		c := w.Result().Cookies()
		if len(c) != 1 || c[0].Name != cookie || c[0].Value != "token-moi" || !c[0].HttpOnly || c[0].Path != "/" ||
			c[0].SameSite != http.SameSiteLaxMode || c[0].MaxAge != 12*60*60 {
			t.Errorf("cookie = %v", w.Header().Values("Set-Cookie"))
		}
		if want := []string{"truc-1/mot cau khac cung dai"}; strings.Join(f.logins, ",") != want[0] {
			t.Errorf("Login nhận %q", f.logins)
		}
	})

	for name, tt := range map[string]struct {
		err          error
		status       int
		text, header string
	}{
		"sai":             {auth.ErrDenied, http.StatusUnauthorized, "Sai tên hoặc mật khẩu", ""},
		"đang bận":        {auth.ErrBusy, http.StatusServiceUnavailable, "đang bận", "5"},
		"không biết ghi":  {pgdb.ErrCommitUnknown, http.StatusServiceUnavailable, "Không biết", "5"},
		"PostgreSQL chết": {context.DeadlineExceeded, http.StatusServiceUnavailable, "không tới được kho", "5"},
		// Quãng chờ làm tròn lên: bảo người ta đợi 2 giây khi còn 2,5 là bắt họ thử hỏng thêm một lần.
		"địa chỉ phải chờ": {&auth.ThrottledError{Wait: 2500 * time.Millisecond}, http.StatusTooManyRequests, "Đợi 3 giây", "3"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := serve(newHandler(t, &fakeAuth{err: tt.err}), request(t, http.MethodPost, "/login", credentials("")))
			body := w.Body.String()
			if w.Code != tt.status || !strings.Contains(body, tt.text) || w.Header().Get("Retry-After") != tt.header {
				t.Errorf("= %d, Retry-After %q, %s; muốn %d có %q", w.Code, w.Header().Get("Retry-After"), body, tt.status, tt.text)
			}
			if strings.Contains(body, "mot cau khac") || len(w.Result().Cookies()) != 0 {
				t.Errorf("in lại mật khẩu hay đặt cookie: %s", body)
			}
			if errors.Is(tt.err, auth.ErrDenied) && !strings.Contains(body, `value="truc-1"`) {
				t.Errorf("không giữ lại tên đã gõ: %s", body)
			}
		})
	}

	t.Run("mật khẩu trên địa chỉ bị bỏ qua", func(t *testing.T) {
		t.Parallel()
		f := &fakeAuth{}
		serve(newHandler(t, f), request(t, http.MethodPost, "/login?password=tren-dia-chi&login=ke-la", url.Values{}))
		if len(f.logins) != 1 || f.logins[0] != "/" {
			t.Errorf("Login nhận %q, muốn tên và mật khẩu rỗng", f.logins)
		}
	})
	t.Run("form quá lớn", func(t *testing.T) {
		t.Parallel()
		f := &fakeAuth{}
		big := url.Values{"login": {"truc-1"}, "password": {strings.Repeat("a", 9<<10)}}
		if w := serve(newHandler(t, f), request(t, http.MethodPost, "/login", big)); w.Code != http.StatusRequestEntityTooLarge || len(f.logins) != 0 {
			t.Errorf("= %d, %d lần đăng nhập; muốn 413 và không thử", w.Code, len(f.logins))
		}
	})
}

// TestLogin_Total: mỗi lần đăng nhập đếm đúng một lần theo kết quả, để thấy được một đợt đoán mật khẩu.
func TestLogin_Total(t *testing.T) {
	t.Parallel()
	reg := prometheus.NewRegistry()
	f := &fakeAuth{}
	h := newHandlerOn(t, f, reg)
	for _, err := range []error{
		nil, auth.ErrDenied, auth.ErrDenied, auth.ErrBusy, context.DeadlineExceeded,
		&auth.ThrottledError{Wait: time.Second},
	} {
		f.err = err
		serve(h, request(t, http.MethodPost, "/login", credentials("")))
	}
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, family := range families {
		if family.GetName() != "siem_login_total" {
			continue
		}
		for _, m := range family.GetMetric() {
			got[m.GetLabel()[0].GetValue()] = m.GetCounter().GetValue()
		}
	}
	want := map[string]float64{"ok": 1, "denied": 2, "busy": 1, "error": 1, "throttled": 1}
	if !maps.Equal(got, want) {
		t.Errorf("siem_login_total = %v, muốn %v", got, want)
	}
}

// TestLogin_NextStaysInside_T49: sau đăng nhập chỉ đi tới đường trong trang, kể cả với những cách viết mà trình duyệt
// hiểu thành máy khác.
func TestLogin_NextStaysInside_T49(t *testing.T) {
	t.Parallel()
	h := newHandler(t, &fakeAuth{})
	for next, want := range map[string]string{
		"":                        "/alerts",
		"/":                       "/",
		"/alerts/5ce1?x=1&y=%2F":  "/alerts/5ce1?x=1&y=%2F",
		"//evil.example":          "/alerts",
		`/\evil.example`:          "/alerts",
		"/\t/evil.example":        "/alerts",
		"/\n/evil.example":        "/alerts",
		"https://evil.example/":   "/alerts",
		"javascript:alert(1)":     "/alerts",
		"evil.example":            "/alerts",
		`\\evil.example`:          "/alerts",
		"/%2F%2Fevil.example/mot": "/%2F%2Fevil.example/mot", // %2F vẫn là đường trong trang
		// http.Redirect bỏ các đoạn "." và ".." SAU khi next được kiểm, nên những chuỗi này từng ra "/\evil.example",
		// thứ trình duyệt đọc là máy khác.
		`/./\evil.example`:    "/alerts",
		`/../\evil.example`:   "/alerts",
		`/a/../\evil.example`: "/alerts",
		`/alerts/x?q=a\b`:     `/alerts/x?q=a\b`, // "\" sau "?" không đổi được máy đích
	} {
		w := serve(h, request(t, http.MethodPost, "/login", credentials(next)))
		if got := w.Header().Get("Location"); got != want {
			t.Errorf("next %q → %q, muốn %q", next, got, want)
		}
	}
	// Trang đăng nhập cũng chỉ mang theo next đã lọc.
	w := serve(h, request(t, http.MethodGet, "/login?next=//evil.example", nil))
	if !strings.Contains(w.Body.String(), `name="next" value="/alerts"`) {
		t.Errorf("form mang next chưa lọc: %s", w.Body)
	}
}

// TestWeb_CrossSitePost_T49: yêu cầu đổi trạng thái do trang khác gửi bị 403 trước khi tới đăng nhập hay phiên.
func TestWeb_CrossSitePost_T49(t *testing.T) {
	t.Parallel()
	header := func(name, value string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set(name, value) }
	}
	for name, tt := range map[string]struct {
		edit    func(*http.Request)
		allowed bool
	}{
		"trang khác":               {header("Sec-Fetch-Site", "cross-site"), false},
		"cùng trang, khác cổng":    {header("Sec-Fetch-Site", "same-site"), false},
		"Origin lạ, máy cũ":        {header("Origin", "http://evil.example"), false},
		"Origin khác cổng, máy cũ": {header("Origin", "http://localhost:3000"), false},
		"chính trang này":          {header("Sec-Fetch-Site", "same-origin"), true},
		"Origin đúng":              {header("Origin", "http://localhost:8086"), true},
		"curl":                     {func(*http.Request) {}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := &fakeAuth{}
			h := newHandler(t, f)
			login := serve(h, request(t, http.MethodPost, "/login", credentials(""), tt.edit))
			logout := serve(h, request(t, http.MethodPost, "/logout", url.Values{}, signedIn, tt.edit))
			if tt.allowed {
				if login.Code != http.StatusSeeOther || logout.Code != http.StatusSeeOther || len(f.logins) != 1 || len(f.logouts) != 1 {
					t.Errorf("= %d, %d; muốn cả hai 303", login.Code, logout.Code)
				}
				return
			}
			if login.Code != http.StatusForbidden || logout.Code != http.StatusForbidden || len(f.logins)+len(f.logouts) != 0 {
				t.Errorf("= %d, %d, %d lần chạm đăng nhập; muốn 403 và không chạm", login.Code, logout.Code, len(f.logins)+len(f.logouts))
			}
		})
	}
}

// TestWeb_ForeignHost_T49: Host không phải tên loopback bị 421, kể cả khi Origin khớp nó (DNS rebinding).
func TestWeb_ForeignHost_T49(t *testing.T) {
	t.Parallel()
	for host, ok := range map[string]bool{
		"localhost":              true,
		"localhost:8086":         true,
		"LocalHost:8086":         true,
		"siem.localhost:8086":    true,
		"127.0.0.1:8087":         true,
		"[::1]:8086":             true,
		"[::1]":                  true,
		"evil.example":           false,
		"evil.example:8086":      false,
		"localhost.evil.example": false,
		"127.0.0.1.evil.example": false,
		"0.0.0.0:8086":           false,
		"10.0.0.5:8086":          false,
		"":                       false,
	} {
		f := &fakeAuth{}
		h := newHandler(t, f)
		change := func(r *http.Request) {
			r.Host = host
			r.Header.Set("Origin", "http://"+host)
		}
		w := serve(h, request(t, http.MethodPost, "/login", credentials(""), change))
		page := serve(h, request(t, http.MethodGet, "/login", nil, change))
		switch {
		case ok && (w.Code != http.StatusSeeOther || page.Code != http.StatusOK):
			t.Errorf("Host %q = %d, %d; muốn vào được", host, w.Code, page.Code)
		case !ok && (w.Code != http.StatusMisdirectedRequest || page.Code != http.StatusMisdirectedRequest || len(f.logins) != 0):
			t.Errorf("Host %q = %d, %d, %d lần đăng nhập; muốn 421", host, w.Code, page.Code, len(f.logins))
		}
	}
}

// TestWeb_CSPOnEveryRoute_T04: mọi phản hồi, của mọi đường trong bảng và cả trang lỗi, mang CSP không cho script viết
// trong trang, nosniff và không lưu đệm; tệp tĩnh có ETag và trả 304 khi trình duyệt đã có bản đúng.
func TestWeb_CSPOnEveryRoute_T04(t *testing.T) {
	t.Parallel()
	h := newHandler(t, &fakeAuth{})
	targets := [][2]string{
		{http.MethodGet, "/khong-co"},
		{http.MethodPut, "/me"},
		{http.MethodGet, "/static/khong-co.js"},
	}
	for _, route := range h.Routes() {
		method, path, _ := strings.Cut(route.Pattern, " ")
		targets = append(targets, [2]string{method, strings.NewReplacer("{$}", "", "{file}", "app.css", "{id}", "1").Replace(path)})
	}
	check := func(name string, w *httptest.ResponseRecorder) {
		t.Helper()
		csp := w.Header().Get("Content-Security-Policy")
		for _, part := range []string{"default-src 'none'", "script-src 'self'", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'self'"} {
			if !strings.Contains(csp, part) {
				t.Errorf("%s: CSP %q thiếu %q", name, csp, part)
			}
		}
		if strings.Contains(csp, "unsafe") || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: %v", name, w.Header())
		}
		if strings.Contains(w.Header().Get("Content-Type"), "text/html") {
			body := w.Body.String()
			if strings.Contains(body, "<script>") || strings.Contains(body, " style=") || strings.Contains(body, " onclick=") {
				t.Errorf("%s: trang có script hay style viết trong trang mà CSP sẽ chặn: %s", name, body)
			}
		}
	}
	for _, target := range targets {
		for _, edit := range []func(*http.Request){signedIn, func(*http.Request) {}} {
			var form url.Values
			if target[0] == http.MethodPost {
				form = url.Values{}
			}
			check(target[0]+" "+target[1], serve(h, request(t, target[0], target[1], form, edit)))
		}
	}
	check("Host lạ", serve(h, request(t, http.MethodGet, "/login", nil, func(r *http.Request) { r.Host = "evil.example" })))

	first := serve(h, request(t, http.MethodGet, "/static/app.css", nil))
	etag := first.Header().Get("ETag")
	if first.Code != http.StatusOK || etag == "" || first.Header().Get("Cache-Control") != "no-cache" ||
		!strings.HasPrefix(first.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("app.css = %d %v", first.Code, first.Header())
	}
	again := serve(h, request(t, http.MethodGet, "/static/app.css", nil, func(r *http.Request) { r.Header.Set("If-None-Match", etag) }))
	if again.Code != http.StatusNotModified || again.Body.Len() != 0 {
		t.Errorf("hỏi lại với ETag = %d, %d byte; muốn 304", again.Code, again.Body.Len())
	}
}

// TestWeb_EveryRouteSignedOut đi qua TỪNG đường của bảng mà không có phiên: đường cần đăng nhập chuyển về trang đăng
// nhập (GET thì nhớ chỗ định tới; POST thì nói phiên đã hết), và không chạm gì.
func TestWeb_EveryRouteSignedOut(t *testing.T) {
	t.Parallel()
	f := &fakeAuth{}
	h := newHandler(t, f)
	private := 0
	for _, route := range h.Routes() {
		if route.Perm == auth.Public {
			continue
		}
		private++
		method, path, _ := strings.Cut(route.Pattern, " ")
		target := strings.NewReplacer("{$}", "", "{id}", "1", "{search}", "2", "{kind}", "may").Replace(path)
		var form url.Values
		if method == http.MethodPost {
			form = url.Values{}
		}
		w := serve(h, request(t, method, target, form))
		if strings.HasPrefix(path, "/v1/") {
			// REST giữ nguyên câu trả lời của mình khi có trang web: client là chương trình.
			if w.Code != http.StatusUnauthorized || w.Header().Get("Content-Type") != "application/problem+json" {
				t.Errorf("%s = %d %s, muốn 401 problem+json", route.Pattern, w.Code, w.Header().Get("Content-Type"))
			}
			continue
		}
		want := "/login?expired=1"
		if method == http.MethodGet {
			want = "/login?next=" + url.QueryEscape(target)
			if target == "/" {
				want = "/login"
			}
		}
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != want {
			t.Errorf("%s = %d %q, muốn 303 %q", route.Pattern, w.Code, w.Header().Get("Location"), want)
		}
	}
	if private < 3 || len(f.logouts) != 0 {
		t.Errorf("%d đường cần đăng nhập, %d lần đăng xuất", private, len(f.logouts))
	}
	w := serve(h, request(t, http.MethodGet, "/login?expired=1", nil))
	if !strings.Contains(w.Body.String(), "chưa được ghi") {
		t.Errorf("trang đăng nhập không nói thao tác chưa được ghi: %s", w.Body)
	}
}

// TestWeb_MeAndLogout: trang "của tôi" nói đúng vai trò, quyền và nguồn; đăng xuất xoá phiên và bỏ cookie.
func TestWeb_MeAndLogout(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		who  auth.Principal
		want []string
	}{
		"mọi nguồn": {principal("truc-1", auth.RoleAnalyst), []string{"truc-1", "analyst", "xem cảnh báo, nhận và đóng cảnh báo, tìm sự kiện", "mọi nguồn"}},
		"giới hạn":  {principal("xem-1", auth.RoleViewer, "bastion", "web"), []string{"viewer", "<dd>xem cảnh báo, tìm sự kiện, xem sức khoẻ</dd>", "bastion, web"}},
		"rỗng":      {auth.UserPrincipal(auth.User{Login: "x"}, auth.NewRole("x", []string{}, []string{}, false)), []string{"không việc gì", "không nguồn nào"}},
		"thoát chữ": {principal("truc-2", auth.RoleViewer, "<img src=x>"), []string{"&lt;img src=x&gt;"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := &fakeAuth{sessions: map[logging.Secret]auth.Principal{"token-cu": tt.who}}
			w := serve(newHandler(t, f), request(t, http.MethodGet, "/me", nil, signedIn))
			for _, part := range tt.want {
				if !strings.Contains(w.Body.String(), part) {
					t.Errorf("= %d, thiếu %q: %s", w.Code, part, w.Body)
				}
			}
			if strings.Contains(w.Body.String(), "<img") {
				t.Errorf("chữ không được thoát: %s", w.Body)
			}
		})
	}

	f := &fakeAuth{}
	w := serve(newHandler(t, f), request(t, http.MethodPost, "/logout", url.Values{}, signedIn))
	c := w.Result().Cookies()
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" || len(c) != 1 || c[0].Name != cookie ||
		c[0].MaxAge >= 0 || len(f.logouts) != 1 || f.logouts[0] != "token-cu" {
		t.Errorf("đăng xuất = %d, cookie %v, logout %d", w.Code, w.Header().Values("Set-Cookie"), len(f.logouts))
	}
}

// TestWeb_CookiePerInstall: hai bản cài trên cùng localhost dùng hai tên cookie, nên trình duyệt giữ được cả hai phiên
// và bản này không đọc phiên của bản kia.
func TestWeb_CookiePerInstall(t *testing.T) {
	t.Parallel()
	f := &fakeAuth{}
	other := func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: "siem_session_0a1b2c3d", Value: "token-cu"}) //nolint:gosec // G124: cookie của yêu cầu
	}
	if w := serve(newHandler(t, f), request(t, http.MethodGet, "/me", nil, other)); w.Code != http.StatusSeeOther {
		t.Errorf("cookie của bản cài khác được nhận: %d", w.Code)
	}
	site, err := web.New(web.Config{
		Dashboards: &fakeDashboards{}, Coverage: noCoverage(),
		Sources: noSources(), Parsers: noParsers(), Health: noHealth(), People: noPeople(), Channels: noChannels(), Feeds: noFeeds(), Chain: noChain{},
		Rules:      api.NewRuleDesk(&fakeRules{}, nil, noDenials{}),
		Exceptions: noExceptions(),
		Auth:       f, Alerts: &fakeAlerts{}, Triage: &fakeTriage{}, History: &fakeHistory{}, Searches: &fakeSearches{},
		InstallID: uuid.MustParse("0a1b2c3d-0000-4000-8000-000000000000"),
		Metrics:   prometheus.NewRegistry(), Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := api.NewHandler(api.HandlerConfig{Web: site, Denials: noDenials{}, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	w := serve(h, request(t, http.MethodPost, "/login", credentials("")))
	if c := w.Result().Cookies(); len(c) != 1 || c[0].Name != "siem_session_0a1b2c3d" {
		t.Errorf("cookie = %v", w.Header().Values("Set-Cookie"))
	}
}

// TestNew_RequiresDependencies: thiếu phụ thuộc thì không dựng được, thay vì hỏng ở yêu cầu đầu tiên.
func TestNew_RequiresDependencies(t *testing.T) {
	t.Parallel()
	full := web.Config{
		Sources: noSources(), Health: noHealth(), Coverage: noCoverage(), People: noPeople(), Channels: noChannels(), Feeds: noFeeds(), Chain: noChain{},
		Rules:      api.NewRuleDesk(&fakeRules{}, nil, noDenials{}),
		Exceptions: noExceptions(),
		Auth:       &fakeAuth{}, Alerts: &fakeAlerts{}, Triage: &fakeTriage{}, History: &fakeHistory{}, InstallID: install,
		Metrics: prometheus.NewRegistry(), Log: slog.New(slog.DiscardHandler),
	}
	for name, edit := range map[string]func(*web.Config){
		"Auth":      func(c *web.Config) { c.Auth = nil },
		"Alerts":    func(c *web.Config) { c.Alerts = nil },
		"Triage":    func(c *web.Config) { c.Triage = nil },
		"History":   func(c *web.Config) { c.History = nil },
		"Feeds":     func(c *web.Config) { c.Feeds = nil },
		"Rules":     func(c *web.Config) { c.Rules = nil },
		"Sources":   func(c *web.Config) { c.Sources = nil },
		"InstallID": func(c *web.Config) { c.InstallID = uuid.Nil },
		"Log":       func(c *web.Config) { c.Log = nil },
		"Metrics":   func(c *web.Config) { c.Metrics = nil },
	} {
		c := full
		edit(&c)
		if _, err := web.New(c); err == nil {
			t.Errorf("thiếu %s mà không lỗi", name)
		}
	}
}

// TestWeb_CookieOverTLS_T49: cổng chạy TLS thì cookie phiên tên __Host-…, có Secure, nên trình duyệt không bao giờ gửi
// nó qua http và không trang nào ở tên con ghi đè được nó; cookie không có tiền tố thì không được đọc. Cả cookie bỏ
// phiên lúc đăng xuất cũng phải đủ thuộc tính: trình duyệt bỏ qua một Set-Cookie __Host- thiếu Secure, tức đăng xuất
// mà phiên vẫn nằm lại trong trình duyệt. Không có TLS thì tên như cũ và không Secure, để http://localhost dùng được.
// Cookie của bước chờ mã hai lớp theo cùng luật: token trong đó kèm một mã đúng thì đổi ra phiên.
func TestWeb_CookieOverTLS_T49(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name         string
		secure       bool
		want, refuse string
	}{
		{name: "TLS", secure: true, want: "__Host-" + cookie, refuse: cookie},
		{name: "http trên loopback", want: cookie, refuse: "__Host-" + cookie},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeAuth{sessions: map[logging.Secret]auth.Principal{"token-cu": principal("truc-1", auth.RoleAnalyst)}}
			site, err := web.New(web.Config{
				Dashboards: &fakeDashboards{}, Coverage: noCoverage(),
				Sources: noSources(), Parsers: noParsers(), Health: noHealth(), People: noPeople(), Channels: noChannels(), Feeds: noFeeds(), Chain: noChain{},
				Rules: api.NewRuleDesk(&fakeRules{}, nil, noDenials{}), Exceptions: noExceptions(),
				Auth: f, Alerts: &fakeAlerts{}, Triage: &fakeTriage{}, History: &fakeHistory{}, Searches: &fakeSearches{},
				InstallID: install, Secure: tt.secure, Metrics: prometheus.NewRegistry(), Log: slog.New(slog.DiscardHandler),
			})
			if err != nil {
				t.Fatal(err)
			}
			h, err := api.NewHandler(api.HandlerConfig{Web: site, Alerts: emptyStore{}, Triage: emptyStore{}, Denials: noDenials{}, Log: slog.New(slog.DiscardHandler)})
			if err != nil {
				t.Fatal(err)
			}
			// check xét mọi thuộc tính của cookie duy nhất trong một phản hồi.
			check := func(t *testing.T, w *httptest.ResponseRecorder, deleting bool) {
				t.Helper()
				c := w.Result().Cookies()
				if len(c) != 1 || c[0].Name != tt.want || c[0].Secure != tt.secure || !c[0].HttpOnly || c[0].Path != "/" ||
					c[0].Domain != "" || c[0].SameSite != http.SameSiteLaxMode || (c[0].MaxAge < 0) != deleting {
					t.Errorf("Set-Cookie = %q", w.Header().Values("Set-Cookie"))
				}
			}
			check(t, serve(h, request(t, http.MethodPost, "/login", credentials(""))), false)

			with := func(name string) func(*http.Request) {
				return func(r *http.Request) {
					r.AddCookie(&http.Cookie{Name: name, Value: "token-cu"}) //nolint:gosec // G124: cookie của yêu cầu
				}
			}
			if w := serve(h, request(t, http.MethodGet, "/me", nil, with(tt.want))); w.Code != http.StatusOK {
				t.Errorf("phiên trong cookie %s = %d, muốn 200", tt.want, w.Code)
			}
			if w := serve(h, request(t, http.MethodGet, "/me", nil, with(tt.refuse))); w.Code != http.StatusSeeOther {
				t.Errorf("phiên trong cookie %s = %d, muốn chuyển tới đăng nhập", tt.refuse, w.Code)
			}
			check(t, serve(h, request(t, http.MethodPost, "/logout", url.Values{}, with(tt.want))), true)

			// Tài khoản có mã hai lớp: đăng nhập chỉ đặt cookie bước chờ, chưa đặt cookie phiên.
			prefix := strings.TrimSuffix(tt.want, cookie)
			want, refuse := prefix+stepCookie, strings.TrimSuffix(tt.refuse, cookie)+stepCookie
			f.pending = "buoc-1"
			w := serve(h, request(t, http.MethodPost, "/login", credentials("")))
			if c := w.Result().Cookies(); len(c) != 1 || c[0].Name != want || c[0].Secure != tt.secure || !c[0].HttpOnly ||
				c[0].Path != "/" || c[0].Domain != "" {
				t.Errorf("Set-Cookie của bước chờ = %q, muốn %s", w.Header().Values("Set-Cookie"), want)
			}
			if w := serve(h, request(t, http.MethodGet, "/login/code", nil, with(want))); w.Code != http.StatusOK {
				t.Errorf("bước chờ trong cookie %s = %d, muốn 200", want, w.Code)
			}
			if w := serve(h, request(t, http.MethodGet, "/login/code", nil, with(refuse))); w.Code != http.StatusSeeOther {
				t.Errorf("bước chờ trong cookie %s = %d, muốn chuyển tới đăng nhập", refuse, w.Code)
			}
		})
	}
}
