//go:build integration

package web_test

import (
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/web"
)

// Seam: trình duyệt → api.Handler → web → auth → PostgreSQL thật, đăng nhập bằng siem_api, qua một proxy để cắt được.

// stack là cổng có trang web trên một database đã migrate, có truc-1 (analyst).
type stack struct {
	handler *api.Handler
	admin   *pgxpool.Pool // tài khoản quản trị, không qua proxy
	store   *auth.Store   // người và vai trò, bằng tài khoản quản trị
	proxy   *testkit.Proxy
}

// newStack dựng stack.
func newStack(t *testing.T) stack {
	t.Helper()
	dsn := testkit.MigratedPostgres(t)
	admin, err := pgdb.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	store := auth.NewStore(admin)
	hash, err := auth.HashPassword("truc-1", "mot cau khac cung dai")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser(t.Context(), "truc-1", auth.RoleAnalyst, hash); err != nil {
		t.Fatal(err)
	}

	u, err := url.Parse(testkit.PostgresDSNAs(t, dsn, "siem_api", testkit.PostgresServicePassword).Reveal())
	if err != nil {
		t.Fatal(err)
	}
	proxy := testkit.NewProxy(t, u.Host)
	u.Host = proxy.Addr()
	pool, err := pgdb.Open(t.Context(), logging.Secret(u.String()))
	if err != nil {
		t.Fatalf("pool siem_api: %v", err)
	}
	t.Cleanup(pool.Close)
	site, err := web.New(web.Config{Auth: auth.NewAuthenticator(pool), InstallID: install, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	h, err := api.NewHandler(api.HandlerConfig{Web: site, Alerts: emptyStore{}, Triage: emptyStore{}, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return stack{handler: h, admin: admin, store: store, proxy: proxy}
}

// login đăng nhập truc-1 qua form và trả cách gắn cookie phiên vào yêu cầu sau.
func (s stack) login(t *testing.T) func(*http.Request) {
	t.Helper()
	w := serve(s.handler, request(t, http.MethodPost, "/login", credentials("")))
	cookies := w.Result().Cookies()
	if w.Code != http.StatusSeeOther || len(cookies) != 1 {
		t.Fatalf("đăng nhập = %d %s", w.Code, w.Body)
	}
	return func(r *http.Request) { r.AddCookie(cookies[0]) }
}

// TestSession_DisabledNextRequest_INV09: khoá người đang đăng nhập thì yêu cầu kế tiếp của họ đã bị đưa về trang đăng
// nhập; đăng xuất thì cookie cũ không dùng lại được. Đăng nhập và đăng xuất mỗi thứ một dòng kiểm toán.
func TestSession_DisabledNextRequest_INV09(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newStack(t)
	me := func(cookie func(*http.Request)) (int, string) {
		w := serve(s.handler, request(t, http.MethodGet, "/me", nil, cookie))
		return w.Code, w.Header().Get("Location")
	}

	first := s.login(t)
	if code, _ := me(first); code != http.StatusOK {
		t.Fatalf("/me = %d", code)
	}
	if w := serve(s.handler, request(t, http.MethodPost, "/logout", url.Values{}, first)); w.Code != http.StatusSeeOther {
		t.Fatalf("đăng xuất = %d", w.Code)
	}
	if code, to := me(first); code != http.StatusSeeOther || to != "/login?next=%2Fme" {
		t.Errorf("cookie sau đăng xuất = %d %q", code, to)
	}

	second := s.login(t)
	if _, err := s.store.SetDisabled(ctx, "truc-1", true); err != nil {
		t.Fatal(err)
	}
	if code, to := me(second); code != http.StatusSeeOther || to != "/login?next=%2Fme" {
		t.Errorf("sau khi khoá = %d %q, muốn về trang đăng nhập", code, to)
	}
	if w := serve(s.handler, request(t, http.MethodPost, "/login", credentials(""))); w.Code != http.StatusUnauthorized {
		t.Errorf("người bị khoá đăng nhập = %d, muốn 401", w.Code)
	}

	rows, err := audit.List(ctx, s.admin, 100)
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, r := range rows {
		actions = append(actions, r.Action+" "+r.Actor+" "+r.ClientIP)
	}
	want := []string{"auth.login truc-1 192.0.2.1", "auth.logout truc-1 192.0.2.1", "auth.login truc-1 192.0.2.1"}
	if !slices.Equal(actions, want) {
		t.Errorf("kiểm toán = %q, muốn %q", actions, want)
	}
}

// TestAuth_PostgresDown: PostgreSQL chết thì trang và REST trả 503, không bao giờ đưa về đăng nhập hay bỏ cookie;
// trang đăng nhập vẫn hiện; sống lại thì phiên cũ dùng tiếp được.
func TestAuth_PostgresDown(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	cookie := s.login(t)

	s.proxy.Cut()
	for name, tt := range map[string]struct {
		method, target string
		form           url.Values
	}{
		"trang":     {http.MethodGet, "/me", nil},
		"REST":      {http.MethodGet, "/v1/alerts", nil},
		"đăng nhập": {http.MethodPost, "/login", credentials("")},
		"đăng xuất": {http.MethodPost, "/logout", url.Values{}},
	} {
		w := serve(s.handler, request(t, tt.method, tt.target, tt.form, cookie))
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" || len(w.Result().Cookies()) != 0 {
			t.Errorf("%s khi PostgreSQL chết = %d %v, muốn 503 có Retry-After, không đụng cookie", name, w.Code, w.Header())
		}
	}
	for _, target := range []string{"/login", "/static/app.css"} {
		if w := serve(s.handler, request(t, http.MethodGet, target, nil, cookie)); w.Code != http.StatusOK {
			t.Errorf("%s khi PostgreSQL chết = %d, muốn 200", target, w.Code)
		}
	}

	s.proxy.Restore()
	if w := serve(s.handler, request(t, http.MethodGet, "/me", nil, cookie)); w.Code != http.StatusOK {
		t.Errorf("sau khi PostgreSQL trở lại = %d %s, muốn 200 với phiên cũ", w.Code, w.Body)
	}
}
