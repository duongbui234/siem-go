//go:build integration

package web_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/health"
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
	folder := audit.NewFolder(audit.Writer(pool), slog.New(slog.DiscardHandler))
	site, err := web.New(web.Config{
		Auth: auth.NewAuthenticator(pool, folder), Alerts: alert.NewStore(pool), InstallID: install,
		Metrics: prometheus.NewRegistry(), Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := api.NewHandler(api.HandlerConfig{Web: site, Alerts: emptyStore{}, Triage: emptyStore{}, Denials: folder, Log: slog.New(slog.DiscardHandler)})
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
		actions = append(actions, r.Action+" "+r.Actor+" "+r.ClientIP+" "+string(r.Result))
	}
	want := []string{
		"auth.login truc-1 192.0.2.1 ok", "auth.logout truc-1 192.0.2.1 ok", "auth.login truc-1 192.0.2.1 ok",
		"auth.login truc-1 192.0.2.1 denied", // lần đăng nhập của người đã bị khoá
	}
	if !slices.Equal(actions, want) {
		t.Errorf("kiểm toán = %q, muốn %q", actions, want)
	}
}

// TestAccount_TwoBrowsers: hai trình duyệt của cùng một người. Đổi mật khẩu ở bên này thì bên kia bị về trang đăng
// nhập, bên này dùng tiếp bằng cookie mới; đóng phiên khác cũng vậy. Đi từ form tới PostgreSQL bằng siem_api.
func TestAccount_TwoBrowsers(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	me := func(cookie func(*http.Request)) (int, string) {
		w := serve(s.handler, request(t, http.MethodGet, "/me", nil, cookie))
		return w.Code, w.Body.String()
	}
	here, there := s.login(t), s.login(t)
	if _, body := me(here); strings.Count(body, "192.0.2.1") != 2 {
		t.Errorf("/me phải liệt kê hai phiên: %s", body)
	}

	form := url.Values{"current": {"mot cau khac cung dai"}, "password": {"con meo nho ngu tren mai nha"}, "again": {"con meo nho ngu tren mai nha"}}
	w := serve(s.handler, request(t, http.MethodPost, "/me/password", form, here))
	cookies := w.Result().Cookies()
	if w.Code != http.StatusSeeOther || len(cookies) != 1 {
		t.Fatalf("đổi mật khẩu = %d %s", w.Code, w.Body)
	}
	fresh := func(r *http.Request) { r.AddCookie(cookies[0]) }
	for name, cookie := range map[string]func(*http.Request){"trình duyệt kia": there, "cookie cũ bên này": here} {
		if code, _ := me(cookie); code != http.StatusSeeOther {
			t.Errorf("%s = %d, muốn về trang đăng nhập", name, code)
		}
	}
	if code, _ := me(fresh); code != http.StatusOK {
		t.Errorf("cookie mới = %d", code)
	}

	w = serve(s.handler, request(t, http.MethodPost, "/login", url.Values{"login": {"truc-1"}, "password": {"con meo nho ngu tren mai nha"}}))
	if len(w.Result().Cookies()) != 1 {
		t.Fatalf("đăng nhập bằng mật khẩu mới = %d", w.Code)
	}
	other := w.Result().Cookies()[0]
	if w := serve(s.handler, request(t, http.MethodPost, "/me/sessions/close", url.Values{}, fresh)); w.Code != http.StatusSeeOther {
		t.Fatalf("đóng phiên khác = %d %s", w.Code, w.Body)
	}
	if code, _ := me(func(r *http.Request) { r.AddCookie(other) }); code != http.StatusSeeOther {
		t.Errorf("phiên bị đóng = %d", code)
	}
	if code, _ := me(fresh); code != http.StatusOK {
		t.Errorf("phiên đang dùng = %d", code)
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

// TestAudit_RefusalsReachTheLog: qua đúng target api. Đăng nhập sai nhiều lần và người xem đòi nhận cảnh báo để lại
// dòng "denied"; tắt êm thì dòng tổng của phần đang cộng dồn được ghi (T-50).
func TestAudit_RefusalsReachTheLog(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dsn := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, dsn)
	admin, err := pgdb.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	store := auth.NewStore(admin)
	for name, role := range map[string]string{"truc-1": auth.RoleAnalyst, "xem-1": auth.RoleViewer} {
		hash, err := auth.HashPassword(name, "mot cau khac cung dai")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.CreateUser(ctx, name, role, hash); err != nil {
			t.Fatal(err)
		}
	}

	svc, err := api.New(ctx, api.Config{
		Install:     identity,
		PostgresDSN: testkit.PostgresDSNAs(t, dsn, "siem_api", testkit.PostgresServicePassword),
		ListenAddr:  "127.0.0.1:0",
		Web: func(deps api.WebDeps) (api.Web, error) {
			return web.New(web.Config{
				Auth: auth.NewAuthenticator(deps.DB, deps.Denials), Alerts: alert.NewStore(deps.DB), InstallID: identity.ID,
				Metrics: deps.Metrics, Log: deps.Log,
			})
		},
	}, slog.New(slog.DiscardHandler), prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("api.New: %v", err)
	}
	runCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		done <- svc.Run(runCtx, health.NewChecker(nil).Probe("api"))
		_ = svc.Close(context.WithoutCancel(runCtx))
	}()
	stopped := false
	shutdown := func() {
		if stopped {
			return
		}
		stopped = true
		stop()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run = %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("target không dừng")
		}
	}
	t.Cleanup(shutdown)

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// post gửi form tới target, trả mã và cookie. Chờ cổng mở và kho được kiểm ở lần đầu.
	post := func(path string, form url.Values, cookies ...*http.Cookie) (int, []*http.Cookie) {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("POST %s: target không sẵn sàng", path)
			}
			if svc.Addr() == nil {
				continue
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+svc.Addr().String()+path, strings.NewReader(form.Encode()))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for _, c := range cookies {
				req.AddCookie(c)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("POST %s: %v", path, err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusServiceUnavailable {
				continue // kho chưa được kiểm
			}
			return resp.StatusCode, resp.Cookies()
		}
	}

	code, cookies := post("/login", url.Values{"login": {"xem-1"}, "password": {"mot cau khac cung dai"}})
	if code != http.StatusSeeOther || len(cookies) != 1 {
		t.Fatalf("xem-1 đăng nhập = %d", code)
	}
	alertID := strings.Repeat("a", 64)
	if code, _ := post("/v1/alerts/"+alertID+"/ack", nil, cookies...); code != http.StatusForbidden {
		t.Errorf("người xem nhận cảnh báo = %d, muốn 403", code)
	}
	for range 8 {
		if code, _ := post("/login", url.Values{"login": {"truc-1"}, "password": {"mot cau sai nhung du dai"}}); code != http.StatusUnauthorized {
			t.Fatalf("sai mật khẩu = %d, muốn 401", code)
		}
	}

	// denied đếm dòng denied khớp điều kiện.
	denied := func(where string) int {
		t.Helper()
		var n int
		if err := admin.QueryRow(ctx, "SELECT count(*) FROM siem.audit_log WHERE result = 'denied' AND "+where).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := denied("action = 'alert.ack' AND actor = 'xem-1' AND object = '" + alertID + "'"); n != 1 {
		t.Errorf("%d dòng alert.ack bị từ chối, muốn 1", n)
	}
	if n := denied("action = 'auth.login' AND actor = 'truc-1'"); n != 5 {
		t.Errorf("trước khi tắt %d dòng, muốn 5 dòng riêng", n)
	}
	shutdown()
	if n := denied(`action = 'auth.login' AND actor = 'truc-1' AND detail LIKE '{"count":3,%'`); n != 1 {
		t.Errorf("%d dòng tổng mang số 3, muốn 1", n)
	}
}

// TestSession_PassiveDoesNotExtend: trang cảnh báo tự hỏi lại mãi vẫn hết hạn sau 60 phút không có người, và lần hỏi
// đầu tiên sau đó bị chuyển về trang đăng nhập. Đi từ trình duyệt tới PostgreSQL, nên cũng chứng minh siem_api đọc
// được danh sách và số đếm.
func TestSession_PassiveDoesNotExtend(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newStack(t)
	cookie := s.login(t)
	idle := func(minutes int) {
		t.Helper()
		if _, err := s.admin.Exec(ctx, "UPDATE siem.sessions SET last_seen_at = now() - make_interval(mins => $1)", minutes); err != nil {
			t.Fatal(err)
		}
	}
	get := func(target string) *httptest.ResponseRecorder {
		t.Helper()
		return serve(s.handler, request(t, http.MethodGet, target, nil, cookie))
	}

	idle(59)
	for range 4 {
		if w := get("/alerts/rows?status=new"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Không có cảnh báo nào.") {
			t.Fatalf("/alerts/rows = %d %s", w.Code, w.Body)
		}
	}
	var stillStale bool
	if err := s.admin.QueryRow(ctx, "SELECT last_seen_at < now() - interval '58 minutes' FROM siem.sessions").Scan(&stillStale); err != nil {
		t.Fatal(err)
	}
	if !stillStale {
		t.Error("tự hỏi lại đã kéo dài phiên")
	}

	idle(61)
	if w := get("/alerts/rows?status=new"); w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/login?next=") {
		t.Errorf("màn hình bỏ quên = %d %q, muốn về trang đăng nhập", w.Code, w.Header().Get("Location"))
	}

	// Người mở trang thì phiên được kéo dài: cùng 59 phút, /alerts ghi lại giờ.
	cookie = s.login(t)
	idle(59)
	if w := get("/alerts"); w.Code != http.StatusOK {
		t.Fatalf("/alerts = %d %s", w.Code, w.Body)
	}
	var fresh int
	if err := s.admin.QueryRow(ctx, "SELECT count(*) FROM siem.sessions WHERE last_seen_at > now() - interval '1 minute'").Scan(&fresh); err != nil {
		t.Fatal(err)
	}
	if fresh == 0 {
		t.Error("mở /alerts không kéo dài phiên")
	}
}
