//go:build integration

package web_test

import (
	"context"
	"io"
	"iter"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"golang.org/x/net/html"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/dashboard"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/health"
	installpkg "github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
	"github.com/duongbui234/siem-go/internal/web"
)

// Seam: trình duyệt → api.Handler → web → auth → PostgreSQL thật, đăng nhập bằng siem_api, qua một proxy để cắt được.

// stack là cổng có trang web trên một database đã migrate, có truc-1 (analyst). searches chỉ chạy câu khi bài gọi Run.
type stack struct {
	handler *api.Handler
	admin   *pgxpool.Pool // tài khoản quản trị, không qua proxy
	store   *auth.Store   // người và vai trò, bằng tài khoản quản trị
	proxy   *testkit.Proxy

	searches *search.Service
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
	keys := auth.NewAuthenticator(pool, folder, installKey(t), nil)
	limits := search.DefaultLimits(installpkg.Lab)
	limits.PageRows = 2 // ba sự kiện của kho giả thành hai trang
	searches, err := search.New(search.Config{
		DB: pool, Store: query.Store{Scanner: threeEvents{}}, Lookup: emptyScanner{}, Owners: keys, Limits: limits,
		Log: slog.New(slog.DiscardHandler), Metrics: prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := dashboard.LoadProfiles(content.Profiles, "profiles")
	if err != nil {
		t.Fatal(err)
	}
	// Chỉ có trang hồ sơ, chạy thật trên kho giả: /dashboards/… vẫn không có trang nào.
	boards, err := dashboard.New(dashboard.Config{
		Profiles: profiles, Reader: search.Reader{Store: query.Store{Scanner: threeEvents{}}, Limits: limits},
		Seen: fakeSeen{}, Audit: &auditLog{}, Lane: 1, Log: slog.New(slog.DiscardHandler), Metrics: prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(boards.Close)
	site, err := web.New(web.Config{
		Dashboards: boards, Coverage: noCoverage(),
		Auth: keys, Alerts: alert.NewStore(pool), Triage: api.NewTriage(pool), History: audit.NewReader(pool),
		Searches: searches, Rules: api.NewRuleDesk(api.NewRules(pool), searches, noDenials{}),
		Exceptions: api.NewExceptionDesk(api.NewExceptions(pool), api.NewRules(pool), alert.NewStore(pool), noDenials{}),
		Sources:    noSources(), Parsers: noParsers(), Health: noHealth(), People: auth.NewDirectory(pool, folder), Chain: audit.NewChecker(pool, 0), Channels: noChannels(), Feeds: noFeeds(),
		InstallID: install, Metrics: prometheus.NewRegistry(), Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := api.NewHandler(api.HandlerConfig{
		Web: site, Alerts: emptyStore{}, Triage: emptyStore{}, Searches: searches, Denials: folder, Key: keys.Key, Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	return stack{handler: h, admin: admin, store: store, proxy: proxy, searches: searches}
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

	metrics := prometheus.NewRegistry()
	svc, err := api.New(ctx, api.Config{
		Install:     identity,
		PostgresDSN: testkit.PostgresDSNAs(t, dsn, "siem_api", testkit.PostgresServicePassword),
		ListenAddr:  "127.0.0.1:0",
		InstallKey:  logging.Secret(strings.Repeat("1ab0", 16)), // api đòi nó để ký con trỏ; bài này không lật trang
		Events:      noEvents,
		// Bài này không mở trang nguồn, sức khoẻ hay dashboard; các kho giả chỉ để api dựng được phần trang.
		Sources: func(*pgxpool.Pool) api.SourceStore { return &fakeSources{} },
		Health:  func(*pgxpool.Pool) api.HealthStore { return fakeHealth{} },
		Parsers: func(*pgxpool.Pool) api.ParserStore { return emptyParserStore{} },
		UserPages: func(*pgxpool.Pool) dashboard.UserPages {
			return &pageShelf{rows: map[string]dashboard.Stored{}}
		},
		Web: func(deps api.WebDeps) (api.Web, error) {
			return web.New(web.Config{
				Dashboards: &fakeDashboards{}, Coverage: noCoverage(),
				Auth: auth.NewAuthenticator(deps.DB, deps.Denials, installKey(t), nil), Alerts: alert.NewStore(deps.DB),
				Triage: api.NewTriage(deps.DB), History: audit.NewReader(deps.DB), InstallID: identity.ID,
				Searches: deps.Searches, Metrics: deps.Metrics, Log: deps.Log, Rules: deps.Rules, Exceptions: deps.Exceptions, Sources: deps.Sources, Health: deps.Health,
				Parsers: deps.Parsers,
				Chain:   audit.NewChecker(deps.DB, time.Minute), People: auth.NewDirectory(deps.DB, deps.Denials), Channels: noChannels(), Feeds: noFeeds(),
			})
		},
	}, slog.New(slog.DiscardHandler), metrics)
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
	pageID := strings.Repeat("b", 64)
	if code, _ := post("/alerts/"+pageID+"/ack", url.Values{}, cookies...); code != http.StatusForbidden {
		t.Errorf("người xem gửi thẳng form nhận = %d, muốn 403", code)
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
	if n := denied("action = 'alert.ack' AND actor = 'xem-1' AND object = '" + pageID + "'"); n != 1 {
		t.Errorf("%d dòng cho form nhận bị từ chối, muốn 1", n)
	}
	if n := denied("action = 'auth.login' AND actor = 'truc-1'"); n != 5 {
		t.Errorf("trước khi tắt %d dòng, muốn 5 dòng riêng", n)
	}
	// Người vận hành thấy được thời gian ghi kiểm toán ở /metrics của target.
	families, err := metrics.Gather()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(families, func(f *dto.MetricFamily) bool {
		return f.GetName() == "siem_audit_append_seconds" && f.GetMetric()[0].GetHistogram().GetSampleCount() > 0
	}) {
		t.Error("target không phơi siem_audit_append_seconds")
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

// raise ghi một cảnh báo mới từ sources, thực thể là địa chỉ ip, và trả mã của nó.
func (s stack) raise(t *testing.T, ip string, sources ...string) string {
	t.Helper()
	at := time.Now().UTC().Truncate(time.Minute)
	id, _, err := alert.NewStore(s.admin).Record(t.Context(), testkit.InstallID, alert.Firing{
		RuleID: "do-mat-khau", RuleVersion: 1, RuleName: "Dò mật khẩu SSH", Severity: alert.SeverityHigh,
		RuleQuery:   "class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip | where lan >= 10",
		Entity:      []ids.EntityField{{Name: "src_endpoint.ip", Value: ip}},
		WindowStart: at, WindowEnd: at.Add(5 * time.Minute),
		EventCount: 12, FirstEventTime: at, LastEventTime: at.Add(time.Minute), SourceIDs: sources,
	})
	if err != nil {
		t.Fatalf("ghi cảnh báo: %v", err)
	}
	return id.String()
}

// addUser tạo người login mang vai trò role, cùng mật khẩu với truc-1, và trả cách gắn phiên của họ vào yêu cầu.
func (s stack) addUser(t *testing.T, login, role string) func(*http.Request) {
	t.Helper()
	form := credentials("")
	form.Set("login", login)
	hash, err := auth.HashPassword(login, "mot cau khac cung dai")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.CreateUser(t.Context(), login, role, hash); err != nil {
		t.Fatal(err)
	}
	w := serve(s.handler, request(t, http.MethodPost, "/login", form))
	cookies := w.Result().Cookies()
	if w.Code != http.StatusSeeOther || len(cookies) != 1 {
		t.Fatalf("đăng nhập %s = %d %s", login, w.Code, w.Body)
	}
	return func(r *http.Request) { r.AddCookie(cookies[0]) }
}

// alertActions trả các dòng kiểm toán đổi cảnh báo, dạng "thao-tác người đối-tượng địa-chỉ".
func (s stack) alertActions(t *testing.T) []string {
	t.Helper()
	rows, err := audit.List(t.Context(), s.admin, 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		if strings.HasPrefix(r.Action, "alert.") {
			out = append(out, strings.Join([]string{r.Action, r.Actor, r.Object, r.ClientIP}, " "))
		}
	}
	return out
}

// TestWeb_WorksWithoutScript đi hết luồng qua HTTP thật bằng http.Client có kho cookie, tức một trình duyệt không chạy
// JavaScript: đăng nhập, mở cảnh báo từ danh sách, nhận, đóng. Mọi địa chỉ lấy từ chính trang trước, như người bấm.
func TestWeb_WorksWithoutScript(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	id := s.raise(t, "45.9.1.2", "bastion")
	server := httptest.NewServer(s.handler)
	t.Cleanup(server.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := server.Client()
	client.Jar = jar

	// visit đi tới path (form khác nil là POST) và trả cây HTML của trang cuối sau chuyển hướng.
	visit := func(path string, form url.Values) *html.Node {
		t.Helper()
		method, body := http.MethodGet, io.Reader(nil)
		if form != nil {
			method, body = http.MethodPost, strings.NewReader(form.Encode())
		}
		req, err := http.NewRequestWithContext(t.Context(), method, server.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		doc, err := html.Parse(resp.Body)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s %s = %d, %v", method, path, resp.StatusCode, err)
		}
		return doc
	}

	list := visit("/login", credentials(""))
	var link string
	for _, body := range elements(list, "tbody") {
		for _, a := range elements(body, "a") {
			if href := attr(a, "href"); strings.HasPrefix(href, "/alerts/") { // dòng còn có liên kết tới hồ sơ
				link = href
			}
		}
	}
	if link != "/alerts/"+id {
		t.Fatalf("đăng nhập xong, đường trong danh sách = %q", link)
	}
	page := visit(link, nil)
	if got := forms(page); !slices.Equal(got, []string{"/search", link + "/ack", link + "/close"}) {
		t.Fatalf("form = %q", got)
	}
	// Bấm vào địa chỉ trong cảnh báo ra hồ sơ của nó, có lại chính cảnh báo này.
	const profile = "/profiles/ip?v=45.9.1.2"
	if !slices.ContainsFunc(elements(page, "a"), func(a *html.Node) bool { return attr(a, "href") == profile }) {
		t.Fatalf("trang cảnh báo không có liên kết %s", profile)
	}
	entity := visit(profile, nil)
	if !slices.ContainsFunc(elements(entity, "a"), func(a *html.Node) bool { return attr(a, "href") == link }) {
		t.Fatalf("hồ sơ không nêu cảnh báo %s: %s", id, mainText(entity))
	}
	// Nút "Xem sự kiện" cũng là form thường: không JavaScript vẫn đặt được câu và tới trang của nó.
	if shown := mainText(visit("/search", url.Values{"alert": {id}})); !strings.Contains(shown, "Trang tìm kiếm") {
		t.Fatalf("bấm Xem sự kiện ra trang: %s", shown)
	}
	page = visit(link+"/ack", url.Values{})
	if got := forms(page); !slices.Equal(got, []string{"/search", link + "/close"}) || !strings.Contains(mainText(page), "Đã nhận") {
		t.Fatalf("sau khi nhận: form %q, %s", got, mainText(page))
	}
	page = visit(link+"/close", url.Values{"verdict": {"false_positive"}, "note": {"máy quét nội bộ\r\nđã hỏi đội hạ tầng"}})
	shown := mainText(page)
	for _, part := range []string{"Đã đóng", "bởi truc-1: Báo nhầm", "máy quét nội bộ đã hỏi đội hạ tầng"} {
		if !strings.Contains(shown, part) {
			t.Errorf("sau khi đóng thiếu %q: %s", part, shown)
		}
	}
	if got := forms(page); !slices.Equal(got, []string{"/search"}) {
		t.Errorf("cảnh báo đã đóng còn form %q, muốn chỉ nút xem sự kiện", got)
	}

	stored, err := alert.NewStore(s.admin).Get(t.Context(), contract.AllSources(), id)
	if err != nil || stored.Note != "máy quét nội bộ\nđã hỏi đội hạ tầng" || stored.Verdict != alert.FalsePositive {
		t.Errorf("kho giữ %q %q, %v", stored.Verdict, stored.Note, err)
	}
	want := []string{"alert.ack truc-1 " + id + " 127.0.0.1", "alert.close truc-1 " + id + " 127.0.0.1"}
	if got := s.alertActions(t); !slices.Equal(got, want) {
		t.Errorf("kiểm toán = %q, muốn %q", got, want)
	}
}

// TestWeb_CloseConcurrently: hai người đóng cùng lúc với hai kết luận khác nhau. Đúng một người được; người kia nhận
// 409 kèm trang nói ai đã đóng và là gì. Mỗi cảnh báo đúng một dòng kiểm toán. Lặp vài lần để hai yêu cầu có dịp chen
// nhau thật.
func TestWeb_CloseConcurrently(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	people := []struct {
		login, verdict, name string
		cookie               func(*http.Request)
	}{
		{"truc-1", "true_positive", "Đúng là tấn công", s.login(t)},
		{"truc-2", "benign", "Việc thật nhưng vô hại", s.addUser(t, "truc-2", auth.RoleAnalyst)},
	}
	const rounds = 5
	for round := range rounds {
		id := s.raise(t, "45.9.1."+strconv.Itoa(round+1), "bastion")
		var wg sync.WaitGroup
		responses := make([]*httptest.ResponseRecorder, len(people))
		requests := make([]*http.Request, len(people))
		for i, p := range people {
			requests[i] = request(t, http.MethodPost, "/alerts/"+id+"/close", url.Values{"verdict": {p.verdict}}, p.cookie)
		}
		for i := range people {
			wg.Go(func() { responses[i] = serve(s.handler, requests[i]) })
		}
		wg.Wait()

		winner := slices.IndexFunc(responses, func(w *httptest.ResponseRecorder) bool { return w.Code == http.StatusSeeOther })
		if winner < 0 || responses[1-winner].Code != http.StatusConflict {
			t.Fatalf("lượt %d: %d và %d, muốn một 303 và một 409", round, responses[0].Code, responses[1].Code)
		}
		doc, err := html.Parse(responses[1-winner].Body)
		if err != nil {
			t.Fatal(err)
		}
		want := people[winner].login + " đã đóng cảnh báo này"
		if shown := mainText(doc); !strings.Contains(shown, want) || !strings.Contains(shown, "kết luận “"+people[winner].name+"”") {
			t.Errorf("lượt %d: người thua thấy %s", round, shown)
		}
	}
	if got := s.alertActions(t); len(got) != rounds {
		t.Errorf("kiểm toán có %d dòng đổi cảnh báo, muốn %d: %q", len(got), rounds, got)
	}
}

// TestAlerts_AllSourcesRequired_Nano16: trên web, người trực chỉ được nguồn bastion không thấy cảnh báo góp từ bastion
// và web ở số đếm, danh sách, URL, nhận hay đóng; cảnh báo chỉ từ bastion thì dùng được như thường.
func TestAlerts_AllSourcesRequired_Nano16(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newStack(t)
	if _, err := s.admin.Exec(ctx, "INSERT INTO siem.sources (source_id, parser) VALUES ('bastion', 'sshd'), ('web', 'sshd')"); err != nil {
		t.Fatal(err)
	}
	if err := s.store.CreateRole(ctx, "truc-bastion", auth.RoleAnalyst, []string{"bastion"}); err != nil {
		t.Fatal(err)
	}
	cookie := s.addUser(t, "truc-3", "truc-bastion")
	both, one := s.raise(t, "45.9.1.2", "bastion", "web"), s.raise(t, "45.9.1.3", "bastion")

	list := serve(s.handler, request(t, http.MethodGet, "/alerts", nil, cookie))
	if body := list.Body.String(); list.Code != http.StatusOK || strings.Contains(body, both) || !strings.Contains(body, one) ||
		!strings.Contains(body, `Mới <span class="count">1</span>`) {
		t.Errorf("danh sách = %d %s", list.Code, list.Body)
	}
	for _, tt := range []struct {
		method, path string
		form         url.Values
	}{
		{http.MethodGet, "/alerts/" + both, nil},
		{http.MethodPost, "/alerts/" + both + "/ack", url.Values{}},
		{http.MethodPost, "/alerts/" + both + "/close", url.Values{"verdict": {"benign"}}},
	} {
		w := serve(s.handler, request(t, tt.method, tt.path, tt.form, cookie))
		if w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "45.9.1.2") {
			t.Errorf("%s %s = %d %s, muốn 404", tt.method, tt.path, w.Code, w.Body)
		}
	}
	stored, err := alert.NewStore(s.admin).Get(ctx, contract.AllSources(), both)
	if err != nil || stored.Status != alert.StatusNew {
		t.Errorf("cảnh báo ngoài phạm vi đã đổi: %q, %v", stored.Status, err)
	}
	if w := serve(s.handler, request(t, http.MethodPost, "/alerts/"+one+"/ack", url.Values{}, cookie)); w.Code != http.StatusSeeOther {
		t.Errorf("nhận cảnh báo trong phạm vi = %d %s", w.Code, w.Body)
	}
	if got, want := s.alertActions(t), []string{"alert.ack truc-3 " + one + " 192.0.2.1"}; !slices.Equal(got, want) {
		t.Errorf("kiểm toán = %q, muốn %q", got, want)
	}
}

// TestWeb_TimeZoneFromInstall: múi giờ đi cùng câu tra phiên (chạy bằng siem_api), nên đổi nó là trang kế đã đúng, không
// phải đăng nhập lại hay khởi động lại.
func TestWeb_TimeZoneFromInstall(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	id := s.raise(t, "45.9.1.2", "bastion")
	cookie := s.login(t)
	shown := func() string {
		t.Helper()
		w := serve(s.handler, request(t, http.MethodGet, "/alerts/"+id, nil, cookie))
		doc, err := html.Parse(w.Body) // html/template viết "+" thành "&#43;": đọc chữ, không đọc byte
		if err != nil || w.Code != http.StatusOK {
			t.Fatalf("= %d %v", w.Code, err)
		}
		return mainText(doc)
	}
	if body := shown(); !strings.Contains(body, " +00:00") {
		t.Errorf("bảng siem.install trống: trang không ghi +00:00: %s", body)
	}
	if _, err := s.admin.Exec(t.Context(), "INSERT INTO siem.install (install_id, profile, time_zone) VALUES ($1, 'lab', 'Asia/Ho_Chi_Minh')", testkit.InstallID); err != nil {
		t.Fatal(err)
	}
	for zone, offset := range map[string]string{"Asia/Ho_Chi_Minh": " +07:00", "Asia/Kolkata": " +05:30"} {
		if _, err := s.admin.Exec(t.Context(), "UPDATE siem.install SET time_zone = $1", zone); err != nil {
			t.Fatal(err)
		}
		if body := shown(); !strings.Contains(body, offset) || strings.Contains(body, " +00:00") {
			t.Errorf("múi %s: trang không đổi sang%s: %s", zone, offset, body)
		}
	}
}

// noEvents là kho sự kiện rỗng: api đòi một kho để khởi động, còn các bài dựng cả target không đặt câu tìm nào.
func noEvents(func(bool), *pgxpool.Pool) (api.EventStore, error) {
	return api.EventStore{Store: query.Store{Scanner: emptyScanner{}}, Lookup: emptyScanner{}, Close: func() error { return nil }}, nil
}

// emptyScanner là kho không có sự kiện nào.
type emptyScanner struct{}

// Scan cài query.Scanner.
func (emptyScanner) Scan(context.Context, query.ScanPlan) iter.Seq2[query.Row, error] {
	return func(func(query.Row, error) bool) {}
}

// Event cài search.Lookup: kho trống không có sự kiện nào.
func (emptyScanner) Event(context.Context, time.Time, string, query.Sources) (query.Record, bool, error) {
	return query.Record{}, false, nil
}

// threeEvents là kho có ba sự kiện, đủ để kết quả phải lật trang.
type threeEvents struct{}

// Scan cài query.Scanner.
func (threeEvents) Scan(context.Context, query.ScanPlan) iter.Seq2[query.Row, error] {
	return func(yield func(query.Row, error) bool) {
		for i := range 3 {
			row := query.Row{Time: time.Now().Add(-time.Duration(i+1) * time.Minute)}
			row.Values[query.FieldEventID] = strconv.Itoa(i) // bộ tính khử trùng theo mã sự kiện
			if !yield(row, nil) {
				return
			}
		}
	}
}

// TestWeb_SearchWithoutScript đi hết đường của một trình duyệt tắt JavaScript trên PostgreSQL thật, bằng siem_api: đặt
// câu, huỷ câu đang chờ, đặt câu khác, hỏi lại trang như thẻ meta bảo tới khi có bảng, lật trang, lưu câu rồi thấy nó
// cùng câu gần đây ở trang tìm, và xoá câu đã lưu.
func TestWeb_SearchWithoutScript(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	cookie := s.login(t)
	// get đọc một trang và đòi 200.
	get := func(target string) (*html.Node, string) {
		t.Helper()
		code, doc, body := page(t, withCookie{s.handler, cookie}, target)
		if code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", target, code, body)
		}
		return doc, body
	}
	// post gửi form và trả nơi được chuyển tới.
	post := func(target string, form url.Values) string {
		t.Helper()
		w := serve(s.handler, request(t, http.MethodPost, target, form, cookie))
		if w.Code != http.StatusSeeOther {
			t.Fatalf("POST %s = %d %s", target, w.Code, w.Body)
		}
		return w.Header().Get("Location")
	}

	queued := post("/search", url.Values{"q": {"*"}, "range": {"1h"}})
	doc, body := get(queued)
	if !strings.Contains(body, `http-equiv="refresh"`) || !strings.Contains(mainText(doc), "đang chờ") {
		t.Fatalf("câu chưa ai chạy: %s", body)
	}
	if to := post(queued+"/cancel", url.Values{}); to != queued {
		t.Fatalf("huỷ chuyển tới %q", to)
	}
	if doc, body = get(queued); !strings.Contains(mainText(doc), "đã huỷ") || strings.Contains(body, "http-equiv") {
		t.Errorf("sau khi huỷ: %s", body)
	}

	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.searches.Run(ctx) }()
	t.Cleanup(func() {
		stop()
		if err := <-done; err != nil {
			t.Errorf("Run = %v", err)
		}
	})

	result := post("/search", url.Values{"q": {"*"}, "range": {"1h"}})
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if doc, body = get(result); !strings.Contains(body, "http-equiv") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("câu không xong: %s", body)
		}
	}
	if got := rows(doc); len(got) != 2 || !slices.Contains(hrefs(doc), result+"?cursor=1") {
		t.Fatalf("trang đầu: %d dòng, %q: %s", len(got), hrefs(doc), body)
	}
	if doc, body = get(result + "?cursor=1"); len(rows(doc)) != 1 {
		t.Errorf("trang hai: %s", body)
	}

	id := strings.TrimPrefix(result, "/search/")
	if to := post("/saved-searches", url.Values{"search": {id}, "name": {"mọi sự kiện"}}); to != result+"?saved=1" {
		t.Errorf("lưu chuyển tới %q", to)
	}
	doc, body = get("/search")
	if !strings.Contains(mainText(doc), "mọi sự kiện") || !slices.Contains(hrefs(doc), result) || !slices.Contains(hrefs(doc), queued) {
		t.Errorf("trang tìm thiếu câu lưu hay câu gần đây: %s", body)
	}
	remove := forms(doc)[1] // form đầu là form tìm
	if to := post(remove, url.Values{}); to != "/search" {
		t.Errorf("xoá %s chuyển tới %q", remove, to)
	}
	if doc, body = get("/search"); !strings.Contains(mainText(doc), "Chưa lưu câu nào") {
		t.Errorf("sau khi xoá: %s", body)
	}
}

// withCookie gắn phiên vào mọi yêu cầu trước khi đưa cho handler, để dùng được hàm page của bài giả.
type withCookie struct {
	next   http.Handler
	cookie func(*http.Request)
}

// ServeHTTP cài http.Handler: bỏ cookie giả của hàm page và gắn cookie thật.
func (h withCookie) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r.Header.Del("Cookie")
	h.cookie(r)
	h.next.ServeHTTP(w, r)
}

// emptyParserStore là kho parser rỗng cho bài cần dựng api đầy đủ mà không mở trang "Parser": api.New đòi phải có kho khi
// có trang web. Mọi lời gọi đều trả "không có", không đụng cơ sở dữ liệu, nên dùng chung giữa nhiều goroutine được.
type emptyParserStore struct{}

// Parsers trả danh sách rỗng.
func (emptyParserStore) Parsers(context.Context) ([]api.ParserInfo, error) { return nil, nil }

// Parser luôn trả api.ErrNoParser.
func (emptyParserStore) Parser(context.Context, string) (api.ParserDetail, error) {
	return api.ParserDetail{}, api.ErrNoParser
}

// Try không biên dịch gì và trả kết quả rỗng.
func (emptyParserStore) Try(context.Context, []byte, []byte, *time.Location, [][]byte) (api.ParserTrial, error) {
	return api.ParserTrial{}, nil
}

// Add không ghi gì và luôn trả api.ErrNoParser.
func (emptyParserStore) Add(context.Context, api.Caller, []byte, []byte) (api.ParserInfo, error) {
	return api.ParserInfo{}, api.ErrNoParser
}

// Update không ghi gì và luôn trả api.ErrNoParser.
func (emptyParserStore) Update(context.Context, api.Caller, string, []byte, []byte) (api.ParserInfo, error) {
	return api.ParserInfo{}, api.ErrNoParser
}
