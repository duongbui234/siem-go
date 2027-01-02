package api_test

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Seam: bảng đường và chỗ kiểm quyền duy nhất (LLD 07 mục 3.2, 3.3), qua api.Mount và api.Handler.

// TestRoutes_OnlyMountTouchesMux đọc mã của những gói phục vụ HTTP cho người dùng và đòi mọi lời gọi Handle,
// HandleFunc nằm trong api.Mount: đường đăng ký chỗ khác là đường không ai kiểm quyền.
func TestRoutes_OnlyMountTouchesMux(t *testing.T) {
	t.Parallel()
	found := 0
	for _, dir := range []string{".", "../web"} {
		if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
			continue // gói web chưa có
		}
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			set := gotoken.NewFileSet()
			f, err := parser.ParseFile(set, file, nil, 0)
			if err != nil {
				t.Fatalf("đọc %s: %v", file, err)
			}
			for _, decl := range f.Decls {
				fn, _ := decl.(*ast.FuncDecl)
				inMount := fn != nil && fn.Recv == nil && fn.Name.Name == "Mount" && dir == "."
				ast.Inspect(decl, func(n ast.Node) bool {
					sel, ok := n.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					switch sel.Sel.Name {
					case "Handle", "HandleFunc", "DefaultServeMux":
					default:
						return true
					}
					if x, ok := sel.X.(*ast.Ident); ok && x.Name == "slog" {
						return true // slog.Handler.Handle không phải đăng ký đường
					}
					if inMount {
						found++
						return true
					}
					t.Errorf("%s: %s ngoài api.Mount", set.Position(sel.Pos()), sel.Sel.Name)
					return true
				})
			}
		}
	}
	if found == 0 {
		t.Error("không thấy lời gọi Handle nào trong Mount: bài thử đang nhìn sai chỗ")
	}
}

// gate là Gate tối thiểu để thử Mount.
func gate() api.Gate {
	return api.Gate{
		Identify:         func(*http.Request) (auth.Principal, error) { return auth.Principal{}, nil },
		IdentifyPassive:  func(*http.Request) (auth.Principal, error) { return auth.Principal{}, nil },
		Refuse:           func(http.ResponseWriter, *http.Request, auth.Principal, error) {},
		Denied:           func(http.ResponseWriter, *http.Request, auth.Principal, api.Route) {},
		NotFound:         func(http.ResponseWriter, *http.Request) {},
		MethodNotAllowed: func(http.ResponseWriter, *http.Request, string) {},
	}
}

// TestMount_Refuses: bảng viết sai thì không dựng được mux, và lỗi nói đường nào.
func TestMount_Refuses(t *testing.T) {
	t.Parallel()
	handle := func(http.ResponseWriter, *http.Request, auth.Principal) {}
	good := api.Route{Pattern: "GET /x", Perm: auth.AlertsRead, Handler: handle}
	tests := []struct {
		name   string
		routes []api.Route
		want   string
	}{
		{"thiếu quyền", []api.Route{{Pattern: "GET /x", Handler: handle}}, "permission"},
		{"quyền lạ", []api.Route{{Pattern: "GET /x", Perm: "alerts.delete", Handler: handle}}, "alerts.delete"},
		{"POST không có Action", []api.Route{{Pattern: "POST /x", Perm: auth.AlertsTriage, Handler: handle}}, "Action"},
		{"DELETE công khai không có Action", []api.Route{{Pattern: "DELETE /x", Perm: auth.Public, Handler: handle}}, "Action"},
		{"mẫu không có phương thức", []api.Route{{Pattern: "/x", Perm: auth.SignedIn, Handler: handle}}, "METHOD /path"},
		{"phương thức chữ thường", []api.Route{{Pattern: "get /x", Perm: auth.SignedIn, Handler: handle}}, "METHOD /path"},
		{"không có handler", []api.Route{{Pattern: "GET /x", Perm: auth.SignedIn}}, "handler"},
		{"trùng mẫu", []api.Route{good, good}, "twice"},
		{"POST khai Passive", []api.Route{{Pattern: "POST /x", Perm: auth.AlertsTriage, Action: "x.do", Passive: true, Handler: handle}}, "Passive"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			mux, err := api.Mount(tt.routes, gate())
			if err == nil || !strings.Contains(err.Error(), tt.want) || mux != nil {
				t.Errorf("Mount = %v, %v; muốn lỗi nói %q", mux, err, tt.want)
			}
		})
	}
	t.Run("Passive mà không có cách hỏi không kéo dài phiên", func(t *testing.T) {
		t.Parallel()
		g := gate()
		g.IdentifyPassive = nil
		passive := api.Route{Pattern: "GET /y", Perm: auth.AlertsRead, Passive: true, Handler: handle}
		mux, err := api.Mount([]api.Route{passive}, g)
		if err == nil || !strings.Contains(err.Error(), "Passive") || mux != nil {
			t.Errorf("Mount = %v, %v; muốn lỗi nói Passive", mux, err)
		}
		// Bảng không có đường Passive nào thì Gate không cần nó.
		if _, err := api.Mount([]api.Route{good}, g); err != nil {
			t.Errorf("bảng không có đường Passive: %v", err)
		}
	})
	t.Run("thiếu Gate", func(t *testing.T) {
		t.Parallel()
		if _, err := api.Mount([]api.Route{good}, api.Gate{}); err == nil {
			t.Error("Mount không có Gate mà không lỗi")
		}
	})
}

// TestMount_PassiveIdentify: đường Passive hỏi ai đang gọi bằng IdentifyPassive, đường thường bằng Identify. Trang tự
// hỏi lại mà đi bằng Identify thì một màn hình bỏ quên không bao giờ hết hạn vì không dùng.
func TestMount_PassiveIdentify(t *testing.T) {
	t.Parallel()
	g := gate()
	var asked []string
	who := auth.UserPrincipal(auth.User{Login: "truc-1"}, auth.NewRole(auth.RoleViewer, nil, nil, true))
	g.Identify = func(*http.Request) (auth.Principal, error) { asked = append(asked, "thường"); return who, nil }
	g.IdentifyPassive = func(*http.Request) (auth.Principal, error) { asked = append(asked, "passive"); return who, nil }
	handle := func(http.ResponseWriter, *http.Request, auth.Principal) {}
	mux, err := api.Mount([]api.Route{
		{Pattern: "GET /rows", Perm: auth.AlertsRead, Passive: true, Handler: handle},
		{Pattern: "GET /page", Perm: auth.AlertsRead, Handler: handle},
	}, g)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/rows", "/page"} {
		mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
	}
	if want := []string{"passive", "thường"}; !slices.Equal(asked, want) {
		t.Errorf("hỏi bằng %q, muốn %q", asked, want)
	}
}

// TestMount_LiteralBesideWildcard: một đường chữ ("/a/rows") nằm cạnh đường có tham số ("/a/{id}") phải dựng được, yêu
// cầu tới đúng đường cụ thể hơn, và sai phương thức vẫn là 405 với đúng các phương thức của đường đó.
func TestMount_LiteralBesideWildcard(t *testing.T) {
	t.Parallel()
	g := gate()
	who := auth.UserPrincipal(auth.User{Login: "truc-1"}, auth.NewRole(auth.RoleAnalyst, nil, nil, true))
	g.Identify = func(*http.Request) (auth.Principal, error) { return who, nil }
	var got string
	g.NotFound = func(http.ResponseWriter, *http.Request) { got = "404" }
	g.MethodNotAllowed = func(_ http.ResponseWriter, _ *http.Request, allow string) { got = "405 " + allow }
	handle := func(name string) func(http.ResponseWriter, *http.Request, auth.Principal) {
		return func(_ http.ResponseWriter, r *http.Request, _ auth.Principal) { got = name + r.PathValue("id") }
	}
	mux, err := api.Mount([]api.Route{
		{Pattern: "GET /a/rows", Perm: auth.AlertsRead, Handler: handle("rows")},
		{Pattern: "GET /a/{id}", Perm: auth.AlertsRead, Handler: handle("xem ")},
		{Pattern: "POST /a/{id}/ack", Perm: auth.AlertsTriage, Action: "a.ack", Handler: handle("nhận ")},
	}, g)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ method, path, want string }{
		{http.MethodGet, "/a/rows", "rows"},
		{http.MethodGet, "/a/7", "xem 7"},
		{http.MethodPost, "/a/7/ack", "nhận 7"},
		{http.MethodPost, "/a/rows", "405 GET, HEAD"},
		{http.MethodPut, "/a/7", "405 GET, HEAD"},
		{http.MethodGet, "/a/7/ack", "405 POST"},
		{http.MethodGet, "/b", "404"},
		{http.MethodPost, "/a/7/khong-co", "404"},
	} {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			got = ""
			mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), tt.method, tt.path, nil))
			if got != tt.want {
				t.Errorf("đi tới %q, muốn %q", got, tt.want)
			}
		})
	}
}

// requestFor dựng một yêu cầu khớp mẫu pattern, thay {id} bằng một mã cảnh báo đúng dạng và {token} bằng một mã token.
func requestFor(t *testing.T, pattern string) *http.Request {
	t.Helper()
	method, path, ok := strings.Cut(pattern, " ")
	if !ok {
		t.Fatalf("mẫu %q không có phương thức", pattern)
	}
	path = strings.ReplaceAll(strings.ReplaceAll(path, "{id}", alertID), "{token}", "abcdef012345")
	if strings.Contains(path, "{") {
		t.Fatalf("mẫu %q có tham số mà bài thử chưa biết điền", pattern)
	}
	var body io.Reader
	if method != http.MethodGet {
		body = strings.NewReader(`{"verdict":"benign"}`)
	}
	return newRequest(t, method, path, body)
}

// TestRoutes_EveryRouteDenied đi qua TỪNG dòng của bảng: không danh tính thì 401, người có vai trò rỗng thì 403, và cả
// hai không chạm kho. Đường thêm sau tự vào bài này.
func TestRoutes_EveryRouteDenied(t *testing.T) {
	t.Parallel()
	f := &fakeStore{alerts: goldenAlerts()}
	searches, rules, exceptions, sources := &fakeSearches{}, &fakeRules{}, &fakeExceptions{}, &fakeSourceStore{}
	dashboards, coverage := &fakeDashboards{}, &fakeCoverage{}
	var who auth.Principal
	h, err := api.NewHandler(api.HandlerConfig{
		Alerts: f, Triage: f, Searches: searches, Rules: rules, Exceptions: exceptions, Denials: &fakeDenials{}, Log: slog.New(slog.DiscardHandler),
		Dashboards: dashboards, Coverage: coverage,
		Sources: api.NewSourceDesk(sources, nil, 300, &fakeDenials{}),
		Health:  api.NewHealthDesk(&fakeHealthStore{}, install.Single),
		Session: func(*http.Request) (auth.Principal, error) { return who, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	routes := h.Routes()
	if len(routes) < 4 {
		t.Fatalf("bảng chỉ có %d đường", len(routes))
	}
	empty := auth.UserPrincipal(auth.User{Login: "trong-1"}, auth.Role{})
	for _, route := range routes {
		t.Run(route.Pattern, func(t *testing.T) {
			for name, tt := range map[string]struct {
				who    auth.Principal
				status int
				kind   string
			}{
				"không danh tính": {auth.Principal{}, http.StatusUnauthorized, "unauthenticated"},
				"vai trò rỗng":    {empty, http.StatusForbidden, "forbidden"},
			} {
				who = tt.who
				status, kind := tt.status, tt.kind
				if route.Perm == auth.Public || route.Perm == auth.SignedIn && who.Known() {
					continue // ai đã đăng nhập cũng vào được
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, requestFor(t, route.Pattern))
				t.Log(name)
				wantProblem(t, w, status, kind)
			}
			if n := len(f.calls) + len(f.actions) + len(searches.calls) + len(rules.calls) + len(exceptions.calls) + len(sources.calls) + len(dashboards.calls) + len(coverage.calls); n != 0 {
				t.Errorf("kho bị chạm %d lần khi bị từ chối", n)
			}
		})
	}
}

// TestRoutes_Setup: người chưa dựng xong tài khoản (còn mật khẩu đầu, hay quản trị chưa có mã hai lớp) bị 403 ở TỪNG
// đường không khai Setup, kể cả đường chỉ cần đăng nhập, không chạm kho và không để dòng kiểm toán: đó là bước bình
// thường của người mới.
func TestRoutes_Setup(t *testing.T) {
	t.Parallel()
	admin := auth.NewRole(auth.RoleAdmin, nil, nil, true)
	for name, tt := range map[string]struct {
		user auth.User
		says string
	}{
		"mật khẩu đầu":       {auth.User{Login: "moi-1", MustChangePassword: true}, "first password"},
		"chưa có mã hai lớp": {auth.User{Login: "sep", NoSecondFactor: true}, "second factor"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := &fakeStore{alerts: goldenAlerts()}
			denials := &fakeDenials{}
			who := auth.UserPrincipal(tt.user, admin)
			h, err := api.NewHandler(api.HandlerConfig{
				Alerts: f, Triage: f, Searches: &fakeSearches{}, Rules: &fakeRules{}, Denials: denials, Log: slog.New(slog.DiscardHandler),
				Health:  api.NewHealthDesk(&fakeHealthStore{}, install.Single),
				Session: func(*http.Request) (auth.Principal, error) { return who, nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, route := range h.Routes() {
				if route.Perm == auth.Public || route.Setup {
					continue
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, requestFor(t, route.Pattern))
				if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), tt.says) {
					t.Errorf("%s: %d %s, muốn 403 nói về %s", route.Pattern, w.Code, w.Body, tt.says)
				}
			}
			// Đường không có cũng vậy: không lộ gì về bảng đường.
			w := httptest.NewRecorder()
			h.ServeHTTP(w, requestFor(t, "GET /v1/khong-co"))
			if w.Code != http.StatusForbidden {
				t.Errorf("đường không có: %d, muốn 403", w.Code)
			}
			if len(f.calls)+len(f.actions) != 0 || len(denials.got) != 0 {
				t.Errorf("kho bị chạm %d lần, %d dòng từ chối; muốn 0", len(f.calls)+len(f.actions), len(denials.got))
			}
		})
	}
}

// TestAudit_DeniedPermission: người đã đăng nhập mà thiếu quyền để lại dòng mang việc và mã cảnh báo; người chưa đăng
// nhập, người đủ quyền và cảnh báo ngoài phạm vi (404) thì không.
func TestAudit_DeniedPermission(t *testing.T) {
	t.Parallel()
	viewer := auth.UserPrincipal(auth.User{Login: "xem-1"}, auth.NewRole(auth.RoleViewer, nil, nil, true))
	blind := auth.UserPrincipal(auth.User{Login: "trong-1"}, auth.Role{})
	tests := []struct {
		name, pattern string
		who           auth.Principal
		want          []audit.Entry
	}{
		{
			"xem mà đòi đóng", "POST /v1/alerts/{id}/close", viewer,
			[]audit.Entry{{Actor: "xem-1", Action: "alert.close", Object: alertID}},
		},
		{"đường đọc", "GET /v1/alerts", blind, []audit.Entry{{Actor: "trong-1", Action: "access.denied"}}},
		{"đủ quyền", "GET /v1/alerts", viewer, nil},
		{"chưa đăng nhập", "POST /v1/alerts/{id}/ack", auth.Principal{}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			denials := &fakeDenials{}
			f := &fakeStore{alerts: goldenAlerts()}
			h := newHandler(t, f, func(c *api.HandlerConfig) {
				c.Denials = denials
				c.Session = func(*http.Request) (auth.Principal, error) { return tt.who, nil }
			})
			r := requestFor(t, tt.pattern)
			h.ServeHTTP(httptest.NewRecorder(), r)
			var got []audit.Entry
			for _, e := range denials.got {
				if e.RequestID == "" || !e.ClientIP.IsValid() {
					t.Errorf("thiếu mã yêu cầu hay địa chỉ: %+v", e)
				}
				got = append(got, audit.Entry{Actor: e.Actor, Action: e.Action, Object: e.Object})
			}
			if fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Errorf("dòng bị từ chối = %+v, muốn %+v", got, tt.want)
			}
		})
	}
}

// TestAlerts_AllSourcesRequired_Nano16: người xem chỉ bastion không thấy cảnh báo góp từ bastion và web ở danh sách,
// chi tiết, nhận hay đóng; mọi chỗ đó là 404, không phải 403, để họ không biết là có cảnh báo.
func TestAlerts_AllSourcesRequired_Nano16(t *testing.T) {
	t.Parallel()
	alerts := goldenAlerts()[:1]
	alerts[0].SourceIDs = []string{"bastion", "web"}
	as := func(sources ...string) auth.Principal {
		role := auth.NewRole("truc", []string{"alerts.read", "alerts.triage"}, sources, false)
		return auth.UserPrincipal(auth.User{Login: "truc-1"}, role)
	}
	for name, tt := range map[string]struct {
		who  auth.Principal
		sees bool
	}{
		"chỉ bastion":    {as("bastion"), false},
		"cả hai":         {as("bastion", "web"), true},
		"không giới hạn": {as(), true}, // không đưa nguồn nào: sources nil, tức mọi nguồn
		"rỗng":           {auth.UserPrincipal(auth.User{Login: "truc-2"}, auth.NewRole("x", []string{"alerts.read", "alerts.triage"}, []string{}, false)), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := &fakeStore{alerts: alerts}
			h := newHandler(t, f, func(c *api.HandlerConfig) {
				c.Session = func(*http.Request) (auth.Principal, error) { return tt.who, nil }
			})
			for _, step := range []struct{ method, target, body string }{
				{http.MethodGet, "/v1/alerts/" + alertID, ""},
				{http.MethodPost, "/v1/alerts/" + alertID + "/ack", ""},
				{http.MethodPost, "/v1/alerts/" + alertID + "/close", `{"verdict":"benign"}`},
			} {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, newRequest(t, step.method, step.target, strings.NewReader(step.body)))
				if tt.sees && w.Code != http.StatusOK {
					t.Errorf("%s %s = %d %s, muốn 200", step.method, step.target, w.Code, w.Body)
				}
				if !tt.sees {
					wantProblem(t, w, http.StatusNotFound, "not-found")
				}
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, newRequest(t, http.MethodGet, "/v1/alerts", nil))
			if listed := strings.Contains(w.Body.String(), alertID); w.Code != http.StatusOK || listed != tt.sees {
				t.Errorf("danh sách = %d %s; thấy = %v, muốn %v", w.Code, w.Body, listed, tt.sees)
			}
		})
	}
}

// TestAPI_KeyHeaderNeverFallsBack: có header Authorization thì chỉ khoá được xét; khoá sai hay không nhận khoá nào là 401,
// kể cả khi trình duyệt đang có phiên.
func TestAPI_KeyHeaderNeverFallsBack(t *testing.T) {
	t.Parallel()
	signedIn := auth.UserPrincipal(auth.User{Login: "truc-1"}, auth.NewRole(auth.RoleViewer, nil, nil, true))
	f := &fakeStore{}
	for name, keys := range map[string]func(context.Context, logging.Secret) (auth.Principal, error){
		"nhận khoá": testKeys, "không nhận khoá nào": nil,
	} {
		h := newHandler(t, f, func(c *api.HandlerConfig) {
			c.Key = keys
			c.Session = func(*http.Request) (auth.Principal, error) { return signedIn, nil }
		})
		for _, header := range []string{"Bearer ", "Bearer", "Bearer x", "Basic " + token, ""} {
			r := newRequest(t, http.MethodGet, "/v1/alerts", nil)
			r.Header["Authorization"] = []string{header}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusUnauthorized {
				t.Errorf("%s, header %q = %d, muốn 401", name, header, w.Code)
			}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, newRequest(t, http.MethodGet, "/v1/alerts", nil))
		if w.Code != http.StatusOK {
			t.Errorf("%s: không Authorization mà có phiên = %d, muốn 200", name, w.Code)
		}
	}
}

// TestAPI_CannotAskWhoIs: không hỏi được phiên hay khoá (PostgreSQL chết) là 503, không bao giờ 401.
func TestAPI_CannotAskWhoIs(t *testing.T) {
	t.Parallel()
	down := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	for name, header := range map[string]string{"phiên": "", "khoá": "Bearer " + token} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := &fakeStore{}
			h := newHandler(t, f, func(c *api.HandlerConfig) {
				c.Session = func(*http.Request) (auth.Principal, error) { return auth.Principal{}, down }
				c.Key = func(context.Context, logging.Secret) (auth.Principal, error) { return auth.Principal{}, down }
			})
			r := newRequest(t, http.MethodGet, "/v1/alerts", nil)
			if header != "" {
				r.Header.Set("Authorization", header)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			wantProblem(t, w, http.StatusServiceUnavailable, "unavailable")
			if w.Header().Get("WWW-Authenticate") != "" || len(f.calls) != 0 {
				t.Errorf("không được đòi đăng nhập lại hay chạm kho: %v", w.Header())
			}
		})
	}
}

// TestAPI_RouteLabel: nhãn route của số đo thời gian chỉ nhận mẫu trong bảng (hay "none" khi ServeMux tự trả lời), nên
// người gọi không tạo được chuỗi số đo mới bằng cách bịa đường dẫn hay phương thức.
func TestAPI_RouteLabel(t *testing.T) {
	t.Parallel()
	seconds := prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "seconds"}, []string{"code", "route"})
	registry := prometheus.NewRegistry()
	registry.MustRegister(seconds)
	h := newHandler(t, &fakeStore{}, func(c *api.HandlerConfig) { c.Seconds = seconds })
	for _, request := range []struct{ method, target string }{
		{http.MethodGet, "/v1/alerts"},
		{http.MethodGet, "/v1/khong-co/abc123"},
		{"PROPFIND", "/v1/alerts"},
		{http.MethodGet, "//v1/alerts"}, // đường chưa chuẩn: ServeMux chuyển hướng, chưa tới đường nào
	} {
		r := newRequest(t, request.method, "/", nil)
		r.URL.Path = request.target
		r.Header.Set("Authorization", "Bearer "+token)
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, family := range families {
		for _, metric := range family.GetMetric() {
			for _, label := range metric.GetLabel() {
				if label.GetName() == "route" {
					got = append(got, label.GetValue())
				}
			}
		}
	}
	slices.Sort(got)
	if want := []string{"/", "/v1/alerts", "GET /v1/alerts", "none"}; !slices.Equal(got, want) {
		t.Errorf("nhãn route = %q, muốn %q", got, want)
	}
}
