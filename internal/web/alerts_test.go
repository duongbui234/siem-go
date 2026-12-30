package web_test

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/net/html"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/web"
)

// Seam: api.Handler → web.Site → interface web.Alerts, với kho giả. Kho thật có bài ở gói alert, và đường trình duyệt
// đi tới PostgreSQL ở web_integration_test.go.

// listCall là một lần trang gọi List.
type listCall struct {
	scope  contract.Scope
	status alert.Status
	after  alert.Position
	limit  int
}

// fakeAlerts là web.Alerts giả: trả rows và counts đã đặt, ghi lại mọi lần gọi.
type fakeAlerts struct {
	mu     sync.Mutex
	rows   []alert.Alert
	counts alert.Counts
	err    error
	lists  []listCall
}

// List cài web.Alerts: trả tối đa limit dòng của rows.
func (f *fakeAlerts) List(_ context.Context, scope contract.Scope, status alert.Status, after alert.Position, limit int) ([]alert.Alert, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lists = append(f.lists, listCall{scope, status, after, limit})
	return f.rows[:min(limit, len(f.rows))], f.err
}

// Counts cài web.Alerts.
func (f *fakeAlerts) Counts(_ context.Context, _ contract.Scope, _ int) (alert.Counts, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.counts, f.err
}

// Get cài web.Alerts: cảnh báo trong rows mang mã id mà scope được xem, như kho thật.
func (f *fakeAlerts) Get(_ context.Context, scope contract.Scope, id string) (alert.Alert, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range f.rows {
		if a.ID == id && scope.Covers(a.SourceIDs) {
			return a, f.err
		}
	}
	return alert.Alert{}, cmp.Or(f.err, alert.ErrNotFound)
}

// ByEntityValue cài web.Alerts như kho thật: cảnh báo trong rows mà scope được xem và có trường thực thể trong fields
// bằng value, không phân biệt hoa thường.
func (f *fakeAlerts) ByEntityValue(_ context.Context, scope contract.Scope, fields []string, value string, limit int) ([]alert.Alert, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []alert.Alert
	for _, a := range f.rows {
		match := slices.ContainsFunc(a.Entity, func(e ids.EntityField) bool {
			return slices.Contains(fields, e.Name) && strings.EqualFold(e.Value, value)
		})
		if match && scope.Covers(a.SourceIDs) && len(out) < limit {
			out = append(out, a)
		}
	}
	return out, f.err
}

// lastList trả lần gọi List gần nhất, dừng bài khi chưa có lần nào.
func (f *fakeAlerts) lastList(t *testing.T) listCall {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.lists) == 0 {
		t.Fatal("trang không hỏi kho")
	}
	return f.lists[len(f.lists)-1]
}

// bruteForce là một cảnh báo mức cao, tạo lúc 09:02 UTC.
func bruteForce() alert.Alert {
	at := time.Date(2026, 12, 28, 9, 2, 0, 0, time.UTC)
	return alert.Alert{
		ID: strings.Repeat("ab", 32), RuleID: "do-mat-khau", RuleVersion: 1, RuleName: "Dò mật khẩu SSH",
		Severity: alert.SeverityHigh, RuleQuery: "class_uid=3002 | stats count() by src_endpoint.ip",
		Entity:      []ids.EntityField{{Name: "src_endpoint.ip", Value: "45.9.1.2"}},
		WindowStart: at.Add(-2 * time.Minute), WindowEnd: at.Add(3 * time.Minute),
		EventCount: 31, FirstEventTime: at.Add(-time.Minute), LastEventTime: at,
		SourceIDs: []string{"bastion", "web-01"}, Status: alert.StatusNew, CreatedAt: at, UpdatedAt: at,
	}
}

// alertsHandler dựng cổng có trang, kho cảnh báo giả store, và phiên "token-cu" của who.
func alertsHandler(t *testing.T, store *fakeAlerts, who auth.Principal, edit ...func(*api.HandlerConfig)) (*api.Handler, *fakeAuth) {
	t.Helper()
	return webHandler(t, store, &fakeTriage{}, &fakeHistory{}, who, edit...)
}

// webHandler dựng cổng có trang trên ba kho giả, với phiên "token-cu" của who.
func webHandler(t *testing.T, store *fakeAlerts, triage *fakeTriage, history *fakeHistory, who auth.Principal,
	edit ...func(*api.HandlerConfig),
) (*api.Handler, *fakeAuth) {
	t.Helper()
	return webHandlerSources(t, store, triage, history, who, noSources(), edit...)
}

// webHandlerSources như webHandler, với bàn làm việc nguồn sources: cho bài mà trang cảnh báo hỏi về nguồn.
func webHandlerSources(t *testing.T, store *fakeAlerts, triage *fakeTriage, history *fakeHistory, who auth.Principal,
	sources web.Sources, edit ...func(*api.HandlerConfig),
) (*api.Handler, *fakeAuth) {
	t.Helper()
	f := &fakeAuth{sessions: map[logging.Secret]auth.Principal{"token-cu": who}}
	site, err := web.New(web.Config{
		Dashboards: &fakeDashboards{}, Coverage: noCoverage(),
		Sources: sources, Parsers: noParsers(), Health: noHealth(), People: noPeople(), Channels: noChannels(), Feeds: noFeeds(), Chain: noChain{},
		Rules:      api.NewRuleDesk(&fakeRules{}, nil, noDenials{}),
		Exceptions: noExceptions(),
		Auth:       f, Alerts: store, Triage: triage, History: history, Searches: &fakeSearches{}, InstallID: install, Metrics: prometheus.NewRegistry(),
		Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := api.HandlerConfig{Web: site, Alerts: emptyStore{}, Triage: emptyStore{}, Denials: noDenials{}, Log: slog.New(slog.DiscardHandler)}
	for _, e := range edit {
		e(&cfg)
	}
	h, err := api.NewHandler(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return h, f
}

// page gửi GET target bằng phiên của "token-cu" và trả mã cùng cây HTML đã đọc lại.
func page(t *testing.T, h http.Handler, target string) (int, *html.Node, string) {
	t.Helper()
	w := serve(h, request(t, http.MethodGet, target, nil, signedIn))
	doc, err := html.Parse(strings.NewReader(w.Body.String()))
	if err != nil {
		t.Fatalf("đọc lại HTML của %s: %v", target, err)
	}
	return w.Code, doc, w.Body.String()
}

// elements trả mọi phần tử tên tag trong doc, theo thứ tự tài liệu.
func elements(doc *html.Node, tag string) []*html.Node {
	var out []*html.Node
	for n := range doc.Descendants() {
		if n.Type == html.ElementNode && n.Data == tag {
			out = append(out, n)
		}
	}
	return out
}

// attr trả thuộc tính name của n, hay chuỗi rỗng.
func attr(n *html.Node, name string) string {
	for _, a := range n.Attr {
		if a.Key == name {
			return a.Val
		}
	}
	return ""
}

// text trả chữ trong n, các mảnh cách nhau một dấu cách và khoảng trắng được gộp.
func text(n *html.Node) string {
	var parts []string
	for c := range n.Descendants() {
		if c.Type == html.TextNode {
			parts = append(parts, c.Data)
		}
	}
	return strings.Join(strings.Fields(strings.Join(parts, " ")), " ")
}

// rows trả chữ từng ô của từng dòng trong bảng cảnh báo.
func rows(doc *html.Node) [][]string {
	var out [][]string
	for _, body := range elements(doc, "tbody") {
		for _, tr := range elements(body, "tr") {
			var cells []string
			for _, td := range elements(tr, "td") {
				cells = append(cells, text(td))
			}
			out = append(out, cells)
		}
	}
	return out
}

// TestWeb_AlertsPage: ba tab có số đếm, dừng ở "999+"; một dòng cho mỗi cảnh báo; tab đang mở và phạm vi của người
// xem đi vào câu đọc kho.
func TestWeb_AlertsPage(t *testing.T) {
	t.Parallel()
	store := &fakeAlerts{rows: []alert.Alert{bruteForce()}, counts: alert.Counts{New: 3, Acknowledged: 1, Closed: 1000}}
	h, _ := alertsHandler(t, store, principal("xem-1", auth.RoleViewer, "bastion", "web-01"))

	code, doc, body := page(t, h, "/alerts")
	if code != http.StatusOK {
		t.Fatalf("GET /alerts = %d %s", code, body)
	}
	var tabs []string
	var current []string
	for _, nav := range elements(doc, "nav") {
		if attr(nav, "class") != "tabs" {
			continue
		}
		for _, a := range elements(nav, "a") {
			tabs = append(tabs, text(a)+" → "+attr(a, "href"))
			if attr(a, "aria-current") == "page" {
				current = append(current, text(a))
			}
		}
	}
	want := []string{"Mới 3 → /alerts?status=new", "Đã nhận 1 → /alerts?status=acknowledged", "Đã đóng 999+ → /alerts?status=closed"}
	if !slices.Equal(tabs, want) || !slices.Equal(current, []string{"Mới 3"}) {
		t.Errorf("tab = %q, đang mở %q; muốn %q, mở Mới", tabs, current, want)
	}
	wantRow := []string{"4 cao", "28/12 09:02 +00:00", "Dò mật khẩu SSH", "src_endpoint.ip = 45.9.1.2", "31", "bastion, web-01"}
	if got := rows(doc); len(got) != 1 || !slices.Equal(got[0], wantRow) {
		t.Errorf("dòng = %q, muốn %q", got, wantRow)
	}
	call := store.lastList(t)
	if call.status != alert.StatusNew || call.scope.All() || !slices.Equal(call.scope.Sources(), []string{"bastion", "web-01"}) ||
		call.after != (alert.Position{}) || call.limit != 51 {
		t.Errorf("List(%+v), muốn mới, chỉ hai nguồn của người xem, từ đầu, 51 dòng", call)
	}

	for _, status := range []alert.Status{alert.StatusAcknowledged, alert.StatusClosed} {
		page(t, h, "/alerts?status="+string(status))
		if got := store.lastList(t).status; got != status {
			t.Errorf("tab %s đọc trạng thái %q", status, got)
		}
	}
}

// TestWeb_AlertsEmpty: không có gì thì nói vậy, không nhắc gì tới nguồn người xem không được thấy.
func TestWeb_AlertsEmpty(t *testing.T) {
	t.Parallel()
	h, _ := alertsHandler(t, &fakeAlerts{}, principal("xem-1", auth.RoleViewer, "bastion"))
	code, doc, body := page(t, h, "/alerts")
	if code != http.StatusOK || !strings.Contains(body, "Không có cảnh báo nào.") || len(elements(doc, "table")) != 0 {
		t.Errorf("trang rỗng = %d %s", code, body)
	}
}

// TestWeb_AlertsPaging: 50 dòng mỗi trang; đường "Cũ hơn" mang vị trí của dòng cuối, và mở nó thì đọc từ vị trí đó.
// Chỉ trang đầu tự cập nhật.
func TestWeb_AlertsPaging(t *testing.T) {
	t.Parallel()
	all := make([]alert.Alert, 51)
	for i := range all {
		all[i] = bruteForce()
		all[i].ID = strings.Repeat("0", 62) + strconv.FormatInt(int64(i/16), 16) + strconv.FormatInt(int64(i%16), 16)
		all[i].CreatedAt = all[i].CreatedAt.Add(-time.Duration(i) * time.Second).Add(123456 * time.Microsecond)
	}
	store := &fakeAlerts{rows: all, counts: alert.Counts{Acknowledged: 51}}
	h, _ := alertsHandler(t, store, principal("truc-1", auth.RoleAnalyst))

	links := func(doc *html.Node) map[string]string {
		out := map[string]string{}
		for _, p := range elements(doc, "p") {
			if attr(p, "class") == "pager" {
				for _, a := range elements(p, "a") {
					out[text(a)] = attr(a, "href")
				}
			}
		}
		return out
	}
	refresh := func(doc *html.Node) string {
		for _, d := range elements(doc, "div") {
			if attr(d, "id") == "rows" {
				return attr(d, "data-refresh")
			}
		}
		t.Fatal("không có div#rows")
		return ""
	}

	_, first, _ := page(t, h, "/alerts?status=acknowledged")
	got := links(first)
	if len(rows(first)) != 50 || got["← Mới nhất"] != "" || refresh(first) != "/alerts/rows?status=acknowledged" {
		t.Errorf("trang đầu: %d dòng, đường %v, tự cập nhật %q", len(rows(first)), got, refresh(first))
	}
	next, err := url.Parse(got["Cũ hơn →"])
	if err != nil || next.Path != "/alerts" || next.Query().Get("status") != "acknowledged" || next.Query().Get("after") == "" {
		t.Fatalf("đường cũ hơn = %q, %v", got["Cũ hơn →"], err)
	}

	store.mu.Lock()
	store.rows = all[50:]
	store.mu.Unlock()
	_, second, _ := page(t, h, next.String())
	if after := store.lastList(t).after; after.AlertID != all[49].ID || !after.CreatedAt.Equal(all[49].CreatedAt) {
		t.Errorf("trang sau đọc từ %+v, muốn đúng dòng thứ 50 (%s %s)", after, all[49].CreatedAt, all[49].ID)
	}
	if got := links(second); len(rows(second)) != 1 || got["← Mới nhất"] != "/alerts?status=acknowledged" || got["Cũ hơn →"] != "" ||
		refresh(second) != "" {
		t.Errorf("trang sau: %d dòng, đường %v, tự cập nhật %q", len(rows(second)), got, refresh(second))
	}
}

// TestWeb_AlertsBadAddress: tham số sai là trang 400, không phải một trang im lặng bỏ qua bộ lọc, và kho không bị
// hỏi.
func TestWeb_AlertsBadAddress(t *testing.T) {
	t.Parallel()
	for _, target := range []string{
		"/alerts?status=moi",
		"/alerts?status=",
		"/alerts?after=abc",
		"/alerts?after=1." + strings.Repeat("g", 64),
		"/alerts?after=-1." + strings.Repeat("a", 64),
		"/alerts?after=999999999999999999." + strings.Repeat("a", 64),
		"/alerts?status=new&status=closed",
		"/alerts/rows?status=moi",
		"/alerts/rows?after=1." + strings.Repeat("a", 64),
		"/alerts?%zz",
	} {
		store := &fakeAlerts{}
		h, _ := alertsHandler(t, store, principal("truc-1", auth.RoleAnalyst))
		if code, _, body := page(t, h, target); code != http.StatusBadRequest || len(store.lists) != 0 {
			t.Errorf("%s = %d, %d lần đọc kho: %s", target, code, len(store.lists), body)
		}
	}
}

// TestWeb_AlertsRows: phần tự hỏi lại chỉ là mảnh bảng, không có khung trang, và đi bằng phiên không kéo dài.
func TestWeb_AlertsRows(t *testing.T) {
	t.Parallel()
	store := &fakeAlerts{rows: []alert.Alert{bruteForce()}, counts: alert.Counts{New: 1}}
	h, f := alertsHandler(t, store, principal("truc-1", auth.RoleAnalyst))
	w := serve(h, request(t, http.MethodGet, "/alerts/rows?status=new", nil, signedIn))
	body := w.Body.String()
	if w.Code != http.StatusOK || strings.Contains(body, "<html") || strings.Contains(body, "<header") ||
		!strings.Contains(body, "Mới") || !strings.Contains(body, "Dò mật khẩu SSH") ||
		!strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
		t.Errorf("GET /alerts/rows = %d %s", w.Code, body)
	}
	if f.peeks != 1 || f.sessionsAsked != 0 {
		t.Errorf("Peek %d lần, Session %d lần; muốn 1 và 0", f.peeks, f.sessionsAsked)
	}
	page(t, h, "/alerts")
	if f.peeks != 1 || f.sessionsAsked != 1 {
		t.Errorf("sau /alerts: Peek %d, Session %d; muốn 1 và 1", f.peeks, f.sessionsAsked)
	}
}

// TestWeb_AlertsStoreDown: không đọc được kho thì 503 có Retry-After và không đụng cookie, ở cả trang và mảnh bảng;
// kho chưa được kiểm lúc khởi động thì cũng 503 và không đọc gì.
func TestWeb_AlertsStoreDown(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		store *fakeAlerts
		edit  func(*api.HandlerConfig)
		reads int
	}{
		"kho lỗi":       {&fakeAlerts{err: errors.New("connection refused")}, func(*api.HandlerConfig) {}, 1},
		"kho chưa kiểm": {&fakeAlerts{}, func(c *api.HandlerConfig) { c.Ready = func() bool { return false } }, 0},
	} {
		for _, target := range []string{"/alerts", "/alerts/rows?status=new"} {
			tt.store.lists = nil
			var reported []bool
			h, _ := alertsHandler(t, tt.store, principal("truc-1", auth.RoleAnalyst), tt.edit,
				func(c *api.HandlerConfig) { c.StoreUp = func(up bool) { reported = append(reported, up) } })
			w := serve(h, request(t, http.MethodGet, target, nil, signedIn))
			if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" || len(w.Result().Cookies()) != 0 ||
				len(tt.store.lists) > tt.reads {
				t.Errorf("%s, %s = %d %v, %d lần đọc", name, target, w.Code, w.Header(), len(tt.store.lists))
			}
			// Đọc hỏng thì chỉ số "kho tới được" xuống, như đường REST; chưa kiểm kho thì chưa có gì để nói.
			if want := tt.reads; len(reported) != want || want == 1 && reported[0] {
				t.Errorf("%s, %s: báo kho %v", name, target, reported)
			}
		}
	}
}

// shape trả mọi phần tử của doc kèm tên các thuộc tính, theo thứ tự. Một chuỗi độc lọt thành thẻ hay thuộc tính sẽ
// làm hình này khác đi.
func shape(doc *html.Node) []string {
	var out []string
	for n := range doc.Descendants() {
		if n.Type != html.ElementNode {
			continue
		}
		keys := make([]string, len(n.Attr))
		for i, a := range n.Attr {
			keys[i] = a.Key
		}
		out = append(out, n.Data+"["+strings.Join(keys, " ")+"]")
	}
	return out
}

// evil là các chuỗi độc mà người gửi log đặt được.
var evil = []string{
	`<script>alert(1)</script>`,
	`"'><img src=x onerror=alert(1)>`,
	`" autofocus onfocus="alert(1)`,
	`javascript:alert(1)`,
	"a\u2028b\u2029c",
	"nvmd\u202Etxt.exe",
	"\x1b[2J\x1b]0;x\a",
	"root\x00",
	"</td></tr></table><h1>giả</h1>",
}

// benign trả chữ lành để so hình trang với value: chữ có ký tự giấu mặt thì trang không dựng liên kết hồ sơ cho nó, nên
// chữ lành tương ứng cũng phải là chữ không được dựng liên kết.
func benign(value string) string {
	if strings.IndexFunc(value, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) }) >= 0 {
		return "lanh\u202e"
	}
	return "lanh"
}

// wantInert đọc lại trang: hình của nó phải đúng như trang dựng từ chữ lành, không thuộc tính sự kiện, không địa chỉ
// javascript:, không ký tự giấu mặt nào, và chữ độc vẫn đọc được như chữ.
func wantInert(t *testing.T, doc, plain *html.Node, body string) {
	t.Helper()
	if got, want := shape(doc), shape(plain); !slices.Equal(got, want) {
		t.Errorf("chuỗi độc làm đổi hình trang:\n%q\nmuốn:\n%q", got, want)
	}
	for n := range doc.Descendants() {
		for _, a := range n.Attr {
			// javascript: chỉ chạy được ở thuộc tính trình duyệt đi theo như địa chỉ; ở value của ô nhập nó là chữ.
			address := slices.Contains([]string{"href", "src", "action", "formaction", "data", "poster", "background"}, a.Key)
			if strings.HasPrefix(a.Key, "on") || address && strings.HasPrefix(strings.ToLower(strings.TrimSpace(a.Val)), "javascript:") {
				t.Errorf("<%s %s=%q>", n.Data, a.Key, a.Val)
			}
		}
		if n.Type == html.ElementNode && n.Data == "script" && (attr(n, "src") == "" || n.FirstChild != nil) {
			t.Error("có script viết trong trang")
		}
	}
	if i := strings.IndexFunc(body, func(r rune) bool {
		return r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp))
	}); i >= 0 {
		t.Errorf("còn ký tự giấu mặt ở byte %d: %q", i, body[max(0, i-20):min(len(body), i+20)])
	}
}

// TestWeb_EvilStrings_T04: chuỗi độc ở mọi trường do người gửi log đặt được trên trang cảnh báo và mảnh bảng chỉ
// hiện thành chữ.
func TestWeb_EvilStrings_T04(t *testing.T) {
	t.Parallel()
	alerts := func(value func(i int) string) []alert.Alert {
		out := make([]alert.Alert, len(evil))
		for i := range out {
			a := bruteForce()
			a.RuleName = value(i)
			a.Entity = []ids.EntityField{{Name: value(i), Value: value(i)}, {Name: "user.name", Value: value(i)}}
			a.SourceIDs = []string{value(i)}
			out[i] = a
		}
		return out
	}
	who := principal("truc-1", auth.RoleAnalyst)
	dirty, _ := alertsHandler(t, &fakeAlerts{rows: alerts(func(i int) string { return evil[i] })}, who)
	clean, _ := alertsHandler(t, &fakeAlerts{rows: alerts(func(i int) string { return benign(evil[i]) })}, who)
	for _, target := range []string{"/alerts", "/alerts/rows?status=new"} {
		code, doc, body := page(t, dirty, target)
		if code != http.StatusOK {
			t.Fatalf("%s = %d %s", target, code, body)
		}
		_, plain, _ := page(t, clean, target)
		wantInert(t, doc, plain, body)
		cells := rows(doc)
		if len(cells) != len(evil) {
			t.Fatalf("%s: %d dòng, muốn %d", target, len(cells), len(evil))
		}
		for i, want := range map[int]string{
			0: `<script>alert(1)</script>`,
			5: "nvmd⟨U+202E⟩txt.exe",
			6: "⟨U+001B⟩[2J⟨U+001B⟩]0;x⟨U+0007⟩",
		} {
			if cells[i][2] != want {
				t.Errorf("%s: tên luật dòng %d = %q, muốn %q", target, i, cells[i][2], want)
			}
		}
	}
}
