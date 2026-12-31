package web_test

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/net/html"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/dashboard"
	platforminstall "github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
	"github.com/duongbui234/siem-go/internal/web"
)

// fakeDashboards là api.WebDashboards không có trang nào, cho những bài không nói về dashboard.
type fakeDashboards struct{}

// List không trả trang nào.
func (*fakeDashboards) List(context.Context, auth.Principal) ([]api.DashboardListed, error) {
	return nil, nil
}

// Editing luôn trả "không có trang".
func (*fakeDashboards) Editing(context.Context, auth.Principal, string) (api.DashboardEditing, error) {
	return api.DashboardEditing{}, api.ErrNoDashboard
}

// Create không tạo gì.
func (*fakeDashboards) Create(context.Context, auth.Principal, api.DashboardDraft, api.DashboardOrigin) (string, error) {
	return "", api.ErrDashboardForbidden
}

// Update luôn trả "không có trang".
func (*fakeDashboards) Update(context.Context, auth.Principal, string, int, api.DashboardDraft, api.DashboardOrigin) error {
	return api.ErrNoDashboard
}

// Copy luôn trả "không có trang".
func (*fakeDashboards) Copy(context.Context, auth.Principal, string, api.DashboardOrigin) (string, error) {
	return "", api.ErrNoDashboard
}

// Source luôn trả "không có trang".
func (*fakeDashboards) Source(context.Context, auth.Principal, string) (dashboard.File, error) {
	return dashboard.File{}, api.ErrNoDashboard
}

// SetShared luôn trả "không có trang".
func (*fakeDashboards) SetShared(context.Context, auth.Principal, string, bool, api.DashboardOrigin) (bool, error) {
	return false, api.ErrNoDashboard
}

// Import không tạo gì.
func (*fakeDashboards) Import(context.Context, auth.Principal, []byte, api.DashboardOrigin) (string, error) {
	return "", api.ErrDashboardForbidden
}

// Delete luôn trả "không có trang".
func (*fakeDashboards) Delete(context.Context, auth.Principal, string, api.DashboardOrigin) error {
	return api.ErrNoDashboard
}

// View luôn trả "không có trang".
func (*fakeDashboards) View(context.Context, auth.Principal, api.DashboardRequest, api.DashboardOrigin) (api.DashboardResult, error) {
	return api.DashboardResult{}, api.ErrNoDashboard
}

// hostile là chữ do người gửi log đặt, cố thoát khỏi chỗ đứng trong SVG và thuộc tính.
const hostile = `<script>alert(1)</script>"><svg/onload=x>`

// trialPage là trang thử đủ năm kiểu vẽ, cộng một ô tỉ lệ.
const trialPage = `id: thu
name: Trang thử
refresh: 60s
vars:
  - {name: may, label: máy, field: device.hostname}
panels:
  - {title: Tổng, viz: number, query: 'device.hostname=$may | stats count()', size: {w: 3, h: 2}}
  - {title: Tỉ lệ hỏng, viz: number, query: 'device.hostname=$may | stats count(eval(status_id=2)) as hong, count() as tong', of: tong, size: {w: 3, h: 2}}
  - {title: Theo giờ, viz: line, query: 'device.hostname=$may | timechart span=1h count()', size: {w: 12, h: 3}}
  - {title: Theo máy, viz: bar, query: 'device.hostname=$may | stats count() by device.hostname', size: {w: 6, h: 3}}
  - {title: Địa chỉ, viz: table, query: 'device.hostname=$may | top 5 src_endpoint.ip', size: {w: 6, h: 3}}
  - {title: Bản đồ, viz: map, query: 'device.hostname=$may | stats count() by source_id', size: {w: 12, h: 4}}
`

// sliceStore là kho trong bộ nhớ: trả mọi dòng, việc lọc do query làm.
type sliceStore struct{ rows []query.Row }

// Scan trả các dòng của kho.
func (s sliceStore) Scan(context.Context, query.ScanPlan) iter.Seq2[query.Row, error] {
	return func(yield func(query.Row, error) bool) {
		for _, r := range s.rows {
			if !yield(r, nil) {
				return
			}
		}
	}
}

// add thêm n sự kiện một phút trước, với giá trị của các trường theo tên.
func (s *sliceStore) add(t *testing.T, n int, values map[string]string) {
	t.Helper()
	for range n {
		r := query.Row{Time: time.Now().Add(-time.Minute)}
		r.Values[query.FieldEventID] = fmt.Sprintf("%032x", len(s.rows)+1)
		for name, v := range values {
			f, ok := query.FieldByName(name)
			if !ok {
				t.Fatalf("không có trường %q", name)
			}
			r.Values[f] = v
		}
		s.rows = append(s.rows, r)
	}
}

// auditLog giữ các dòng kiểm toán của lượt xem.
type auditLog struct {
	mu      sync.Mutex
	entries []audit.Entry
}

// Record ghi một dòng.
func (a *auditLog) Record(_ context.Context, e audit.Entry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entries = append(a.entries, e)
	return nil
}

// trialStore là dữ liệu của trang thử: 3 sự kiện hỏng ở máy có tên độc hại (nguồn "vn"), 1 của "us", 2 của "sg" (nước
// quá nhỏ, không có trên bản đồ) ở máy web1.
func trialStore(t *testing.T) sliceStore {
	t.Helper()
	var s sliceStore
	s.add(t, 3, map[string]string{"source_id": "vn", "device.hostname": hostile, "status_id": "2", "src_endpoint.ip": "10.0.0.1"})
	s.add(t, 1, map[string]string{"source_id": "us", "device.hostname": "web1", "status_id": "1", "src_endpoint.ip": "10.0.0.2"})
	s.add(t, 2, map[string]string{"source_id": "sg", "device.hostname": "web1", "status_id": "1", "src_endpoint.ip": "10.0.0.2"})
	return s
}

// newTrial dựng cổng có trang thử trên dashboard.Service thật, với một phiên "token-cu" của truc-1.
func newTrial(t *testing.T, store query.Scanner, records *auditLog) *api.Handler {
	t.Helper()
	page, err := dashboard.Parse([]byte(trialPage))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	svc, err := dashboard.New(dashboard.Config{
		Pages:  []dashboard.Page{page},
		Reader: search.Reader{Store: query.Store{Scanner: store}, Limits: search.DefaultLimits(platforminstall.Single)},
		Audit:  records, Lane: 1, Log: slog.New(slog.DiscardHandler), Metrics: prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatalf("dashboard.New: %v", err)
	}
	t.Cleanup(svc.Close)
	f := &fakeAuth{sessions: map[logging.Secret]auth.Principal{"token-cu": principal("truc-1", auth.RoleAnalyst)}}
	site, err := web.New(web.Config{
		Dashboards: svc, Coverage: noCoverage(), Sources: noSources(), Parsers: noParsers(), Health: noHealth(), People: noPeople(), Channels: noChannels(), Feeds: noFeeds(), Chain: noChain{},
		Rules: api.NewRuleDesk(&fakeRules{}, nil, noDenials{}), Exceptions: noExceptions(), Auth: f, Alerts: &fakeAlerts{},
		Triage: &fakeTriage{}, History: &fakeHistory{}, Searches: &fakeSearches{}, InstallID: install,
		Metrics: prometheus.NewRegistry(), Log: slog.New(slog.DiscardHandler),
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

// open trả thân trang ở target với phiên đã đăng nhập, sau khi kiểm mã trạng thái.
func open(t *testing.T, h http.Handler, target string, status int) string {
	t.Helper()
	w := serve(h, request(t, http.MethodGet, target, nil, signedIn))
	if w.Code != status {
		t.Fatalf("GET %s = %d, muốn %d: %s", target, w.Code, status, w.Body.String())
	}
	return w.Body.String()
}

// searchQueries trả câu tìm của mọi liên kết tới ô tìm kiếm trong body, cả liên kết trong SVG.
func searchQueries(t *testing.T, body string) []string {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("trang không đọc được: %v", err)
	}
	var out []string
	for _, href := range hrefs(doc) {
		if enc, ok := strings.CutPrefix(href, "/search?q="); ok {
			q, err := url.QueryUnescape(enc)
			if err != nil {
				t.Fatalf("liên kết %q: %v", href, err)
			}
			out = append(out, q)
		}
	}
	return out
}

// TestDashboard_FiveViz: một trang thử đủ năm kiểu vẽ; số, tỉ lệ kèm cỡ mẫu, đường, cột bấm được, bảng không có cột
// phần trăm, bản đồ có nước ngoài bản đồ ghi riêng.
func TestDashboard_FiveViz(t *testing.T) {
	t.Parallel()
	records := &auditLog{}
	h := newTrial(t, trialStore(t), records)
	body := open(t, h, "/dashboards/thu", http.StatusOK)
	for _, want := range []string{
		`>6</text>`,                    // ô tổng
		`>50%</text>`, `>3 / 6</text>`, // ô tỉ lệ kèm cỡ mẫu
		`<polyline points="`,                             // đường
		`<path class="bar" d="M`,                         // cột
		`<th>src_endpoint.ip</th><th>count</th></tr>`,    // bảng bỏ percent
		`<path class="l4"`, `<title>Việt Nam: 3</title>`, // bản đồ
		`Không có trên bản đồ: sg 2.`,
		`data-refresh="/dashboards/thu/panels?earliest=-24h&amp;latest=now"`, `data-next="60"`,
		`<script src="/static/app.js" defer></script>`,
		`placeholder="mọi máy"`, `máy: mọi máy`,
		`<a href="/dashboards">Bảng số</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("trang thiếu %q", want)
		}
	}
	// Bấm vào cột web1 mở đúng câu đã lọc; khoảng là của lượt tính.
	found := slices.ContainsFunc(searchQueries(t, body), func(q string) bool {
		return strings.HasSuffix(q, " device.hostname=web1") && strings.HasPrefix(q, "earliest=")
	})
	if !found {
		t.Errorf("không có liên kết lọc theo web1: %q", searchQueries(t, body))
	}
	if len(records.entries) != 1 {
		t.Fatalf("%d dòng kiểm toán, muốn 1", len(records.entries))
	}

	// Phần các ô cho lượt tự làm mới: không có khung trang, và kiểm toán ghi auto.
	fragment := open(t, h, "/dashboards/thu/panels?earliest=-24h&latest=now", http.StatusOK)
	if strings.Contains(fragment, "<!doctype") || !strings.Contains(fragment, `class="grid" data-next="60"`) {
		t.Errorf("phần các ô: %.200s", fragment)
	}
	if len(records.entries) != 2 || !strings.Contains(fmt.Sprintf("%+v", records.entries[1].Detail), "Auto:true") {
		t.Errorf("lượt tự làm mới: %+v", records.entries)
	}

	// Biến chọn một máy: ô tổng đổi, chữ vừa gõ trả lại ô nhập.
	chosen := open(t, h, "/dashboards/thu?var.may=web1&earliest=-1h", http.StatusOK)
	for _, want := range []string{`>3</text>`, `value="web1"`, `máy: web1`, `<option value="-1h" selected>`} {
		if !strings.Contains(chosen, want) {
			t.Errorf("trang theo web1 thiếu %q", want)
		}
	}
}

// TestSVG_Escape_T04: tên máy là thẻ <script> ra chữ ở nhãn cột, chú thích, ô bảng và ô nhập; liên kết mã hoá nó trong
// địa chỉ; không chữ nào thành thẻ hay thuộc tính.
func TestSVG_Escape_T04(t *testing.T) {
	t.Parallel()
	store := trialStore(t)
	store.add(t, 1, map[string]string{"source_id": "vn", "device.hostname": "xấu\u202etxt.exe"})
	h := newTrial(t, store, &auditLog{})
	for _, target := range []string{"/dashboards/thu", "/dashboards/thu?var.may=" + url.QueryEscape(hostile)} {
		body := open(t, h, target, http.StatusOK)
		for _, bad := range []string{"<script>alert", "<svg/onload", "\"><svg/", "\u202e"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s: trang chứa %q chưa thoát", target, bad)
			}
		}
		if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
			t.Errorf("%s: tên máy không hiện thành chữ", target)
		}
		for _, q := range searchQueries(t, body) {
			if plan, err := query.Compile(q); err != nil || plan.Stats != nil {
				t.Errorf("%s: liên kết %q: %v", target, q, err)
			}
		}
	}
	// Ký tự đảo chiều hiện thành mã, cả trong SVG.
	if body := open(t, h, "/dashboards/thu", http.StatusOK); !strings.Contains(body, "⟨U+202E⟩") {
		t.Error("ký tự đảo chiều không được hiện ra")
	}
}

// TestDashboard_WebErrors: tham số sai là 400 nói sai gì, trang không có là 404, chưa đăng nhập thì về trang đăng nhập,
// và danh sách trang liệt kê trang đi kèm.
func TestDashboard_WebErrors(t *testing.T) {
	t.Parallel()
	records := &auditLog{}
	h := newTrial(t, trialStore(t), records)
	for target, want := range map[string]struct {
		status int
		text   string
	}{
		"/dashboards":                      {http.StatusOK, `<a href="/dashboards/thu">Trang thử</a>`},
		"/dashboards/khong-co":             {http.StatusNotFound, "Không có trang này."},
		"/dashboards/thu?mau=do":           {http.StatusBadRequest, "Chỉ nhận earliest, latest"},
		"/dashboards/thu?earliest=homqua":  {http.StatusBadRequest, "earliest"},
		"/dashboards/thu?var.ai=an":        {http.StatusBadRequest, "no such variable"},
		"/dashboards/thu/panels?var.may=%": {http.StatusBadRequest, "Chỉ nhận"},
	} {
		if body := open(t, h, target, want.status); !strings.Contains(body, want.text) {
			t.Errorf("GET %s: thiếu %q trong %.300s", target, want.text, body)
		}
	}
	if w := serve(h, request(t, http.MethodGet, "/dashboards/thu", nil)); w.Code != http.StatusSeeOther {
		t.Errorf("chưa đăng nhập: %d", w.Code)
	}
	if len(records.entries) != 0 {
		t.Errorf("yêu cầu hỏng vẫn ghi kiểm toán: %+v", records.entries)
	}
	if !errors.Is(api.ErrNoDashboard, dashboard.ErrNoPage) {
		t.Error("bí danh lỗi lệch")
	}
}
