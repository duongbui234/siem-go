package web_test

import (
	"context"
	"errors"
	texthtml "html"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/net/html"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
	"github.com/duongbui234/siem-go/internal/web"
)

// Seam: api.Handler → web.Site → interface web.Searches, với dịch vụ giả. Vòng đời thật của câu tìm có bài ở gói
// search; đường trình duyệt đi tới PostgreSQL ở web_integration_test.go.

// jobID là mã câu tìm của các bài.
var jobID = uuid.MustParse("01920000-0000-7000-8000-00000000000a")

// jobTime là lúc câu của các bài được đặt.
var jobTime = time.Date(2026, 12, 28, 2, 0, 0, 0, time.UTC)

// fakeSearches là web.Searches giả: câu và trang kết quả đặt sẵn, mọi lần đổi được ghi lại. Create và Save biên dịch
// câu thật, nên lỗi cú pháp của bài là lỗi người dùng thấy.
type fakeSearches struct {
	mu         sync.Mutex
	jobs       map[uuid.UUID]search.Search
	pages      map[int]search.Page // trang kết quả của jobID theo số trang
	pageErr    error               // lỗi của Page
	err        error               // lỗi của Create, Cancel, Save, Unsave
	created    []search.Request
	calls      []string // "cancel <mã>", "save <tên>=<câu>", "unsave <mã>"
	savedRows  []search.Saved
	recentRows []search.Search
	events     map[string]query.Record // sự kiện theo mã
	eventErr   error                   // lỗi của Event
	eventTimes []time.Time             // giờ của mỗi lần hỏi Event
	backtests  []search.Backtest       // các lần thử luật đã đặt
}

// Event cài web.Searches.
func (f *fakeSearches) Event(_ context.Context, _ auth.Principal, at time.Time, id string) (query.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.eventTimes = append(f.eventTimes, at)
	rec, ok := f.events[id]
	switch {
	case f.eventErr != nil:
		return query.Record{}, f.eventErr
	case !ok:
		return query.Record{}, search.ErrNoEvent
	}
	return rec, nil
}

// CreateBacktest cài web.Searches: ghi lại lần thử và trả câu jobID, hay lỗi err đã đặt.
func (f *fakeSearches) CreateBacktest(_ context.Context, _ auth.Principal, req search.Backtest, _ search.Origin) (search.Search, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return search.Search{}, f.err
	}
	f.backtests = append(f.backtests, req)
	return search.Search{ID: jobID, State: search.Queued, Kind: search.KindBacktest, Rule: req.Rule}, nil
}

// Create cài api.Searches.
func (f *fakeSearches) Create(_ context.Context, _ auth.Principal, req search.Request, _ search.Origin) (search.Search, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.created = append(f.created, req)
	if f.err != nil {
		return search.Search{}, f.err
	}
	if _, err := query.Compile(req.Query); err != nil {
		return search.Search{}, err
	}
	return search.Search{ID: jobID, State: search.Queued, Query: req.Query}, nil
}

// Get cài api.Searches.
func (f *fakeSearches) Get(_ context.Context, _ auth.Principal, id uuid.UUID) (search.Search, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	job, ok := f.jobs[id]
	if !ok {
		return search.Search{}, search.ErrNotFound
	}
	return job, nil
}

// Page cài api.Searches.
func (f *fakeSearches) Page(_ context.Context, _ auth.Principal, _ uuid.UUID, page int) (search.Page, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.pages[page]
	switch {
	case f.pageErr != nil:
		return search.Page{}, f.pageErr
	case !ok:
		return search.Page{}, search.ErrNotFound
	}
	return p, nil
}

// Cancel cài api.Searches.
func (f *fakeSearches) Cancel(_ context.Context, _ auth.Principal, id uuid.UUID, _ search.Origin) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "cancel "+id.String())
	return f.err
}

// Save cài api.Searches.
func (f *fakeSearches) Save(_ context.Context, _ auth.Principal, name, q string, _ search.Origin) (search.Saved, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "save "+name+"="+q)
	return search.Saved{ID: jobID, Name: name, Query: q}, f.err
}

// SavedSearches cài api.Searches.
func (f *fakeSearches) SavedSearches(context.Context, auth.Principal) ([]search.Saved, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.savedRows, nil
}

// Unsave cài api.Searches.
func (f *fakeSearches) Unsave(_ context.Context, _ auth.Principal, id uuid.UUID, _ search.Origin) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "unsave "+id.String())
	return f.err
}

// Recent cài web.Searches.
func (f *fakeSearches) Recent(context.Context, auth.Principal, int) ([]search.Search, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.recentRows, nil
}

// job trả một câu ở trạng thái state, đặt lúc jobTime cho khoảng một giờ trước đó.
func job(state search.State, q string) search.Search {
	return search.Search{ID: jobID, State: state, Query: q, Earliest: jobTime.Add(-time.Hour), Latest: jobTime, CreatedAt: jobTime}
}

// withJob là dịch vụ giả có đúng câu j.
func withJob(j search.Search) *fakeSearches {
	return &fakeSearches{jobs: map[uuid.UUID]search.Search{j.ID: j}}
}

// vnAnalyst là truc-1, được tìm, ở múi giờ Việt Nam để bài thấy giờ được đổi.
func vnAnalyst() auth.Principal {
	p := principal("truc-1", auth.RoleAnalyst)
	p.TimeZone = "Asia/Ho_Chi_Minh"
	return p
}

// searchHandler dựng cổng có trang trên dịch vụ câu tìm giả f, với phiên "token-cu" của who.
func searchHandler(t *testing.T, f *fakeSearches, who auth.Principal) *api.Handler {
	t.Helper()
	sessions := &fakeAuth{sessions: map[logging.Secret]auth.Principal{"token-cu": who}}
	site, err := web.New(web.Config{
		Dashboards: &fakeDashboards{}, Coverage: noCoverage(),
		Sources: noSources(), Parsers: noParsers(), Health: noHealth(), People: noPeople(), Channels: noChannels(), Feeds: noFeeds(), Chain: noChain{},
		Rules:      api.NewRuleDesk(&fakeRules{}, nil, noDenials{}),
		Exceptions: noExceptions(),
		Auth:       sessions, Alerts: &fakeAlerts{}, Triage: &fakeTriage{}, History: &fakeHistory{}, Searches: f,
		InstallID: install, Metrics: prometheus.NewRegistry(), Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := api.NewHandler(api.HandlerConfig{
		Web: site, Alerts: emptyStore{}, Triage: emptyStore{}, Searches: f, Denials: noDenials{}, Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// byName trả phần tử tag đầu tiên có thuộc tính key bằng value, hay dừng bài.
func byName(t *testing.T, doc *html.Node, tag, key, value string) *html.Node {
	t.Helper()
	for _, n := range elements(doc, tag) {
		if attr(n, key) == value {
			return n
		}
	}
	t.Fatalf("không có <%s %s=%q>", tag, key, value)
	return nil
}

// inner trả đúng chữ trong n, không gộp khoảng trắng: cho ô câu, nơi từng ký tự đều có nghĩa.
func inner(n *html.Node) string {
	var b strings.Builder
	for c := range n.Descendants() {
		if c.Type == html.TextNode {
			b.WriteString(c.Data)
		}
	}
	return b.String()
}

// selected trả giá trị của mục đang chọn trong ô khoảng giờ.
func selected(t *testing.T, doc *html.Node) string {
	t.Helper()
	for _, o := range elements(byName(t, doc, "select", "name", "range"), "option") {
		if slices.ContainsFunc(o.Attr, func(a html.Attribute) bool { return a.Key == "selected" }) {
			return attr(o, "value")
		}
	}
	return ""
}

// hrefs trả địa chỉ của mọi liên kết trong trang.
func hrefs(doc *html.Node) []string {
	var out []string
	for _, a := range elements(doc, "a") {
		out = append(out, attr(a, "href"))
	}
	return out
}

// TestWeb_SearchForm: trang tìm có ô câu rỗng, khoảng mặc định 24 giờ, câu đã lưu kèm nút xoá và câu gần đây. Địa chỉ
// mang q, from, to chỉ điền sẵn, không đặt câu nào.
func TestWeb_SearchForm(t *testing.T) {
	t.Parallel()
	f := &fakeSearches{
		savedRows:  []search.Saved{{ID: jobID, Name: "root hỏng", Query: "user.name=root"}},
		recentRows: []search.Search{job(search.Done, "class_uid=3002")},
	}
	h := searchHandler(t, f, vnAnalyst())

	code, doc, body := page(t, h, "/search")
	if code != http.StatusOK {
		t.Fatalf("GET /search = %d %s", code, body)
	}
	if q := inner(byName(t, doc, "textarea", "name", "q")); q != "" || selected(t, doc) != "24h" {
		t.Errorf("ô câu %q, khoảng %q; muốn rỗng và 24h", q, selected(t, doc))
	}
	for _, want := range []string{"/search?q=user.name%3Droot", "/search/" + jobID.String()} {
		if !slices.Contains(hrefs(doc), want) {
			t.Errorf("thiếu liên kết %s trong %q", want, hrefs(doc))
		}
	}
	for _, want := range []string{"/search", "/saved-searches/" + jobID.String() + "/delete"} {
		if !slices.Contains(forms(doc), want) {
			t.Errorf("thiếu form %s trong %q", want, forms(doc))
		}
	}
	if all := text(doc); !strings.Contains(all, "root hỏng") || !strings.Contains(all, "28/12 09:00 +07:00") || !strings.Contains(all, "xong") {
		t.Errorf("thiếu tên câu lưu, giờ địa phương hay trạng thái của câu gần đây: %s", body)
	}

	_, doc, _ = page(t, h, "/search?q=a%3Db&from=2026-12-28T01:00:00Z&to=2026-12-28T02:00:00Z")
	from := attr(byName(t, doc, "input", "name", "from"), "value")
	to := attr(byName(t, doc, "input", "name", "to"), "value")
	if q := inner(byName(t, doc, "textarea", "name", "q")); q != "a=b" || selected(t, doc) != "custom" ||
		from != "2026-12-28T08:00:00" || to != "2026-12-28T09:00:00" {
		t.Errorf("điền sẵn: câu %q, khoảng %q, %s – %s", q, selected(t, doc), from, to)
	}
	if len(f.created) != 0 {
		t.Errorf("mở trang đã đặt câu: %+v", f.created)
	}
}

// searchFormValues là thân form tìm.
func searchFormValues(q, span, from, to string) url.Values {
	return url.Values{"q": {q}, "range": {span}, "from": {from}, "to": {to}}
}

// TestWeb_QueryHelp: trang tra cứu dựng từ đúng bảng bộ biên dịch dùng, có đường tới từ trang tìm kiếm, và đòi đăng
// nhập.
func TestWeb_QueryHelp(t *testing.T) {
	t.Parallel()
	h := newHandler(t, &fakeAuth{})
	search := serve(h, request(t, http.MethodGet, "/search", nil, signedIn))
	if !strings.Contains(search.Body.String(), `href="/help/query"`) {
		t.Errorf("trang tìm kiếm không dẫn tới trang tra cứu: %s", search.Body)
	}
	w := serve(h, request(t, http.MethodGet, "/help/query", nil, signedIn))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /help/query = %d", w.Code)
	}
	for _, f := range query.Functions() {
		if !strings.Contains(w.Body.String(), "<code>"+texthtml.EscapeString(f.Signature)+"</code>") {
			t.Errorf("trang thiếu hàm %s", f.Name)
		}
	}
	for _, c := range query.Commands() {
		if !strings.Contains(w.Body.String(), "<code>"+texthtml.EscapeString(c.Signature)+"</code>") {
			t.Errorf("trang thiếu lệnh %s", c.Name)
		}
	}
	// Người đặt câu phải tra được phép nào chạy trong siem-go, vì đường đó có trần dòng quét.
	if !strings.Contains(w.Body.String(), "Câu chạy ở đâu") || !strings.Contains(w.Body.String(), "<code>values</code>") {
		t.Errorf("trang không nói câu nào chạy ở kho")
	}
	if out := serve(h, request(t, http.MethodGet, "/help/query", nil)); out.Code != http.StatusSeeOther {
		t.Errorf("chưa đăng nhập = %d, muốn 303", out.Code)
	}
}

// TestWeb_SearchSubmit: form đặt đúng câu và đúng khoảng rồi chuyển tới trang kết quả. Giờ tự chọn được đọc theo múi
// giờ của bản cài; xuống dòng kiểu form (CRLF) đổi về LF.
func TestWeb_SearchSubmit(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		form url.Values
		want search.Request
	}{
		"mặc định":    {url.Values{"q": {"user.name=an"}}, search.Request{Query: "user.name=an", Earliest: "-24h", Latest: "now"}},
		"15 phút":     {searchFormValues("user.name=an", "15m", "", ""), search.Request{Query: "user.name=an", Earliest: "-15m", Latest: "now"}},
		"1 giờ":       {searchFormValues("user.name=an", "1h", "", ""), search.Request{Query: "user.name=an", Earliest: "-1h", Latest: "now"}},
		"7 ngày":      {searchFormValues("user.name=an", "7d", "", ""), search.Request{Query: "user.name=an", Earliest: "-7d", Latest: "now"}},
		"30 ngày":     {searchFormValues("user.name=an", "30d", "", ""), search.Request{Query: "user.name=an", Earliest: "-30d", Latest: "now"}},
		"bỏ qua from": {searchFormValues("user.name=an", "1h", "2026-01-01T00:00", ""), search.Request{Query: "user.name=an", Earliest: "-1h", Latest: "now"}},
		"tự chọn": {
			searchFormValues("user.name=an\r\nOR user.name=binh", "custom", "2026-12-28T08:00", "2026-12-28T09:30:15"),
			search.Request{Query: "user.name=an\nOR user.name=binh", Earliest: "2026-12-28T08:00:00+07:00", Latest: "2026-12-28T09:30:15+07:00"},
		},
		"tự chọn, giờ đủ múi": {
			searchFormValues("user.name=an", "custom", "2026-12-28T01:00:00.5Z", "2026-12-28T02:00:00Z"),
			search.Request{Query: "user.name=an", Earliest: "2026-12-28T08:00:00.5+07:00", Latest: "2026-12-28T09:00:00+07:00"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := &fakeSearches{}
			w := serve(searchHandler(t, f, vnAnalyst()), request(t, http.MethodPost, "/search", tt.form, signedIn))
			if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/search/"+jobID.String() {
				t.Fatalf("= %d %q %s", w.Code, w.Header().Get("Location"), w.Body)
			}
			if len(f.created) != 1 || f.created[0] != tt.want {
				t.Errorf("Create(%+v), muốn %+v", f.created, tt.want)
			}
		})
	}
}

// TestWeb_SearchRefused: câu không đặt được thì trang tìm giữ nguyên chữ đã gõ và nói vì sao; lỗi cú pháp còn tô đúng
// chỗ sai.
func TestWeb_SearchRefused(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		form       url.Values
		err        error
		code       int
		says, mark string
		retry      string
	}{
		"cú pháp": {
			form: searchFormValues("user.name==root ⚠️", "1h", "", ""), code: http.StatusBadRequest,
			says: "unexpected = (use = to compare)", mark: "=",
		},
		"cú pháp ở cuối câu": {
			form: searchFormValues("user.name=", "1h", "", ""), code: http.StatusBadRequest, says: "ký tự thứ 11", mark: "⟨hết câu⟩",
		},
		"thiếu giờ tự chọn": {
			form: searchFormValues("user.name=an", "custom", "2026-12-28T08:00", ""), code: http.StatusBadRequest, says: "Chọn đủ",
		},
		"giờ viết sai": {
			form: searchFormValues("user.name=an", "custom", "hôm qua", "2026-12-28T08:00"), code: http.StatusBadRequest, says: "Chọn đủ",
		},
		"khoảng lạ": {form: searchFormValues("user.name=an", "2y", "", ""), code: http.StatusBadRequest, says: "không có trong danh sách"},
		"giờ ngược": {
			form: searchFormValues("user.name=an", "1h", "", ""), err: search.ErrBadRange, code: http.StatusBadRequest,
			says: "trước giờ kết thúc",
		},
		"thiếu quyền mọi nguồn": {
			form: searchFormValues("user.name=an", "1h", "", ""), err: query.ErrNeedAllSources, code: http.StatusForbidden,
			says: "mọi nguồn log",
		},
		"hàng chờ đầy": {
			form: searchFormValues("user.name=an", "1h", "", ""), err: search.ErrQueueFull, code: http.StatusTooManyRequests,
			says: "đang chờ", retry: "5",
		},
		"kho chết": {
			form: searchFormValues("user.name=an", "1h", "", ""), err: errors.New("dial: refused"), code: http.StatusServiceUnavailable,
			says: "kho dữ liệu", retry: "5",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := &fakeSearches{err: tt.err}
			w := serve(searchHandler(t, f, vnAnalyst()), request(t, http.MethodPost, "/search", tt.form, signedIn))
			doc, err := html.Parse(strings.NewReader(w.Body.String()))
			if err != nil {
				t.Fatal(err)
			}
			if w.Code != tt.code || !strings.Contains(w.Body.String(), tt.says) || w.Header().Get("Retry-After") != tt.retry {
				t.Errorf("= %d Retry-After %q, muốn %d có chữ %q: %s", w.Code, w.Header().Get("Retry-After"), tt.code, tt.says, w.Body)
			}
			if got := inner(byName(t, doc, "textarea", "name", "q")); got != tt.form.Get("q") {
				t.Errorf("ô câu = %q, muốn giữ nguyên %q", got, tt.form.Get("q"))
			}
			if got := attr(byName(t, doc, "input", "name", "from"), "value"); got != tt.form.Get("from") {
				t.Errorf("ô from = %q, muốn %q", got, tt.form.Get("from"))
			}
			if tt.mark != "" {
				marks := elements(doc, "mark")
				if len(marks) != 1 || inner(marks[0]) != tt.mark {
					t.Errorf("chỗ tô = %d phần tử %q, muốn %q", len(marks), text(doc), tt.mark)
				}
			}
		})
	}
}

// TestWeb_SearchTooLarge: form lớn hơn trần bị từ chối trước khi đặt câu; câu dài đúng trần của ngôn ngữ thì vẫn lọt.
func TestWeb_SearchTooLarge(t *testing.T) {
	t.Parallel()
	f := &fakeSearches{}
	h := searchHandler(t, f, vnAnalyst())
	long := `user.name="` + strings.Repeat("ộ", (8<<10-12)/3) + `"`
	if w := serve(h, request(t, http.MethodPost, "/search", searchFormValues(long, "1h", "", ""), signedIn)); w.Code != http.StatusSeeOther {
		t.Errorf("câu dài nhất = %d", w.Code)
	}
	w := serve(h, request(t, http.MethodPost, "/search", searchFormValues(strings.Repeat("x", 40<<10), "1h", "", ""), signedIn))
	if w.Code != http.StatusRequestEntityTooLarge || len(f.created) != 1 {
		t.Errorf("form quá lớn = %d, %d lần đặt", w.Code, len(f.created))
	}
}

// TestWeb_SearchPending: câu đang chờ hay đang chạy có thanh tiến độ, nút huỷ, lời tự tải lại cho trình duyệt tắt
// JavaScript, và script nghe luồng tiến độ.
func TestWeb_SearchPending(t *testing.T) {
	t.Parallel()
	for state, says := range map[search.State]string{search.Queued: "đang chờ", search.Running: "đang chạy"} {
		t.Run(string(state), func(t *testing.T) {
			t.Parallel()
			j := job(state, "user.name=an")
			j.RowsRead, j.RowsTotal = 30, 120
			code, doc, body := page(t, searchHandler(t, withJob(j), vnAnalyst()), "/search/"+jobID.String())
			if code != http.StatusOK || !strings.Contains(body, says) {
				t.Fatalf("= %d %s", code, body)
			}
			if !strings.Contains(body, `<noscript><meta http-equiv="refresh" content="2"></noscript>`) {
				t.Error("thiếu lời tự tải lại khi tắt JavaScript")
			}
			bar := byName(t, doc, "progress", "max", "120")
			if attr(bar, "value") != "30" {
				t.Errorf("thanh tiến độ = %v", bar.Attr)
			}
			if events := attr(byName(t, doc, "div", "id", "progress"), "data-events"); events != "/v1/searches/"+jobID.String()+"/events" {
				t.Errorf("data-events = %q", events)
			}
			byName(t, doc, "script", "src", "/static/search.js")
			if !slices.Contains(forms(doc), "/search/"+jobID.String()+"/cancel") {
				t.Errorf("thiếu nút huỷ: %q", forms(doc))
			}
		})
	}
}

// TestWeb_SearchCanceling: đã bấm huỷ mà câu chưa dừng hẳn thì trang nói "đang huỷ" và không mời bấm huỷ lần nữa,
// vẫn tự theo dõi tới khi có kết cục.
func TestWeb_SearchCanceling(t *testing.T) {
	t.Parallel()
	j := job(search.Running, "user.name=an")
	j.Canceling = true
	code, doc, body := page(t, searchHandler(t, withJob(j), vnAnalyst()), "/search/"+jobID.String())
	if code != http.StatusOK || !strings.Contains(mainText(doc), "đang huỷ") {
		t.Fatalf("= %d %s", code, body)
	}
	if slices.Contains(forms(doc), "/search/"+jobID.String()+"/cancel") {
		t.Error("không được còn nút huỷ")
	}
	box := byName(t, doc, "div", "id", "progress")
	if attr(box, "data-canceling") != "true" || !strings.Contains(body, `http-equiv="refresh"`) {
		t.Errorf("trang phải tự theo dõi và báo cho script đừng ghi đè trạng thái: %s", body)
	}
}

// TestWeb_SearchDone: kết quả là bảng mang đúng tên cột, đường tính và cờ "chưa đủ" kèm tên trần; cột time in theo
// múi giờ của bản cài (ADR-0048), ô không phải giờ giữ nguyên; lật trang bằng ?cursor=; không còn tự tải lại.
func TestWeb_SearchDone(t *testing.T) {
	t.Parallel()
	j := job(search.Done, "user.name=an")
	j.Path, j.Partial = query.PathGo, []string{query.FlagScannedRows}
	j.Warnings = []string{`"*" trong ngoặc <b>kép</b>`}
	j.Lookups = []query.TableUse{{Table: "ip_xau", Version: 8}, {Table: "may", Version: 0}}
	f := withJob(j)
	f.pages = map[int]search.Page{
		0: {Columns: []string{"time", "user.name"}, Rows: [][]string{{"2026-12-28T01:02:03.456Z", "root"}, {"t2", "2026-12-28T01:02:03Z"}}, Next: 1, Path: j.Path, Partial: j.Partial},
		1: {Columns: []string{"time", "user.name"}, Rows: [][]string{{"t3", "an"}}, Path: j.Path, Partial: j.Partial},
	}
	h := searchHandler(t, f, vnAnalyst())
	base := "/search/" + jobID.String()

	code, doc, body := page(t, h, base)
	if code != http.StatusOK {
		t.Fatalf("= %d %s", code, body)
	}
	want := [][]string{{"28/12/2026 08:02:03.456 +07:00", "root"}, {"t2", "2026-12-28T01:02:03Z"}}
	if got := rows(doc); !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("dòng = %q, muốn %q", got, want)
	}
	var head []string
	for _, th := range elements(doc, "th") {
		head = append(head, text(th))
	}
	if !slices.Equal(head, []string{"time", "user.name"}) {
		t.Errorf("cột = %q", head)
	}
	for _, want := range []string{
		"Đường tính: Go", "Chưa đủ", "scanned-rows", "28/12 08:00 +07:00", `Nhắc: "*" trong ngoặc <b>kép</b>`,
		"Bảng tra đã dùng: ip_xau bản 8, may (chưa có dữ liệu)",
	} {
		if !strings.Contains(text(doc), want) {
			t.Errorf("thiếu %q: %s", want, body)
		}
	}
	if strings.Contains(body, "http-equiv") || strings.Contains(body, "<script") {
		t.Error("trang đã xong không được tự tải lại hay nạp script")
	}
	if !slices.Contains(hrefs(doc), base+"?cursor=1") {
		t.Errorf("thiếu trang sau: %q", hrefs(doc))
	}
	if inner(byName(t, doc, "textarea", "name", "q")) != "user.name=an" || selected(t, doc) != "custom" ||
		attr(byName(t, doc, "input", "name", "from"), "value") != "2026-12-28T08:00:00" {
		t.Error("form chạy lại phải giữ câu và đúng khoảng giờ của câu")
	}
	if !slices.Contains(forms(doc), "/saved-searches") || attr(byName(t, doc, "input", "name", "search"), "value") != jobID.String() {
		t.Errorf("thiếu form lưu câu theo mã: %q", forms(doc))
	}

	_, doc, _ = page(t, h, base+"?cursor=1")
	if got := rows(doc); len(got) != 1 || got[0][0] != "t3" || !slices.Contains(hrefs(doc), base+"?cursor=0") {
		t.Errorf("trang hai = %q, liên kết %q", got, hrefs(doc))
	}
}

// TestWeb_SearchOutcomes: mỗi kết cục không có bảng nói rõ chuyện gì xảy ra, và trang không tự tải lại mãi.
func TestWeb_SearchOutcomes(t *testing.T) {
	t.Parallel()
	failed := func(code string) search.Search {
		j := job(search.Failed, "user.name=an")
		j.ErrorCode, j.ErrorText = code, "chữ của máy chủ về "+code
		return j
	}
	done := job(search.Done, "user.name=an")
	done.Path = query.PathClickHouse
	for name, tt := range map[string]struct {
		job     search.Search
		pageErr error
		pages   map[int]search.Page
		says    []string
	}{
		"kho chết":        {job: failed(search.CodeStoreUnavailable), says: []string{"Kho sự kiện đang không trả lời", "chữ của máy chủ"}},
		"quá trần dòng":   {job: failed(search.CodeLimitRows), says: []string{"quá nhiều dòng", "limit-rows"}},
		"quá trần giờ":    {job: failed(search.CodeLimitTime), says: []string{"quá thời gian", "limit-time"}},
		"quá trần nhớ":    {job: failed(search.CodeLimitMemory), says: []string{"bộ nhớ", "limit-memory"}},
		"quá trần nhóm":   {job: failed(search.CodeLimitGroups), says: []string{"nhiều nhóm hay giá trị", "dùng top", "limit-groups"}},
		"quá trần ô giờ":  {job: failed(search.CodeLimitBuckets), says: []string{"10.000 ô thời gian", "limit-buckets"}},
		"mất quyền":       {job: failed(search.CodeAccessLost), says: []string{"Quyền của bạn", "access-lost"}},
		"mất người chạy":  {job: failed(search.CodeRunnerLost), says: []string{"Hai lần", "runner-lost"}},
		"lỗi trong":       {job: failed(search.CodeInternal), says: []string{"gặp lỗi", "internal"}},
		"đã huỷ":          {job: job(search.Canceled, "user.name=an"), says: []string{"đã huỷ"}},
		"hết hạn":         {job: job(search.Expired, "user.name=an"), says: []string{"quá hạn giữ"}},
		"hết hạn lúc đọc": {job: done, pageErr: search.ErrExpired, says: []string{"quá hạn giữ"}},
		"mất kết quả":     {job: done, pageErr: search.ErrResultLost, says: []string{"Kết quả không còn"}},
		"không dòng nào": {
			job: done, pages: map[int]search.Page{0: {Columns: []string{"time"}, Path: query.PathClickHouse}},
			says: []string{"Không có dòng nào", "Đường tính: ClickHouse"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := withJob(tt.job)
			f.pageErr, f.pages = tt.pageErr, tt.pages
			code, doc, body := page(t, searchHandler(t, f, vnAnalyst()), "/search/"+jobID.String())
			if code != http.StatusOK || strings.Contains(body, "http-equiv") {
				t.Fatalf("= %d %s", code, body)
			}
			for _, want := range tt.says {
				if !strings.Contains(text(doc), want) {
					t.Errorf("thiếu %q: %s", want, body)
				}
			}
		})
	}
}

// TestWeb_SearchBadAddress: mã sai dạng, câu không thấy được, hay trang không có là 404; cursor không phải số là 400.
func TestWeb_SearchBadAddress(t *testing.T) {
	t.Parallel()
	done := job(search.Done, "user.name=an")
	f := withJob(done)
	f.pages = map[int]search.Page{0: {Columns: []string{"time"}}}
	h := searchHandler(t, f, vnAnalyst())
	base := "/search/" + jobID.String()
	for target, want := range map[string]int{
		"/search/abc":                                  http.StatusNotFound,
		"/search/urn:uuid:" + jobID.String():           http.StatusNotFound,
		"/search/01920000-0000-7000-8000-00000000000b": http.StatusNotFound,
		base + "?cursor=7":                             http.StatusNotFound,
		base + "?cursor=-1":                            http.StatusBadRequest,
		base + "?cursor=x":                             http.StatusBadRequest,
		base:                                           http.StatusOK,
	} {
		if code, _, body := page(t, h, target); code != want {
			t.Errorf("%s = %d, muốn %d: %s", target, code, want, body)
		}
	}
}

// TestWeb_SearchActions: huỷ, lưu và xoá đi qua đúng dịch vụ rồi chuyển về trang đang xem; lỗi thì nói ra.
func TestWeb_SearchActions(t *testing.T) {
	t.Parallel()
	id := jobID.String()
	stored := "user.name=\"⚠️\""
	for name, tt := range map[string]struct {
		target string
		form   url.Values
		err    error
		code   int
		to     string // Location khi 303
		says   string
		call   string
	}{
		"huỷ":          {target: "/search/" + id + "/cancel", form: url.Values{}, code: http.StatusSeeOther, to: "/search/" + id, call: "cancel " + id},
		"huỷ không có": {target: "/search/" + id + "/cancel", form: url.Values{}, err: search.ErrNotFound, code: http.StatusNotFound, call: "cancel " + id},
		"lưu": {
			target: "/saved-searches", form: url.Values{"search": {id}, "name": {"của tôi"}},
			code: http.StatusSeeOther, to: "/search/" + id + "?saved=1", call: "save của tôi=" + stored,
		},
		"lưu trùng tên": {
			target: "/saved-searches", form: url.Values{"search": {id}, "name": {"của tôi"}}, err: search.ErrNameTaken,
			code: http.StatusConflict, says: "đã có câu lưu tên này", call: "save của tôi=" + stored,
		},
		"lưu đầy": {
			target: "/saved-searches", form: url.Values{"search": {id}, "name": {"của tôi"}}, err: search.ErrSavedFull,
			code: http.StatusConflict, says: "đủ số câu lưu", call: "save của tôi=" + stored,
		},
		"tên sai": {
			target: "/saved-searches", form: url.Values{"search": {id}, "name": {" "}}, err: search.ErrSavedName,
			code: http.StatusBadRequest, says: "Tên phải", call: "save  =" + stored,
		},
		"lưu câu không có": {
			target: "/saved-searches", form: url.Values{"search": {"01920000-0000-7000-8000-00000000000b"}, "name": {"x"}},
			code: http.StatusNotFound,
		},
		"xoá": {target: "/saved-searches/" + id + "/delete", form: url.Values{}, code: http.StatusSeeOther, to: "/search", call: "unsave " + id},
		"xoá không có": {
			target: "/saved-searches/" + id + "/delete", form: url.Values{}, err: search.ErrNotFound,
			code: http.StatusNotFound, call: "unsave " + id,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := withJob(job(search.Canceled, stored))
			f.err = tt.err
			w := serve(searchHandler(t, f, vnAnalyst()), request(t, http.MethodPost, tt.target, tt.form, signedIn))
			if w.Code != tt.code || w.Header().Get("Location") != tt.to || !strings.Contains(w.Body.String(), tt.says) {
				t.Errorf("= %d %q %s", w.Code, w.Header().Get("Location"), w.Body)
			}
			var want []string
			if tt.call != "" {
				want = []string{tt.call}
			}
			if !slices.Equal(f.calls, want) {
				t.Errorf("gọi %q, muốn %q", f.calls, want)
			}
		})
	}
}

// TestWeb_SearchNeedsPermission: vai trò không có events.search không thấy mục tìm kiếm ở trang khác, và gõ thẳng địa
// chỉ hay gửi thẳng form là 403, không chạm dịch vụ.
func TestWeb_SearchNeedsPermission(t *testing.T) {
	t.Parallel()
	role := auth.NewRole("chi-canh-bao", []string{string(auth.AlertsRead)}, nil, false)
	without := auth.UserPrincipal(auth.User{ID: uuid.New(), Login: "xem-1"}, role)
	f := withJob(job(search.Done, "user.name=an"))
	h := searchHandler(t, f, without)
	code, doc, _ := page(t, h, "/alerts")
	if code != http.StatusOK || slices.Contains(hrefs(doc), "/search") {
		t.Errorf("/alerts = %d, liên kết %q; không được có mục tìm kiếm", code, hrefs(doc))
	}
	for _, target := range []string{"/search", "/search/" + jobID.String()} {
		if code, _, _ := page(t, h, target); code != http.StatusForbidden {
			t.Errorf("GET %s = %d, muốn 403", target, code)
		}
	}
	for _, target := range []string{"/search", "/search/" + jobID.String() + "/cancel", "/saved-searches", "/saved-searches/" + jobID.String() + "/delete"} {
		w := serve(h, request(t, http.MethodPost, target, searchFormValues("user.name=an", "1h", "", ""), signedIn))
		if w.Code != http.StatusForbidden {
			t.Errorf("POST %s = %d, muốn 403", target, w.Code)
		}
	}
	if len(f.created)+len(f.calls) != 0 {
		t.Errorf("dịch vụ bị chạm: %+v %q", f.created, f.calls)
	}
	if _, doc, _ := page(t, searchHandler(t, f, vnAnalyst()), "/alerts"); !slices.Contains(hrefs(doc), "/search") {
		t.Error("người được tìm phải thấy mục tìm kiếm")
	}
}

// TestWeb_EvilStrings_T04_Search: chuỗi độc ở tên cột do người viết câu đặt, ở ô kết quả, ở câu, ở chữ lỗi và ở tên
// câu lưu đều chỉ hiện thành chữ.
func TestWeb_EvilStrings_T04_Search(t *testing.T) {
	t.Parallel()
	build := func(value func(i int) string) *fakeSearches {
		done := job(search.Done, strings.Join([]string{value(0), value(2), value(5), value(8)}, " "))
		done.Path = query.PathGo
		failed := job(search.Failed, value(1))
		failed.ID, failed.ErrorCode, failed.ErrorText = uuid.MustParse("01920000-0000-7000-8000-00000000000c"), search.CodeInternal, value(6)
		cells := make([][]string, len(evil))
		columns := make([]string, len(evil))
		for i := range cells {
			columns[i] = value(i)
			cells[i] = make([]string, len(evil))
			for j := range cells[i] {
				cells[i][j] = value((i + j) % len(evil))
			}
		}
		f := &fakeSearches{
			jobs:  map[uuid.UUID]search.Search{done.ID: done, failed.ID: failed},
			pages: map[int]search.Page{0: {Columns: columns, Rows: cells, Path: done.Path}},
		}
		for i := range evil {
			f.savedRows = append(f.savedRows, search.Saved{ID: done.ID, Name: value(i), Query: value(i)})
			recent := done
			recent.Query = value(i)
			f.recentRows = append(f.recentRows, recent)
		}
		return f
	}
	dirty := searchHandler(t, build(func(i int) string { return evil[i] }), vnAnalyst())
	clean := searchHandler(t, build(func(int) string { return "lanh" }), vnAnalyst())
	for _, target := range []string{
		"/search", "/search/" + jobID.String(), "/search/01920000-0000-7000-8000-00000000000c",
		"/search?q=" + url.QueryEscape(strings.Join(evil, " ")),
	} {
		code, doc, body := page(t, dirty, target)
		if code != http.StatusOK {
			t.Fatalf("%s = %d %s", target, code, body)
		}
		plainTarget := target
		if strings.Contains(target, "?q=") {
			plainTarget = "/search?q=lanh"
		}
		_, plain, _ := page(t, clean, plainTarget)
		wantInert(t, doc, plain, body)
		if strings.Contains(target, "/search/") && !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") &&
			!strings.Contains(body, "nvmd⟨U+202E⟩txt.exe") && !strings.Contains(body, "⟨U+001B⟩") {
			t.Errorf("%s: chữ độc phải đọc được như chữ: %s", target, body)
		}
	}
}
