package web_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/dashboard"
	platforminstall "github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
	"github.com/duongbui234/siem-go/internal/web"
)

// pageShelf là dashboard.UserPages trong bộ nhớ cho các bài của trang: đủ những điều form dựa vào (tên lấy từ tệp, số
// bản khi sửa). writes đếm lần ghi được, để bài CSRF thấy không gì đổi; fail làm mọi lần ghi hỏng.
type pageShelf struct {
	mu     sync.Mutex
	rows   map[string]dashboard.Stored
	writes int
	fail   error
}

// List trả mọi trang người xem thấy được.
func (p *pageShelf) List(_ context.Context, viewer uuid.UUID, all bool) ([]dashboard.Stored, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []dashboard.Stored
	for _, row := range p.rows {
		if !row.Shared && row.OwnerID != viewer {
			if !all {
				continue
			}
			row.Summary = dashboard.Summary{}
		}
		row.Source = ""
		out = append(out, row)
	}
	return out, nil
}

// Get trả một trang.
func (p *pageShelf) Get(_ context.Context, key string) (dashboard.Stored, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	row, ok := p.rows[key]
	if !ok {
		return dashboard.Stored{}, dashboard.ErrNoPage
	}
	return row, nil
}

// keep lưu row với tên lấy từ tệp. Người gọi giữ p.mu.
func (p *pageShelf) keep(row dashboard.Stored) error {
	parsed, err := dashboard.ParseUser([]byte(row.Source))
	if err != nil {
		return err
	}
	row.Name, row.Summary, row.UpdatedAt = parsed.Name, dashboard.SummaryOf(parsed), time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	p.rows[row.Key] = row
	p.writes++
	return nil
}

// Add thêm một trang.
func (p *pageShelf) Add(_ context.Context, row dashboard.Stored, _ dashboard.Note) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.fail != nil {
		return p.fail
	}
	row.Revision = 1
	return p.keep(row)
}

// Update đổi tệp khi số bản còn đúng.
func (p *pageShelf) Update(_ context.Context, row dashboard.Stored, _ dashboard.Note) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.fail != nil {
		return p.fail
	}
	old, ok := p.rows[row.Key]
	switch {
	case !ok:
		return dashboard.ErrNoPage
	case old.Revision != row.Revision:
		return dashboard.ErrStale
	}
	old.Source, old.Revision = row.Source, old.Revision+1
	return p.keep(old)
}

// Delete xoá một trang.
func (p *pageShelf) Delete(_ context.Context, key string, _ dashboard.Note) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.fail != nil {
		return p.fail
	}
	if _, ok := p.rows[key]; !ok {
		return dashboard.ErrNoPage
	}
	delete(p.rows, key)
	p.writes++
	return nil
}

// only trả trang duy nhất trên kệ.
func (p *pageShelf) only(t *testing.T) dashboard.Stored {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.rows) != 1 {
		t.Fatalf("kệ có %d trang, muốn 1", len(p.rows))
	}
	for _, row := range p.rows {
		return row
	}
	return dashboard.Stored{}
}

// newEditing dựng cổng có dashboard.Service thật trên pageShelf, người đăng nhập "token-cu" là một người trực.
func newEditing(t *testing.T) (*api.Handler, *pageShelf) {
	t.Helper()
	shelf := &pageShelf{rows: map[string]dashboard.Stored{}}
	svc, err := dashboard.New(dashboard.Config{
		Users:  shelf,
		Reader: search.Reader{Store: query.Store{Scanner: sliceStore{}}, Limits: search.DefaultLimits(platforminstall.Single)},
		Audit:  &auditLog{}, Lane: 1, Log: slog.New(slog.DiscardHandler), Metrics: prometheus.NewRegistry(),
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
	return h, shelf
}

// pageForm là form như trình duyệt gửi: một biến, các ô có câu trong queries, và nút action.
func pageForm(action string, revision int, queries ...string) url.Values {
	v := url.Values{
		"action": {action}, "revision": {strconv.Itoa(revision)}, "name": {"Đăng nhập ⚠️"}, "refresh": {""},
		"vars_count": {"1"}, "var.0.name": {"may"}, "var.0.label": {"máy"}, "var.0.field": {"device.hostname"},
		"panels_count": {strconv.Itoa(len(queries))},
	}
	for i, q := range queries {
		p := "panel." + strconv.Itoa(i) + "."
		v.Set(p+"title", "Ô số "+strconv.Itoa(i+1))
		v.Set(p+"viz", "table")
		v.Set(p+"query", q)
		v.Set(p+"w", "6")
		v.Set(p+"h", "3")
	}
	return v
}

// submit gửi form tới target với phiên đã đăng nhập, và dừng bài khi mã khác status.
func submit(t *testing.T, h http.Handler, target string, form url.Values, status int) (string, string) {
	t.Helper()
	w := serve(h, request(t, http.MethodPost, target, form, signedIn))
	if w.Code != status {
		t.Fatalf("POST %s = %d, muốn %d: %s", target, w.Code, status, w.Body.String())
	}
	return w.Body.String(), w.Header().Get("Location")
}

// TestDashboard_Form đi đường của người dùng trên web, không JavaScript: thêm ô, lưu trang hai ô, xem, sửa, bị báo đúng
// ô sai, giữ chữ khi PostgreSQL hỏng, chép và xoá.
func TestDashboard_Form(t *testing.T) {
	t.Parallel()
	h, shelf := newEditing(t)
	blank := open(t, h, "/dashboards/new", http.StatusOK)
	for _, want := range []string{`name="panels_count" value="1"`, `name="panel.0.query"`, `<option value="table" selected>`} {
		if !strings.Contains(blank, want) {
			t.Errorf("form trống thiếu %q", want)
		}
	}

	// "Thêm ô" dựng lại form, giữ đúng chữ vừa gõ (cả ký tự mà chữ từ kho bị lọc), không lưu.
	body, _ := submit(t, h, "/dashboards/new", pageForm("add-panel", 0, "device.hostname=$may"), http.StatusOK)
	for _, want := range []string{`name="panels_count" value="2"`, `value="Đăng nhập ⚠️"`, ">\ndevice.hostname=$may</textarea>"} {
		if !strings.Contains(body, want) {
			t.Errorf("form sau thêm ô thiếu %q", want)
		}
	}
	// "Xuống" đổi chỗ hai ô; "Bỏ ô" bỏ đúng ô.
	body, _ = submit(t, h, "/dashboards/new", pageForm("down.0", 0, "*", "*"), http.StatusOK)
	if !strings.Contains(body, `name="panel.0.title" value="Ô số 2"`) || !strings.Contains(body, `name="panel.1.title" value="Ô số 1"`) {
		t.Errorf("xuống không đổi chỗ: %s", body)
	}
	body, _ = submit(t, h, "/dashboards/new", pageForm("remove-panel.0", 0, "*", "*"), http.StatusOK)
	if !strings.Contains(body, `name="panels_count" value="1"`) || !strings.Contains(body, `value="Ô số 2"`) {
		t.Errorf("bỏ ô: %s", body)
	}
	if shelf.writes != 0 {
		t.Fatalf("nút xếp ô đã ghi %d lần", shelf.writes)
	}

	_, location := submit(t, h, "/dashboards/new", pageForm("save", 0, "device.hostname=$may", "* | top 5 user.name"), http.StatusSeeOther)
	id := shelf.only(t).Key
	if location != "/dashboards/"+id {
		t.Fatalf("chuyển tới %q, muốn trang %s", location, id)
	}
	view := open(t, h, location, http.StatusOK)
	for _, want := range []string{
		"Trang của bạn, riêng.", `href="/dashboards/` + id + `/edit"`, `action="/dashboards/` + id + `/delete"`,
		`action="/dashboards/` + id + `/copy"`, "Đăng nhập ⚠⟨U+FE0F⟩",
	} {
		if !strings.Contains(view, want) {
			t.Errorf("trang đã lưu thiếu %q", want)
		}
	}
	list := open(t, h, "/dashboards", http.StatusOK)
	if _, mine, _ := strings.Cut(list, "Trang của bạn"); !strings.Contains(mine, `href="/dashboards/`+id+`"`) {
		t.Errorf("danh sách không có trang trong mục của mình: %s", list)
	}
	edit := open(t, h, "/dashboards/"+id+"/edit", http.StatusOK)
	for _, want := range []string{`name="revision" value="1"`, "giấu mặt", "* | top 5 user.name</textarea>"} {
		if !strings.Contains(edit, want) {
			t.Errorf("form sửa thiếu %q", want)
		}
	}

	// Câu sai: báo đúng ô, giữ chữ, không lưu.
	body, _ = submit(t, h, "/dashboards/"+id+"/edit", pageForm("save", 1, "device.hostname=$may", "| stats count("), http.StatusUnprocessableEntity)
	before, after, _ := strings.Cut(body, "<legend>Ô 2</legend>")
	if !strings.Contains(body, "Chưa lưu: xem ô 2.") || !strings.Contains(after, `class="bad"`) || strings.Contains(before, `class="bad"`) {
		t.Errorf("câu báo không nằm ở ô 2: %s", body)
	}
	if !strings.Contains(body, "| stats count(</textarea>") {
		t.Errorf("mất chữ vừa gõ")
	}

	submit(t, h, "/dashboards/"+id+"/edit", pageForm("save", 1, "*"), http.StatusSeeOther)

	shelf.fail = errors.New("postgres chết")
	body, _ = submit(t, h, "/dashboards/"+id+"/edit", pageForm("save", 2, "source_id=giulai"), http.StatusServiceUnavailable)
	if !strings.Contains(body, "source_id=giulai</textarea>") || strings.Contains(body, "postgres chết") {
		t.Errorf("PostgreSQL hỏng: mất chữ hay lộ lỗi: %s", body)
	}
	shelf.fail = nil

	big := pageForm("save", 2, strings.Repeat("x", 300<<10))
	submit(t, h, "/dashboards/"+id+"/edit", big, http.StatusRequestEntityTooLarge)

	submit(t, h, "/dashboards/"+id+"/copy", url.Values{}, http.StatusSeeOther)
	if len(shelf.rows) != 2 {
		t.Fatalf("sau chép có %d trang", len(shelf.rows))
	}
	if _, location = submit(t, h, "/dashboards/"+id+"/delete", url.Values{}, http.StatusSeeOther); location != "/dashboards" {
		t.Errorf("xoá xong chuyển tới %q", location)
	}
	open(t, h, "/dashboards/"+id, http.StatusNotFound)
}

// TestDashboard_Revision409: trang đã được lưu ở chỗ khác thì lần lưu sau nhận 409, chữ vừa gõ còn nguyên, và bấm Lưu
// lần nữa vẫn không đè vì form giữ số bản cũ.
func TestDashboard_Revision409(t *testing.T) {
	t.Parallel()
	h, shelf := newEditing(t)
	submit(t, h, "/dashboards/new", pageForm("save", 0, "*"), http.StatusSeeOther)
	id := shelf.only(t).Key
	submit(t, h, "/dashboards/"+id+"/edit", pageForm("save", 1, "source_id=truoc"), http.StatusSeeOther)
	for range 2 {
		body, _ := submit(t, h, "/dashboards/"+id+"/edit", pageForm("save", 1, "source_id=sau"), http.StatusConflict)
		for _, want := range []string{
			"đã được sửa ở chỗ khác", `name="revision" value="1"`, "source_id=sau</textarea>",
			`href="/dashboards/` + id + `/edit" target="_blank"`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("trang 409 thiếu %q", want)
			}
		}
	}
	if got := shelf.only(t); got.Revision != 2 || !strings.Contains(got.Source, "source_id=truoc") {
		t.Errorf("bản %d, tệp:\n%s", got.Revision, got.Source)
	}
}

// TestDashboard_CSRF: mọi đường ghi trang người dùng từ trang khác bị chặn trước khi tới dịch vụ.
func TestDashboard_CSRF(t *testing.T) {
	t.Parallel()
	h, shelf := newEditing(t)
	submit(t, h, "/dashboards/new", pageForm("save", 0, "*"), http.StatusSeeOther)
	id := shelf.only(t).Key
	writes := shelf.writes
	for target, form := range map[string]url.Values{
		"/dashboards/new":                       pageForm("save", 0, "*"),
		"/dashboards/" + id + "/edit":           pageForm("save", 1, "source_id=a"),
		"/dashboards/" + id + "/copy":           {},
		"/dashboards/" + id + "/delete":         {},
		"/dashboards/tong-quan/copy":            {},
		"/dashboards/u-0000000000000000/delete": {},
	} {
		for _, site := range []string{"cross-site", "same-site"} {
			w := serve(h, request(t, http.MethodPost, target, form, signedIn, fromSite(site)))
			if w.Code != http.StatusForbidden {
				t.Errorf("POST %s từ %s = %d, muốn 403", target, site, w.Code)
			}
		}
	}
	if shelf.writes != writes || len(shelf.rows) != 1 || shelf.only(t).Revision != 1 {
		t.Errorf("yêu cầu bị chặn vẫn đổi kệ: %d lần ghi", shelf.writes-writes)
	}
}

// fromSite gắn header mà trình duyệt đặt cho yêu cầu đến từ một trang khác.
func fromSite(site string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", site) }
}
