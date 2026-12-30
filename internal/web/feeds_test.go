package web_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/net/html"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/web"
)

// Seam: api.Handler có web.Site làm phần trang, danh sách tải giả. Bật, tắt, khoá và kiểm toán được thử trên PostgreSQL
// thật ở gói app.

// fakeFeeds là web.Feeds giả: trả danh sách đã đặt, ghi lại lời gọi đổi và trả err đã đặt.
type fakeFeeds struct {
	mu    sync.Mutex
	feeds []web.Feed
	calls []string
	err   error // lỗi của mọi lời gọi đổi
}

// noFeeds trả fakeFeeds rỗng, cho những bài không mở trang danh sách tải.
func noFeeds() *fakeFeeds { return &fakeFeeds{} }

// List cài web.Feeds.
func (f *fakeFeeds) List(context.Context) ([]web.Feed, error) { return f.feeds, nil }

// call ghi một lời gọi đổi và trả lỗi đã đặt.
func (f *fakeFeeds) call(by auth.Principal, what ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, by.Actor+" "+strings.Join(what, " "))
	return f.err
}

// made trả các lời gọi đổi đã ghi.
func (f *fakeFeeds) made() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// Enable cài web.Feeds.
func (f *fakeFeeds) Enable(_ context.Context, by auth.Principal, _ auth.Origin, name string, alert bool) error {
	return f.call(by, "enable", name, strconv.FormatBool(alert))
}

// Disable cài web.Feeds.
func (f *fakeFeeds) Disable(_ context.Context, by auth.Principal, _ auth.Origin, name string) error {
	return f.call(by, "disable", name)
}

// SetKey cài web.Feeds. Khoá được ghi vào lời gọi ở dạng đã lộ, để bài thử kiểm đúng chữ tới được kho.
func (f *fakeFeeds) SetKey(_ context.Context, by auth.Principal, _ auth.Origin, name string, key logging.Secret) error {
	return f.call(by, "key", name, key.Reveal())
}

// newFeeds dựng cổng có trang danh sách tải cho who trên feeds.
func newFeeds(t *testing.T, who auth.Principal, feeds *fakeFeeds) (*api.Handler, *fakeDenials) {
	t.Helper()
	denials := &fakeDenials{}
	log := slog.New(slog.DiscardHandler)
	sessions := &fakeAuth{sessions: map[logging.Secret]auth.Principal{"token-cu": who}}
	site, err := web.New(web.Config{
		Dashboards: &fakeDashboards{}, Coverage: noCoverage(), Feeds: feeds,
		Sources: noSources(), Parsers: noParsers(), Health: noHealth(), People: noPeople(), Channels: noChannels(), Chain: noChain{}, History: &fakeHistory{},
		Rules: api.NewRuleDesk(&fakeRules{}, nil, noDenials{}), Exceptions: noExceptions(),
		Auth: sessions, Alerts: &fakeAlerts{}, Triage: &fakeTriage{}, Searches: &fakeSearches{},
		InstallID: install, Metrics: prometheus.NewRegistry(), Log: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := api.NewHandler(api.HandlerConfig{Web: site, Alerts: emptyStore{}, Triage: emptyStore{}, Denials: denials, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return h, denials
}

// someFeeds trả một danh sách mỗi tình trạng: đang tắt, đang bật có bản nhưng lần tải mới hỏng, và một đòi khoá.
func someFeeds() *fakeFeeds {
	at := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	return &fakeFeeds{feeds: []web.Feed{
		{Name: "tat", Title: "Danh sách tắt", Table: "ip_xau", Terms: "miễn phí", TermsURL: "https://vi.du/terms", Attribution: "Của Ví Dụ"},
		{
			Name: "bat", Title: "Danh sách bật", Table: "ip_xau", Terms: "miễn phí", TermsURL: "https://vi.du/terms", Attribution: "Của Ví Dụ",
			Enabled: true, TermsChanged: true, AcceptedBy: "user:an", AcceptedAt: at, ReceivedAt: at, Stated: at.Add(-time.Hour),
			Copyright: `<script>alert(1)</script>`, Ranges: 1768, Problem: "bản mới nhất bị từ chối vì tệp rỗng",
		},
		{Name: "khoa", Title: "Danh sách có khoá", Table: "ip_xau", NeedsKey: true, HasKey: true, TermsURL: "https://vi.du/terms"},
	}}
}

// TestWeb_Feeds_Page: trang hiện điều khoản, ghi công kèm dòng bản quyền của tệp (đã thoát), bản đang dùng và lỗi gần
// nhất; ô "chuyển luật sang cảnh báo" chọn sẵn, ô đồng ý thì không; người chỉ có quyền xem luật không thấy nút.
func TestWeb_Feeds_Page(t *testing.T) {
	t.Parallel()
	h, _ := newFeeds(t, adminPrincipal(), someFeeds())
	code, doc, body := page(t, h, "/feeds?done=enabled")
	if code != http.StatusOK {
		t.Fatalf("GET /feeds = %d", code)
	}
	for _, want := range []string{
		"Đã bật danh sách", "đang tắt", "đang bật; bản mới nhất bị từ chối vì tệp rỗng", "1768 dải, nhận lúc", "tệp ghi lúc",
		"Của Ví Dụ", "&lt;script&gt;alert(1)&lt;/script&gt;", `href="https://vi.du/terms"`, "user:an nhận điều khoản lúc",
		"Điều khoản đã đổi", `action="/feeds/tat/enable"`, `action="/feeds/bat/disable"`, `action="/feeds/khoa/key"`,
		`href="/feeds"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("trang thiếu %q", want)
		}
	}
	if strings.Contains(body, "<script>alert(1)") {
		t.Error("dòng bản quyền của tệp tải về không được thoát")
	}
	for _, in := range elements(doc, "input") {
		checked := slices.ContainsFunc(in.Attr, func(a html.Attribute) bool { return a.Key == "checked" })
		switch attr(in, "name") {
		case "alert":
			if !checked {
				t.Error("ô chuyển luật sang cảnh báo không được chọn sẵn")
			}
		case "accept":
			if checked {
				t.Error("ô đồng ý điều khoản được chọn sẵn")
			}
		}
	}

	h, _ = newFeeds(t, principal("truc-1", auth.RoleAnalyst), someFeeds())
	code, doc, body = page(t, h, "/feeds")
	if code != http.StatusOK || len(buttons(t, doc)) != 0 || strings.Contains(body, `action="/feeds/`) {
		t.Errorf("người chỉ xem: GET = %d, nút = %q", code, buttons(t, doc))
	}
}

// TestWeb_Feeds_Forms: mỗi form gọi đúng việc rồi chuyển về trang; bật mà chưa tích đồng ý thì không gọi gì; người thiếu
// rules.publish bị từ chối và để lại dòng kiểm toán.
func TestWeb_Feeds_Forms(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, path     string
		form           url.Values
		code           int
		location, call string
	}{
		{"bật, chuyển luật", "/feeds/tat/enable", url.Values{"accept": {"yes"}, "alert": {"yes"}}, 303, "/feeds?done=enabled", "enable tat true"},
		{"bật, giữ luật", "/feeds/tat/enable", url.Values{"accept": {"yes"}}, 303, "/feeds?done=enabled", "enable tat false"},
		{"bật mà chưa đồng ý", "/feeds/tat/enable", url.Values{"alert": {"yes"}}, 400, "", ""},
		{"tắt", "/feeds/bat/disable", url.Values{}, 303, "/feeds?done=disabled", "disable bat"},
		{"khoá", "/feeds/khoa/key", url.Values{"key": {"abc123"}}, 303, "/feeds?done=keyed", "key khoa abc123"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			feeds := someFeeds()
			h, _ := newFeeds(t, adminPrincipal(), feeds)
			code, location, _, body := post(t, h, tt.path, tt.form)
			if code != tt.code || location != tt.location {
				t.Errorf("POST %s = %d %q", tt.path, code, location)
			}
			var want []string
			if tt.call != "" {
				want = []string{adminPrincipal().Actor + " " + tt.call}
			}
			if !slices.Equal(feeds.made(), want) {
				t.Errorf("lời gọi = %q, muốn %q", feeds.made(), want)
			}
			if strings.Contains(body, "abc123") {
				t.Error("khoá quay lại trang")
			}
		})
	}
	for name, tt := range map[string]struct {
		err  error
		code int
	}{
		"không có": {web.ErrNoFeed, 404}, "khoá sai": {web.ErrFeedKey, 400}, "thiếu khoá bản cài": {web.ErrNoInstallKey, 400},
	} {
		feeds := someFeeds()
		feeds.err = tt.err
		h, _ := newFeeds(t, adminPrincipal(), feeds)
		if code, _, _, body := post(t, h, "/feeds/khoa/key", url.Values{"key": {"abc123"}}); code != tt.code || !strings.Contains(body, "Chưa làm") {
			t.Errorf("%s: %d", name, code)
		}
	}

	feeds := someFeeds()
	h, denials := newFeeds(t, principal("truc-1", auth.RoleAnalyst), feeds)
	for _, path := range []string{"/feeds/tat/enable", "/feeds/bat/disable", "/feeds/khoa/key"} {
		if w := serve(h, request(t, http.MethodPost, path, url.Values{"accept": {"yes"}}, signedIn)); w.Code != http.StatusForbidden {
			t.Errorf("người chỉ xem POST %s = %d", path, w.Code)
		}
	}
	if len(feeds.made()) != 0 {
		t.Errorf("vẫn gọi %q", feeds.made())
	}
	for _, action := range []string{web.ActionFeedEnable, web.ActionFeedDisable, web.ActionFeedKey} {
		if !slices.ContainsFunc(denials.lines, func(line string) bool { return strings.HasPrefix(line, action+" ") }) {
			t.Errorf("dòng từ chối = %q, muốn có %s", denials.lines, action)
		}
	}
}
