package web_test

// Seam: các trang hồ sơ đi kèm (content/profiles) chạy trên dashboard.Service thật, qua cổng HTTP, với kho sự kiện trong
// bộ nhớ và kho cảnh báo giả. Câu truy vấn chạy thật, nên giá trị trên địa chỉ có đổi được câu hay không thì lộ ở đây.

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/net/html"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/dashboard"
	"github.com/duongbui234/siem-go/internal/ids"
	platforminstall "github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
	"github.com/duongbui234/siem-go/internal/web"
)

// fakeSeen trả một lịch sử cố định cho ô "seen": một địa chỉ nguồn cho người, một dòng cho địa chỉ đích.
type fakeSeen struct{}

// SeenHistory trả một dòng có từ ngày 20/12/2026 trên lịch sử gom từ ngày 01/12/2026.
func (fakeSeen) SeenHistory(_ context.Context, kind query.SeenKind, value string, _ int) (query.SeenHistory, error) {
	entry := query.SeenEntry{First: time.Date(2026, 12, 20, 2, 0, 0, 0, time.UTC), Last: time.Date(2026, 12, 30, 2, 0, 0, 0, time.UTC)}
	if kind == query.SeenUserIP {
		entry.Value = "203.0.113.77"
		if value != "alice" {
			return query.SeenHistory{}, nil
		}
	}
	return query.SeenHistory{Entries: []query.SeenEntry{entry}, Since: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}, nil
}

// newProfiles dựng cổng có ba trang hồ sơ đi kèm, với một phiên "token-cu" của who.
func newProfiles(t *testing.T, store query.Scanner, records *auditLog, alerts *fakeAlerts, who auth.Principal) *api.Handler {
	t.Helper()
	profiles, err := dashboard.LoadProfiles(content.Profiles, "profiles")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	log := slog.New(slog.DiscardHandler)
	svc, err := dashboard.New(dashboard.Config{
		Profiles: profiles,
		Seen:     fakeSeen{},
		Reader:   search.Reader{Store: query.Store{Scanner: store}, Limits: search.DefaultLimits(platforminstall.Single)},
		Audit:    records, Lane: 1, Log: log, Metrics: prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatalf("dashboard.New: %v", err)
	}
	t.Cleanup(svc.Close)
	f := &fakeAuth{sessions: map[logging.Secret]auth.Principal{"token-cu": who}}
	site, err := web.New(web.Config{
		Dashboards: svc, Coverage: noCoverage(), Sources: noSources(), Parsers: noParsers(), Health: noHealth(), People: noPeople(), Channels: noChannels(), Feeds: noFeeds(), Chain: noChain{},
		Rules: api.NewRuleDesk(&fakeRules{}, nil, noDenials{}), Exceptions: noExceptions(), Auth: f, Alerts: alerts,
		Triage: &fakeTriage{}, History: &fakeHistory{}, Searches: &fakeSearches{}, InstallID: install,
		Metrics: prometheus.NewRegistry(), Log: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := api.NewHandler(api.HandlerConfig{Web: site, Alerts: emptyStore{}, Triage: emptyStore{}, Denials: noDenials{}, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// entityAlert là một cảnh báo mang đúng một trường thực thể, từ một nguồn; mark làm mã và tên luật khác nhau.
func entityAlert(mark, field, value, source string) alert.Alert {
	a := bruteForce()
	a.ID, a.RuleName = strings.Repeat(mark, 32), "luật "+mark
	a.Entity = []ids.EntityField{{Name: field, Value: value}}
	a.SourceIDs = []string{source}
	return a
}

// links trả mọi đường (thuộc tính href) trên trang body.
func links(t *testing.T, body string) []string {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("trang không đọc được: %v", err)
	}
	return hrefs(doc)
}

// profileStore là dữ liệu của các bài hồ sơ: máy web1 có alice (nguồn vn, ba lần) và bob (nguồn us, một lần); máy khác
// có mallory.
func profileStore(t *testing.T) sliceStore {
	t.Helper()
	var s sliceStore
	s.add(t, 3, map[string]string{"source_id": "vn", "parser": "sshd", "device.hostname": "web1", "user.name": "alice", "src_endpoint.ip": "10.0.0.1"})
	s.add(t, 1, map[string]string{"source_id": "us", "parser": "sshd", "device.hostname": "WEB1", "user.name": "bob", "src_endpoint.ip": "10.0.0.2"})
	s.add(t, 2, map[string]string{"source_id": "vn", "parser": "sshd", "device.hostname": "db1", "user.name": "mallory", "dst_endpoint.ip": "10.0.0.1"})
	return s
}

// TestProfile_Page: hồ sơ máy chỉ gồm sự kiện và cảnh báo của máy đó (so không phân biệt hoa thường), giá trị đi cùng
// dẫn sang hồ sơ khác, ô giờ dẫn tới sự kiện, và lượt xem được ghi kiểm toán.
func TestProfile_Page(t *testing.T) {
	t.Parallel()
	alerts := &fakeAlerts{rows: []alert.Alert{
		entityAlert("aa", "device.hostname", "Web1", "vn"),
		entityAlert("bb", "device.hostname", "db1", "vn"),
		entityAlert("cc", "user.name", "web1", "vn"), // cùng chữ, khác trường: không phải của máy
	}}
	records := &auditLog{}
	h := newProfiles(t, profileStore(t), records, alerts, principal("truc-1", auth.RoleAnalyst))
	body := open(t, h, "/profiles/may?v=web1", http.StatusOK)
	got := links(t, body)
	for _, want := range []string{"/alerts/" + strings.Repeat("aa", 32), "/profiles/nguoi?v=alice", "/profiles/nguoi?v=bob", "/profiles/ip?v=10.0.0.1"} {
		if !slices.Contains(got, want) {
			t.Errorf("trang thiếu liên kết %q", want)
		}
	}
	for _, bad := range []string{"/alerts/" + strings.Repeat("bb", 32), "/alerts/" + strings.Repeat("cc", 32), "/profiles/nguoi?v=mallory"} {
		if slices.Contains(got, bad) {
			t.Errorf("trang có liên kết %q không thuộc máy này", bad)
		}
	}
	if !slices.ContainsFunc(got, func(href string) bool { return strings.HasPrefix(href, "/events/") }) {
		t.Error("danh sách sự kiện không có liên kết tới sự kiện")
	}
	if strings.Contains(body, "<th>event_id</th>") {
		t.Error("cột event_id hiện ra bảng")
	}
	if len(records.entries) != 1 || records.entries[0].Object != "profiles/may" {
		t.Errorf("kiểm toán = %+v, muốn một dòng profiles/may", records.entries)
	}
}

// TestProfile_BothEnds: hồ sơ địa chỉ gồm cả sự kiện có nó ở đầu nguồn lẫn đầu đích.
func TestProfile_BothEnds(t *testing.T) {
	t.Parallel()
	h := newProfiles(t, profileStore(t), &auditLog{}, &fakeAlerts{}, principal("truc-1", auth.RoleAnalyst))
	got := links(t, open(t, h, "/profiles/ip?v=10.0.0.1", http.StatusOK))
	for _, want := range []string{"/profiles/nguoi?v=alice", "/profiles/nguoi?v=mallory", "/profiles/may?v=db1"} {
		if !slices.Contains(got, want) {
			t.Errorf("trang thiếu liên kết %q", want)
		}
	}
	if slices.Contains(got, "/profiles/nguoi?v=bob") {
		t.Error("trang có người của địa chỉ khác")
	}
}

// TestProfile_VarIsLiteral: giá trị trên địa chỉ là một hằng, không là chữ của câu. Chuỗi trông như cú pháp chỉ khớp máy
// mang đúng tên đó; "*" và "$v" cũng vậy.
func TestProfile_VarIsLiteral(t *testing.T) {
	t.Parallel()
	const evil = `web1" OR device.hostname=* | stats count()`
	store := profileStore(t)
	store.add(t, 1, map[string]string{"source_id": "vn", "parser": "sshd", "device.hostname": evil, "user.name": "duy-nhat"})
	h := newProfiles(t, store, &auditLog{}, &fakeAlerts{}, principal("truc-1", auth.RoleAnalyst))
	got := links(t, open(t, h, "/profiles/may?v="+url.QueryEscape(evil), http.StatusOK))
	if !slices.Contains(got, "/profiles/nguoi?v=duy-nhat") || slices.Contains(got, "/profiles/nguoi?v=alice") {
		t.Errorf("hồ sơ của chuỗi độc không đúng một máy: %q", got)
	}
	for _, value := range []string{"*", "$v", "web?"} {
		got := links(t, open(t, h, "/profiles/may?v="+url.QueryEscape(value), http.StatusOK))
		if slices.ContainsFunc(got, func(href string) bool { return strings.HasPrefix(href, "/profiles/") }) {
			t.Errorf("v=%q khớp sự kiện của máy khác: %q", value, got)
		}
	}
}

// TestProfile_ViewerScope: số và cảnh báo trên hồ sơ chỉ gồm những nguồn người xem được phép.
func TestProfile_ViewerScope(t *testing.T) {
	t.Parallel()
	alerts := &fakeAlerts{rows: []alert.Alert{
		entityAlert("aa", "device.hostname", "web1", "vn"),
		entityAlert("bb", "device.hostname", "web1", "us"),
	}}
	h := newProfiles(t, profileStore(t), &auditLog{}, alerts, principal("truc-1", auth.RoleAnalyst, "vn"))
	got := links(t, open(t, h, "/profiles/may?v=web1", http.StatusOK))
	if !slices.Contains(got, "/profiles/nguoi?v=alice") || !slices.Contains(got, "/alerts/"+strings.Repeat("aa", 32)) {
		t.Errorf("thiếu phần của nguồn được xem: %q", got)
	}
	if slices.Contains(got, "/profiles/nguoi?v=bob") || slices.Contains(got, "/alerts/"+strings.Repeat("bb", 32)) {
		t.Errorf("lộ phần của nguồn không được xem: %q", got)
	}
	// Lịch sử lần đầu thấy gom từ mọi nguồn (T-89), nên hai ô đọc nó nói cần quyền và không hiện gì.
	body := open(t, h, "/profiles/nguoi?v=alice", http.StatusOK)
	if !strings.Contains(body, "Cần quyền mọi nguồn") || strings.Contains(body, "203.0.113.77") {
		t.Error("người chỉ đọc vài nguồn thấy lịch sử, hay trang không nói vì sao ô trống")
	}
}

// TestProfile_Seen: ô "seen" hiện lần đầu và lần cuối theo múi người xem, địa chỉ nguồn dẫn sang hồ sơ của nó, và dòng
// dưới ô nói lịch sử có từ ngày nào. Ô câu thường dùng lookup first_seen_* (trang máy) chạy được với người đọc mọi nguồn.
func TestProfile_Seen(t *testing.T) {
	t.Parallel()
	h := newProfiles(t, profileStore(t), &auditLog{}, &fakeAlerts{}, principal("truc-1", auth.RoleAnalyst))
	body := open(t, h, "/profiles/nguoi?v=alice", http.StatusOK)
	if !slices.Contains(links(t, body), "/profiles/ip?v=203.0.113.77") {
		t.Error("địa chỉ trong lịch sử không dẫn sang hồ sơ của nó")
	}
	for _, want := range []string{"Lịch sử từ 01/12/2026.", "Lần đầu", "Lần cuối", "Địa chỉ nguồn"} {
		if !strings.Contains(body, want) {
			t.Errorf("trang người thiếu %q", want)
		}
	}
	if empty := open(t, h, "/profiles/nguoi?v=khong-ai", http.StatusOK); !strings.Contains(empty, "Chưa thấy lần nào trong lịch sử.") {
		t.Error("người chưa thấy bao giờ: ô không nói chưa thấy")
	}
	if ip := open(t, h, "/profiles/ip?v=10.0.0.1", http.StatusOK); !strings.Contains(ip, "Địa chỉ này là đích") ||
		strings.Contains(ip, "Cần quyền mọi nguồn") {
		t.Error("trang địa chỉ thiếu ô lịch sử")
	}
	if may := open(t, h, "/profiles/may?v=web1", http.StatusOK); !strings.Contains(may, "Tên miền mới máy này hỏi") {
		t.Error("trang máy thiếu ô tên miền mới")
	}
}

// TestProfile_BadAddress: địa chỉ thiếu, thừa hay sai trả 4xx mà không hỏi kho; loại không có thì 404.
func TestProfile_BadAddress(t *testing.T) {
	t.Parallel()
	records := &auditLog{}
	h := newProfiles(t, profileStore(t), records, &fakeAlerts{}, principal("truc-1", auth.RoleAnalyst))
	cases := []struct {
		target string
		status int
	}{
		{"/profiles/may", http.StatusBadRequest},
		{"/profiles/may?v=", http.StatusBadRequest},
		{"/profiles/may?v=a&v=b", http.StatusBadRequest},
		{"/profiles/may?v=a&x=1", http.StatusBadRequest},
		{"/profiles/may?v=a%00b", http.StatusBadRequest},
		{"/profiles/may?v=a&earliest=hom-qua", http.StatusBadRequest},
		{"/profiles/ip?v=abc", http.StatusBadRequest},
		{"/profiles/ip?v=10.0.0.0/8", http.StatusBadRequest},
		{"/profiles/khong-co?v=a", http.StatusNotFound},
	}
	for _, c := range cases {
		t.Run(c.target, func(t *testing.T) {
			open(t, h, c.target, c.status)
		})
	}
	if len(records.entries) != 0 {
		t.Errorf("địa chỉ sai vẫn ghi %d lượt xem", len(records.entries))
	}
	open(t, h, "/profiles/may/panels?v=web1&earliest=-1h&latest="+url.QueryEscape(time.Now().Format(time.RFC3339)), http.StatusOK)
}
