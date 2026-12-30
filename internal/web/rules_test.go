package web_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/net/html"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
	"github.com/duongbui234/siem-go/internal/web"
)

// Seam: api.Handler → web.Site → api.RuleDesk thật → kho luật giả. Quyền, lời nhắc và lời từ chối là của bàn làm việc
// thật; kho giả chỉ giữ hợp đồng của detect.Save, Create và SetMode (đọc tệp bằng detect.Parse, khoá lạc quan theo
// phiên bản). Kho thật có bài ở gói detect và đường REST.

// ruleAt là lúc mọi luật của các bài được lưu.
var ruleAt = time.Date(2026, 12, 28, 2, 0, 0, 0, time.UTC)

// ruleFile là một tệp luật đếm ngưỡng: cửa sổ 5 phút trượt mỗi phút.
func ruleFile(id string, version int, mode string, threshold int) string {
	return fmt.Sprintf(`id: %s
version: %d
name: Dò mật khẩu %s
severity: high
mode: %s
every: 1m
window: 5m
step: 1m
entity: [src_endpoint.ip]
query: |
  class_uid=3002 status_id=2
  | stats count() as lan by src_endpoint.ip
  | where lan >= %d
`, id, version, id, mode, threshold)
}

// fakeRules là api.Rules giả.
type fakeRules struct {
	mu       sync.Mutex
	rules    []detect.Stored
	versions map[string][]detect.Revision // mới nhất trước
	health   map[string]detect.Health
	writes   []string // "create <id>", "update <id> <bản>", "mode <id> <chế độ> expect <bản>"
}

// newFakeRules dựng kho giả từ các tệp luật, mỗi tệp một luật ở phiên bản ghi trong nó, do qt-1 lưu.
func newFakeRules(t *testing.T, files ...string) *fakeRules {
	t.Helper()
	f := &fakeRules{versions: map[string][]detect.Revision{}}
	for _, source := range files {
		r, err := detect.Parse("rule.yaml", []byte(source))
		if err != nil {
			t.Fatalf("tệp của bài sai: %v", err)
		}
		f.put(r, "qt-1", source)
	}
	return f
}

// put ghi source làm phiên bản đang chạy của luật r. Người gọi giữ khoá hay đang dựng.
func (f *fakeRules) put(r detect.Rule, author, source string) {
	s := detect.Stored{ID: r.ID, Version: r.Version, Mode: string(r.Mode), ModeSince: ruleAt, UpdatedAt: ruleAt, Author: author, Source: source}
	i := slices.IndexFunc(f.rules, func(x detect.Stored) bool { return x.ID == r.ID })
	if i < 0 {
		f.rules = append(f.rules, s)
	} else {
		f.rules[i] = s
	}
	f.versions[r.ID] = append([]detect.Revision{{Version: r.Version, Author: author, Source: source, CreatedAt: ruleAt}}, f.versions[r.ID]...)
}

// find trả luật id. Người gọi giữ khoá.
func (f *fakeRules) find(id string) (detect.Stored, bool) {
	i := slices.IndexFunc(f.rules, func(x detect.Stored) bool { return x.ID == id })
	if i < 0 {
		return detect.Stored{}, false
	}
	return f.rules[i], true
}

// List cài api.Rules.
func (f *fakeRules) List(context.Context) ([]detect.Stored, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.rules), nil
}

// Get cài api.Rules.
func (f *fakeRules) Get(_ context.Context, id string) (detect.Stored, []detect.Revision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.find(id)
	if !ok {
		return detect.Stored{}, nil, detect.ErrNoRule
	}
	return s, slices.Clone(f.versions[id]), nil
}

// Health cài api.Rules.
func (f *fakeRules) Health(context.Context) (map[string]detect.Health, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.health, nil
}

// Update cài api.Rules.
func (f *fakeRules) Update(_ context.Context, by api.Caller, id string, data []byte) (detect.Change, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := detect.Parse(id+".yaml", data)
	if err != nil {
		return detect.Change{}, &detect.InvalidError{Err: err}
	}
	current, ok := f.find(id)
	if !ok {
		return detect.Change{}, detect.ErrNoRule
	}
	if r.Version != current.Version+1 {
		return detect.Change{}, &detect.VersionError{Current: current.Version}
	}
	f.writes = append(f.writes, fmt.Sprintf("update %s %d by %s", id, r.Version, by.Actor))
	f.put(r, by.Actor, string(data))
	return detect.Change{From: current.Version, To: r.Version}, nil
}

// Create cài api.Rules.
func (f *fakeRules) Create(_ context.Context, by api.Caller, data []byte) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := detect.Parse("rule.yaml", data)
	if err != nil {
		return "", &detect.InvalidError{Err: err}
	}
	if _, ok := f.find(r.ID); ok {
		return "", detect.ErrRuleExists
	}
	f.writes = append(f.writes, fmt.Sprintf("create %s by %s", r.ID, by.Actor))
	f.put(r, by.Actor, string(data))
	return r.ID, nil
}

// SetMode cài api.Rules.
func (f *fakeRules) SetMode(_ context.Context, by api.Caller, id string, to detect.Mode, expect int32) (detect.Switch, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.find(id)
	if !ok {
		return detect.Switch{}, detect.ErrNoRule
	}
	if expect != 0 && expect != s.Version {
		return detect.Switch{}, &detect.VersionError{Current: s.Version}
	}
	from := detect.Mode(s.Mode)
	f.writes = append(f.writes, fmt.Sprintf("mode %s %s expect %d by %s", id, to, expect, by.Actor))
	return detect.Switch{Change: detect.Change{From: s.Version, To: s.Version + 1}, From: from}, nil
}

// fakeDenials là api.Denials ghi lại việc bị từ chối.
type fakeDenials struct {
	mu    sync.Mutex
	lines []string // "<việc> <đối tượng>"
}

// Denied cài api.Denials.
func (f *fakeDenials) Denied(_ context.Context, _ string, e audit.Entry) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lines = append(f.lines, e.Action+" "+e.Object)
}

// rulesFixture là cổng có trang luật trên các kho giả.
type rulesFixture struct {
	h        *api.Handler
	rules    *fakeRules
	searches *fakeSearches
	denials  *fakeDenials
}

// newRules dựng cổng có trang trên kho luật rules, với phiên "token-cu" của who. Trường rules của kết quả chỉ có khi
// kho là kho giả ghi được. opts đi tiếp vào RuleDesk, ví dụ để khai luật đi kèm.
func newRules(t *testing.T, rules api.Rules, who auth.Principal, opts ...api.RuleDeskOption) rulesFixture {
	t.Helper()
	f := rulesFixture{searches: &fakeSearches{}, denials: &fakeDenials{}}
	f.rules, _ = rules.(*fakeRules)
	sessions := &fakeAuth{sessions: map[logging.Secret]auth.Principal{"token-cu": who}}
	site, err := web.New(web.Config{
		Dashboards: &fakeDashboards{}, Coverage: noCoverage(),
		Sources: noSources(), Parsers: noParsers(), Health: noHealth(), People: noPeople(), Channels: noChannels(), Feeds: noFeeds(), Chain: noChain{},
		Auth: sessions, Alerts: &fakeAlerts{}, Triage: &fakeTriage{}, History: &fakeHistory{}, Searches: f.searches,
		Rules:      api.NewRuleDesk(rules, f.searches, f.denials, opts...),
		Exceptions: noExceptions(),
		InstallID:  install, Metrics: prometheus.NewRegistry(), Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	f.h, err = api.NewHandler(api.HandlerConfig{
		Web: site, Alerts: emptyStore{}, Triage: emptyStore{}, Denials: f.denials, Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// admin là người có mọi quyền.
func admin() auth.Principal { return principal("qt-1", auth.RoleAdmin) }

// post gửi form tới target bằng phiên của "token-cu" và trả mã, địa chỉ chuyển tới, cây HTML và thân.
func post(t *testing.T, h http.Handler, target string, form url.Values) (int, string, *html.Node, string) {
	t.Helper()
	w := serve(h, request(t, http.MethodPost, target, form, signedIn))
	doc, err := html.Parse(strings.NewReader(w.Body.String()))
	if err != nil {
		t.Fatalf("đọc lại HTML của %s: %v", target, err)
	}
	return w.Code, w.Header().Get("Location"), doc, w.Body.String()
}

// buttons trả chữ của mọi nút trong phần chính của trang.
func buttons(t *testing.T, doc *html.Node) []string {
	t.Helper()
	var out []string
	for _, main := range elements(doc, "main") {
		for _, b := range elements(main, "button") {
			out = append(out, text(b))
		}
	}
	return out
}

// hidden trả giá trị ô ẩn name của form gửi tới action.
func hiddenValue(t *testing.T, doc *html.Node, action, name string) []string {
	t.Helper()
	var out []string
	for _, form := range elements(doc, "form") {
		if attr(form, "action") != action {
			continue
		}
		for _, in := range elements(form, "input") {
			if attr(in, "name") == name {
				out = append(out, attr(in, "value"))
			}
		}
	}
	return out
}

// editor trả chữ trong ô YAML.
func editor(t *testing.T, doc *html.Node) string {
	t.Helper()
	return inner(byName(t, doc, "textarea", "name", "source"))
}

// TestWeb_Rules_List: mỗi luật một dòng kèm chế độ và sức khoẻ bằng tiếng Việt; người viết được nháp thấy đường viết
// luật mới, người không có rules.read không thấy mục "Luật".
func TestWeb_Rules_List(t *testing.T) {
	t.Parallel()
	store := newFakeRules(t, ruleFile("do-mat-khau", 1, "record", 10), ruleFile("quet-cong", 1, "draft", 3))
	store.health = map[string]detect.Health{
		"do-mat-khau": {State: detect.HealthBroken, Error: "timeout", LastMatch: ruleAt},
		"quet-cong":   {State: detect.HealthDraft},
	}
	f := newRules(t, store, analyst())
	code, doc, body := page(t, f.h, "/rules")
	if code != http.StatusOK {
		t.Fatalf("GET /rules = %d %s", code, body)
	}
	want := [][]string{
		{"Dò mật khẩu do-mat-khau do-mat-khau", "chỉ ghi nhận", "4 cao", "đang hỏng", "28/12 02:00 +00:00", "qt-1"},
		{"Dò mật khẩu quet-cong quet-cong", "nháp", "4 cao", "nháp, không chạy", "chưa lần nào", "qt-1"},
	}
	if diff := cmp.Diff(want, rows(doc)); diff != "" {
		t.Errorf("bảng luật (-muốn +nhận):\n%s", diff)
	}
	for _, link := range []string{"/rules", "/rules/do-mat-khau", "/new-rule"} {
		if !slices.Contains(hrefs(doc), link) {
			t.Errorf("thiếu liên kết %s trong %v", link, hrefs(doc))
		}
	}
	viewer := newRules(t, store, principal("xem-1", auth.RoleViewer))
	if code, doc, _ := page(t, viewer.h, "/alerts"); code != http.StatusOK || slices.Contains(hrefs(doc), "/rules") {
		t.Errorf("người xem thấy mục Luật: %d %v", code, hrefs(doc))
	}
	if code, _, _ := page(t, viewer.h, "/rules"); code != http.StatusForbidden {
		t.Errorf("người xem GET /rules = %d", code)
	}
}

// TestWeb_Rule_Page: trang của một luật nói nó bắt chắc đợt dài tới đâu, điền sẵn ô sửa với version cộng một, liệt kê
// mọi phiên bản và so bản đang chạy với bản trước theo dòng.
func TestWeb_Rule_Page(t *testing.T) {
	t.Parallel()
	store := newFakeRules(t, ruleFile("do-mat-khau", 1, "record", 10))
	second, err := detect.Parse("rule.yaml", []byte(ruleFile("do-mat-khau", 2, "record", 20)))
	if err != nil {
		t.Fatal(err)
	}
	store.put(second, "truc-2", ruleFile("do-mat-khau", 2, "record", 20))
	store.health = map[string]detect.Health{"do-mat-khau": {
		State: detect.HealthOK, LastRun: ruleAt, Matches: 4, EmptyEntities: 1,
		Gaps: []detect.HealthGap{{Cause: "late", Reason: "too_old", From: ruleAt, To: ruleAt.Add(time.Hour)}},
	}}
	f := newRules(t, store, admin())
	code, doc, body := page(t, f.h, "/rules/do-mat-khau")
	if code != http.StatusOK {
		t.Fatalf("= %d %s", code, body)
	}
	main := mainText(doc)
	for _, want := range []string{
		"chắc chắn bắt đợt đạt ngưỡng kéo dài tới 4 phút", "cửa sổ 5 phút, trượt mỗi 1 phút", "chạy mỗi 1 phút",
		"25% trong 4 tín hiệu", "bỏ vì trễ: dữ liệu quá cũ", "truc-2",
	} {
		if !strings.Contains(main, want) {
			t.Errorf("trang thiếu %q:\n%s", want, main)
		}
	}
	if strings.Contains(main, "không gửi gì") {
		t.Error("luật đếm ngưỡng mà lại nhắc về máy im")
	}
	if got, want := editor(t, doc), ruleFile("do-mat-khau", 3, "record", 20); got != want {
		t.Errorf("ô sửa:\n%q\nmuốn:\n%q", got, want)
	}
	var changed []string
	for _, pre := range elements(doc, "pre") {
		for _, span := range elements(pre, "span") {
			if c := attr(span, "class"); c == "del" || c == "add" {
				changed = append(changed, c+" "+strings.Join(strings.Fields(inner(span)), " "))
			}
		}
	}
	want := []string{"del - version: 1", "add + version: 2", "del - | where lan >= 10", "add + | where lan >= 20"}
	if diff := cmp.Diff(want, changed); diff != "" {
		t.Errorf("phần khác nhau (-muốn +nhận):\n%s", diff)
	}
	if !slices.Contains(hrefs(doc), "/rules/do-mat-khau?diff=1") {
		t.Errorf("thiếu liên kết tới bản 1: %v", hrefs(doc))
	}
	// Bản 1 không có bản trước để so.
	if _, doc, _ := page(t, f.h, "/rules/do-mat-khau?diff=1"); !strings.Contains(mainText(doc), "Bản 1 là bản đầu") {
		t.Errorf("diff=1: %s", mainText(doc))
	}
}

// TestWeb_Rule_LessThanWarns: luật "ít hơn N" nói rằng máy không gửi gì thì không ai thấy, và không hứa bắt đợt dài.
func TestWeb_Rule_LessThanWarns(t *testing.T) {
	t.Parallel()
	file := strings.Replace(ruleFile("im-lang", 1, "record", 10), "lan >= 10", "lan < 3", 1)
	f := newRules(t, newFakeRules(t, file), analyst())
	_, doc, body := page(t, f.h, "/rules/im-lang")
	main := mainText(doc)
	if !strings.Contains(main, "không gửi gì") || strings.Contains(main, "chắc chắn bắt") {
		t.Errorf("trang của luật ít hơn N:\n%s\n%s", main, body)
	}
}

// TestWeb_Rule_SaveError_KeepsText: lưu hỏng thì chữ vừa gõ còn nguyên từng byte (kể cả emoji có bộ chọn biến thể),
// trang chỉ đúng dòng sai và không ghi gì. Xuống dòng của trình duyệt được đổi về LF.
func TestWeb_Rule_SaveError_KeepsText(t *testing.T) {
	t.Parallel()
	f := newRules(t, newFakeRules(t, ruleFile("do-mat-khau", 1, "record", 10)), admin())
	typed := "# ⚠️ sửa tay\n" + strings.Replace(ruleFile("do-mat-khau", 2, "record", 10), "severity: high", "severity: rất nặng", 1)
	code, _, doc, body := post(t, f.h, "/rules/do-mat-khau", url.Values{"source": {strings.ReplaceAll(typed, "\n", "\r\n")}})
	if code != http.StatusBadRequest {
		t.Fatalf("= %d %s", code, body)
	}
	if got := editor(t, doc); got != typed {
		t.Errorf("ô sửa:\n%q\nmuốn:\n%q", got, typed)
	}
	problems := mainText(doc)
	for _, want := range []string{"Dòng 5", "severity: rất nặng", "Chưa lưu"} {
		if !strings.Contains(problems, want) {
			t.Errorf("trang thiếu %q:\n%s", want, problems)
		}
	}
	if len(f.rules.writes) != 0 {
		t.Errorf("đã ghi: %v", f.rules.writes)
	}
	// Lỗi cú pháp YAML không có khoá, nhưng vẫn phải chỉ dòng.
	code, _, doc, body = post(t, f.h, "/rules/do-mat-khau", url.Values{"source": {"id: do-mat-khau\nversion: 2\n  lech: [\n"}})
	if code != http.StatusBadRequest || !strings.Contains(mainText(doc), "Dòng ") {
		t.Errorf("YAML hỏng = %d %s", code, body)
	}
}

// TestWeb_Rule_Conflict: người khác đã sửa thì người lưu sau thấy bản mới, so với chữ của mình, và chữ của mình còn đó.
func TestWeb_Rule_Conflict(t *testing.T) {
	t.Parallel()
	store := newFakeRules(t, ruleFile("do-mat-khau", 1, "record", 10))
	f := newRules(t, store, admin())
	_, doc, _ := page(t, f.h, "/rules/do-mat-khau") // người này đang nhìn bản 1
	mine := strings.Replace(editor(t, doc), "lan >= 10", "lan >= 15", 1)
	other, err := detect.Parse("rule.yaml", []byte(ruleFile("do-mat-khau", 2, "record", 30)))
	if err != nil {
		t.Fatal(err)
	}
	store.put(other, "truc-2", ruleFile("do-mat-khau", 2, "record", 30))

	code, _, doc, body := post(t, f.h, "/rules/do-mat-khau", url.Values{"source": {mine}})
	if code != http.StatusConflict {
		t.Fatalf("= %d %s", code, body)
	}
	main := mainText(doc)
	for _, want := range []string{"Chưa lưu", "bản 2", "truc-2", "version: 3", "lan >= 30", "lan >= 15"} {
		if !strings.Contains(main, want) {
			t.Errorf("trang thiếu %q:\n%s", want, main)
		}
	}
	if got := editor(t, doc); got != mine {
		t.Errorf("chữ vừa gõ bị đổi:\n%q", got)
	}
	// Phần so đứng trước phần so phiên bản: dòng của người kia là dòng bỏ (−), dòng của mình là dòng thêm (+).
	compare := elements(doc, "pre")[0]
	changed := map[string][]string{}
	for _, line := range elements(compare, "span") {
		if class := attr(line, "class"); class != "same" {
			changed[class] = append(changed[class], strings.Join(strings.Fields(text(line)), " "))
		}
	}
	if !slices.Contains(changed["del"], "- | where lan >= 30") || !slices.Contains(changed["add"], "+ | where lan >= 15") {
		t.Errorf("phần so = %q", changed)
	}
}

// TestWeb_Rule_Save: lưu được thì chuyển về trang của luật, nên tải lại không lưu lần nữa.
func TestWeb_Rule_Save(t *testing.T) {
	t.Parallel()
	f := newRules(t, newFakeRules(t, ruleFile("do-mat-khau", 1, "record", 10)), admin())
	// Trình duyệt gửi ô chữ với xuống dòng CRLF; tệp được lưu như người viết thấy.
	want := ruleFile("do-mat-khau", 2, "record", 12)
	code, to, _, body := post(t, f.h, "/rules/do-mat-khau", url.Values{"source": {strings.ReplaceAll(want, "\n", "\r\n")}})
	if code != http.StatusSeeOther || to != "/rules/do-mat-khau?saved=1" {
		t.Fatalf("= %d %q %s", code, to, body)
	}
	if diff := cmp.Diff([]string{"update do-mat-khau 2 by qt-1"}, f.rules.writes); diff != "" {
		t.Errorf("(-muốn +nhận):\n%s", diff)
	}
	if got := f.rules.versions["do-mat-khau"][0].Source; got != want {
		t.Errorf("tệp được lưu = %q", got)
	}
	if _, doc, _ := page(t, f.h, to); !strings.Contains(mainText(doc), "Đã lưu bản 2") {
		t.Errorf("không nói đã lưu: %s", mainText(doc))
	}
}

// TestWeb_Rule_Permissions: người thiếu rules.publish không thấy nút bật hay lưu một luật đang canh, vẫn thử được; gửi
// thẳng thì 403 kèm dòng kiểm toán và không gì được ghi.
func TestWeb_Rule_Permissions(t *testing.T) {
	t.Parallel()
	store := newFakeRules(t, ruleFile("do-mat-khau", 1, "record", 10), ruleFile("nhap", 1, "draft", 10))
	writer := newRules(t, store, analyst())
	_, doc, _ := page(t, writer.h, "/rules/do-mat-khau")
	if diff := cmp.Diff([]string{"Thử chữ trong ô, không lưu"}, buttons(t, doc)); diff != "" {
		t.Errorf("nút của người không được bật, trên luật đang ghi nhận (-muốn +nhận):\n%s", diff)
	}
	// Luật nháp thì người viết nháp lưu được.
	_, doc, _ = page(t, writer.h, "/rules/nhap")
	if !slices.Contains(buttons(t, doc), "Lưu") {
		t.Errorf("không có nút Lưu trên luật nháp: %v", buttons(t, doc))
	}

	for name, tc := range map[string]struct {
		target string
		form   url.Values
		denied string
	}{
		"đổi chế độ":        {"/rules/do-mat-khau/mode", url.Values{"to": {"alert"}, "version": {"1"}}, "rule.mode "},
		"sửa":               {"/rules/do-mat-khau", url.Values{"source": {ruleFile("do-mat-khau", 2, "record", 1)}}, "rule.update do-mat-khau"},
		"tạo luật ghi nhận": {"/rules", url.Values{"source": {ruleFile("moi", 1, "record", 1)}}, "rule.create moi"},
	} {
		writer := newRules(t, store, analyst())
		code, _, _, body := post(t, writer.h, tc.target, tc.form)
		if code != http.StatusForbidden {
			t.Errorf("%s = %d %s", name, code, body)
		}
		if len(writer.denials.lines) != 1 || !strings.HasPrefix(writer.denials.lines[0], tc.denied) {
			t.Errorf("%s: kiểm toán = %q, muốn %q", name, writer.denials.lines, tc.denied)
		}
	}
	if len(store.writes) != 0 {
		t.Errorf("đã ghi: %v", store.writes)
	}

	boss := newRules(t, store, admin())
	_, doc, _ = page(t, boss.h, "/rules/do-mat-khau")
	want := []string{"Lưu", "Thử chữ trong ô, không lưu", "Về nháp", "Xem số trước khi bật cảnh báo", "Tạm dừng"}
	if diff := cmp.Diff(want, buttons(t, doc)); diff != "" {
		t.Errorf("nút của quản trị (-muốn +nhận):\n%s", diff)
	}
}

// doneBacktest là một lần thử đã xong của luật id.
func doneBacktest(id string) search.Search {
	j := job(search.Done, "class_uid=3002")
	j.Kind, j.Rule, j.Warnings = search.KindBacktest, id, []string{api.WarnNewRule}
	return j
}

// TestWeb_Rule_EnableFlow: nút bật đặt một lần thử 7 ngày của bản đang lưu rồi mở bảng số; chỉ ở bảng đó mới có nút bật,
// và nút mang đúng phiên bản đã thử. Câu đang chạy thì chưa có nút; lần thử của luật khác không mở được ở đây.
func TestWeb_Rule_EnableFlow(t *testing.T) {
	t.Parallel()
	f := newRules(t, newFakeRules(t, ruleFile("do-mat-khau", 1, "record", 10), ruleFile("khac", 1, "record", 10)), admin())
	_, doc, _ := page(t, f.h, "/rules/do-mat-khau")
	if got := hiddenValue(t, doc, "/rules/do-mat-khau/test", "then"); !slices.Equal(got, []string{"enable"}) {
		t.Fatalf("form bật = %q", got)
	}
	code, to, _, body := post(t, f.h, "/rules/do-mat-khau/test", url.Values{"then": {"enable"}, "version": {"1"}, "days": {"7"}})
	at := "/rules/do-mat-khau/test/" + jobID.String()
	if code != http.StatusSeeOther || to != at+"?enable=1" {
		t.Fatalf("= %d %q %s", code, to, body)
	}
	if len(f.searches.backtests) != 1 || f.searches.backtests[0].Days != 7 || f.searches.backtests[0].Rule != "do-mat-khau" {
		t.Fatalf("lần thử = %+v", f.searches.backtests)
	}

	pending := doneBacktest("do-mat-khau")
	pending.State = search.Running
	f.searches.jobs = map[uuid.UUID]search.Search{jobID: pending}
	_, doc, body = page(t, f.h, at+"?enable=1")
	if len(hiddenValue(t, doc, "/rules/do-mat-khau/mode", "to")) != 0 || !strings.Contains(body, `http-equiv="refresh"`) {
		t.Errorf("đang chạy mà đã có nút bật, hay không tự tải lại: %s", body)
	}

	f.searches.jobs = map[uuid.UUID]search.Search{jobID: doneBacktest("do-mat-khau")}
	f.searches.pages = map[int]search.Page{0: {
		Columns: []string{"day", "signals", "entities", "suppressed", "alerts"},
		Rows:    [][]string{{"2026-12-27", "12", "2", "1", "3"}, {"2026-12-28", "5", "1", "0", "1"}},
		Path:    query.PathClickHouse,
	}}
	code, doc, body = page(t, f.h, at+"?enable=1")
	if code != http.StatusOK {
		t.Fatalf("= %d %s", code, body)
	}
	if diff := cmp.Diff([][]string{{"2026-12-27", "12", "2", "1", "3"}, {"2026-12-28", "5", "1", "0", "1"}}, rows(doc)); diff != "" {
		t.Errorf("bảng (-muốn +nhận):\n%s", diff)
	}
	main := mainText(doc)
	for _, want := range []string{"Cảnh báo", "Bị ngoại lệ chặn", "4 cảnh báo trong 2 ngày", "chưa đủ 7 ngày"} {
		if !strings.Contains(main, want) {
			t.Errorf("trang thiếu %q:\n%s", want, main)
		}
	}
	if got := hiddenValue(t, doc, "/rules/do-mat-khau/mode", "version"); !slices.Equal(got, []string{"1"}) {
		t.Errorf("nút bật mang phiên bản %q", got)
	}
	// Lần thử không ra số thì không có gì để xem trước khi bật: hỏng, bị huỷ, hết hạn, hay xong mà kết quả đã mất.
	for _, state := range []search.State{search.Failed, search.Canceled, search.Expired} {
		j := doneBacktest("do-mat-khau")
		j.State = state
		f.searches.jobs = map[uuid.UUID]search.Search{jobID: j}
		if _, doc, _ := page(t, f.h, at+"?enable=1"); len(hiddenValue(t, doc, "/rules/do-mat-khau/mode", "to")) != 0 {
			t.Errorf("lần thử %s mà có nút bật", state)
		}
	}
	f.searches.jobs, f.searches.pageErr = map[uuid.UUID]search.Search{jobID: doneBacktest("do-mat-khau")}, search.ErrResultLost
	if _, doc, _ := page(t, f.h, at+"?enable=1"); len(hiddenValue(t, doc, "/rules/do-mat-khau/mode", "to")) != 0 {
		t.Error("kết quả đã mất mà có nút bật")
	}
	f.searches.pageErr = nil
	// Chỉ xem số, không kèm ý bật.
	if _, doc, _ := page(t, f.h, at); len(hiddenValue(t, doc, "/rules/do-mat-khau/mode", "to")) != 0 {
		t.Error("trang xem số thường có nút bật")
	}
	// Luật đã đổi sau lần thử: số này không phải của bản đang chạy.
	if _, doc, _ := page(t, f.h, at+"?enable=9"); len(hiddenValue(t, doc, "/rules/do-mat-khau/mode", "to")) != 0 ||
		!strings.Contains(mainText(doc), "đã đổi") {
		t.Errorf("phiên bản cũ: %s", mainText(doc))
	}
	if code, _, _ := page(t, f.h, "/rules/khac/test/"+jobID.String()+"?enable=1"); code != http.StatusNotFound {
		t.Errorf("lần thử của luật khác = %d", code)
	}
}

// TestWeb_Rule_TestEditor: nút thử của ô sửa gửi đúng chữ trong ô, không lưu; tệp sai thì hiện lại cả chữ lẫn dòng sai.
func TestWeb_Rule_TestEditor(t *testing.T) {
	t.Parallel()
	f := newRules(t, newFakeRules(t, ruleFile("do-mat-khau", 1, "record", 10)), analyst())
	draft := ruleFile("do-mat-khau", 2, "record", 3)
	code, to, _, body := post(t, f.h, "/rules/do-mat-khau/test", url.Values{"source": {draft}, "days": {"30"}})
	if code != http.StatusSeeOther || to != "/rules/do-mat-khau/test/"+jobID.String() {
		t.Fatalf("= %d %q %s", code, to, body)
	}
	var tried detect.BacktestJob
	if len(f.searches.backtests) != 1 || f.searches.backtests[0].Days != 30 ||
		json.Unmarshal(f.searches.backtests[0].Job, &tried) != nil || tried.Source != draft {
		t.Fatalf("lần thử = %+v", f.searches.backtests)
	}
	bad := strings.Replace(draft, "window: 5m", "window: 5 phút", 1)
	code, _, doc, body := post(t, f.h, "/rules/do-mat-khau/test", url.Values{"source": {bad}, "days": {"7"}})
	if code != http.StatusBadRequest || editor(t, doc) != bad || !strings.Contains(mainText(doc), "Dòng 7") {
		t.Errorf("tệp sai = %d %s", code, body)
	}
	for _, days := range []string{"", "x", "31"} {
		f.searches.err = search.ErrBadDays
		if code, _, _, _ := post(t, f.h, "/rules/do-mat-khau/test", url.Values{"days": {days}}); code != http.StatusBadRequest {
			t.Errorf("days=%q = %d", days, code)
		}
	}
}

// TestWeb_Rule_Mode: đổi chế độ gửi kèm phiên bản đang nhìn; trang cũ thì không đổi được gì.
func TestWeb_Rule_Mode(t *testing.T) {
	t.Parallel()
	f := newRules(t, newFakeRules(t, ruleFile("do-mat-khau", 1, "record", 10)), admin())
	code, to, _, body := post(t, f.h, "/rules/do-mat-khau/mode", url.Values{"to": {"paused"}, "version": {"1"}})
	if code != http.StatusSeeOther || to != "/rules/do-mat-khau?switched=1" {
		t.Fatalf("= %d %q %s", code, to, body)
	}
	if diff := cmp.Diff([]string{"mode do-mat-khau paused expect 1 by qt-1"}, f.rules.writes); diff != "" {
		t.Errorf("(-muốn +nhận):\n%s", diff)
	}
	code, _, doc, body := post(t, f.h, "/rules/do-mat-khau/mode", url.Values{"to": {"alert"}, "version": {"7"}})
	if code != http.StatusConflict || !strings.Contains(mainText(doc), "Chưa đổi chế độ") {
		t.Errorf("trang cũ = %d %s", code, body)
	}
	for _, version := range []string{"", "0", "x"} {
		if code, _, _, _ := post(t, f.h, "/rules/do-mat-khau/mode", url.Values{"to": {"alert"}, "version": {version}}); code != http.StatusBadRequest {
			t.Errorf("version=%q = %d, muốn 400", version, code)
		}
	}
}

// TestWeb_NewRule: ô của luật mới điền sẵn một tệp mẫu lưu được ngay; tạo sai thì chữ còn nguyên.
func TestWeb_NewRule(t *testing.T) {
	t.Parallel()
	f := newRules(t, newFakeRules(t), analyst())
	code, doc, body := page(t, f.h, "/new-rule")
	if code != http.StatusOK {
		t.Fatalf("= %d %s", code, body)
	}
	sample := editor(t, doc)
	rule, err := detect.Parse("mau.yaml", []byte(sample))
	if err != nil || rule.Mode != detect.ModeDraft || rule.Version != 1 {
		t.Fatalf("tệp mẫu = %+v, %v", rule, err)
	}
	bad := strings.Replace(sample, "severity: medium", "severity: gấp", 1)
	code, _, doc, body = post(t, f.h, "/rules", url.Values{"source": {bad}})
	if code != http.StatusBadRequest || editor(t, doc) != bad {
		t.Errorf("tệp sai = %d %s", code, body)
	}
	code, to, _, body := post(t, f.h, "/rules", url.Values{"source": {sample}})
	if code != http.StatusSeeOther || to != "/rules/"+rule.ID+"?saved=1" {
		t.Fatalf("= %d %q %s", code, to, body)
	}
}

// TestWeb_Rule_NotFound: mã không có hay sai dạng là 404.
func TestWeb_Rule_NotFound(t *testing.T) {
	t.Parallel()
	f := newRules(t, newFakeRules(t), admin())
	for _, target := range []string{"/rules/khong-co", "/rules/KHONG", "/rules/khong-co/test/" + jobID.String()} {
		if code, _, _ := page(t, f.h, target); code != http.StatusNotFound {
			t.Errorf("%s = %d", target, code)
		}
	}
}

// TestWeb_EvilStrings_T04_Rules: tên luật, người sửa và chú thích trong tệp mang chuỗi độc chỉ hiện thành chữ ở danh
// sách, trang của luật và phần so phiên bản.
func TestWeb_EvilStrings_T04_Rules(t *testing.T) {
	t.Parallel()
	build := func(value func(i int) string) rulesFixture {
		store := newFakeRules(t)
		for i := range evil {
			id := "doc-" + strconv.Itoa(i)
			// Chú thích và tên mang chuỗi độc.
			clean := flatten(value(i))
			source := "# " + clean + "\n" + ruleFile(id, 1, "record", 10)
			source = strings.Replace(source, "name: Dò mật khẩu "+id, "name: "+strconv.Quote(clean), 1)
			r, err := detect.Parse("rule.yaml", []byte(source))
			if err != nil {
				t.Fatalf("tệp của chuỗi %d: %v", i, err)
			}
			store.put(r, value(i), source)
		}
		return newRules(t, store, admin())
	}
	// Tệp có ký tự giấu mặt thì trang thêm một câu cảnh báo, nên bản lành của chỗ đó cũng phải mang một ký tự như vậy
	// để hai trang cùng hình.
	unseen := func(r rune) bool {
		return r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp))
	}
	dirty := build(func(i int) string { return evil[i] })
	clean := build(func(i int) string {
		if strings.IndexFunc(flatten(evil[i]), unseen) >= 0 {
			return "lanh\u200B"
		}
		return "lanh"
	})
	targets := []string{"/rules"}
	for i := range evil {
		targets = append(targets, "/rules/doc-"+strconv.Itoa(i))
	}
	for _, target := range targets {
		code, doc, body := page(t, dirty.h, target)
		if code != http.StatusOK {
			t.Fatalf("%s = %d %s", target, code, body)
		}
		_, plain, _ := page(t, clean.h, target)
		wantInert(t, doc, plain, body)
	}
}

// TestWeb_Rule_HiddenInStored_T04: ký tự đảo chiều trong tệp đang lưu hiện thành dấu cả trong ô sửa, và trang nói trước
// rằng bấm Lưu là ghi dấu đó thay cho ký tự. Tệp sạch không có lời báo.
func TestWeb_Rule_HiddenInStored_T04(t *testing.T) {
	t.Parallel()
	f := newRules(t, newFakeRules(t,
		"# chú thích \u202E ngược\n"+ruleFile("giau", 1, "record", 10), ruleFile("sach", 1, "record", 10)), admin())
	_, doc, body := page(t, f.h, "/rules/giau")
	if strings.ContainsRune(body, '\u202E') || !strings.Contains(editor(t, doc), "⟨U+202E⟩") ||
		!strings.Contains(mainText(doc), "bấm Lưu là ghi đúng mấy chữ đó") {
		t.Errorf("tệp có ký tự giấu mặt:\n%s", mainText(doc))
	}
	if _, doc, _ := page(t, f.h, "/rules/sach"); strings.Contains(mainText(doc), "ký tự giấu mặt") {
		t.Errorf("tệp sạch mà có lời báo:\n%s", mainText(doc))
	}
}

// flatten đổi những ký tự mà tệp YAML không chứa được (xuống dòng, NUL, ký tự điều khiển) thành dấu cách hay một ký
// tự giấu mặt mà nó chứa được.
func flatten(s string) string {
	return strings.NewReplacer("\n", " ", "\x00", " ", "\x1b", "\u202E", "\a", "\u200B", "\u2028", "\u200B", "\u2029", "\u200B").Replace(s)
}

// TestWeb_Rules_StoreDown: kho không trả lời thì trang 503, không phải danh sách rỗng.
func TestWeb_Rules_StoreDown(t *testing.T) {
	t.Parallel()
	f := newRules(t, failingRules{errors.New("boom")}, admin())
	for _, target := range []string{"/rules", "/rules/a"} {
		if code, _, _ := page(t, f.h, target); code != http.StatusServiceUnavailable {
			t.Errorf("%s = %d", target, code)
		}
	}
}

// failingRules là kho luật hỏng ở việc đọc.
type failingRules struct{ err error }

// List cài api.Rules.
func (f failingRules) List(context.Context) ([]detect.Stored, error) { return nil, f.err }

// Get cài api.Rules.
func (f failingRules) Get(context.Context, string) (detect.Stored, []detect.Revision, error) {
	return detect.Stored{}, nil, f.err
}

// Health cài api.Rules.
func (f failingRules) Health(context.Context) (map[string]detect.Health, error) { return nil, f.err }

// Update cài api.Rules.
func (f failingRules) Update(context.Context, api.Caller, string, []byte) (detect.Change, error) {
	return detect.Change{}, f.err
}

// Create cài api.Rules.
func (f failingRules) Create(context.Context, api.Caller, []byte) (string, error) { return "", f.err }

// SetMode cài api.Rules.
func (f failingRules) SetMode(context.Context, api.Caller, string, detect.Mode, int32) (detect.Switch, error) {
	return detect.Switch{}, f.err
}
