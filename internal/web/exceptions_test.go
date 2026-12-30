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
	"unicode"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/net/html"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/web"
)

// Seam: api.Handler → web.Site → api.ExceptionDesk thật → kho luật, ngoại lệ và cảnh báo giả. Dựng điều kiện và xem
// trước là của query và detect thật; kho giả chỉ giữ những gì được ghi. Bảng thật có bài ở gói detect và đường REST.

// fakeExceptions là api.Exceptions giả.
type fakeExceptions struct {
	mu      sync.Mutex
	list    []detect.Exception
	created []detect.NewException
}

// List cài api.Exceptions.
func (f *fakeExceptions) List(context.Context) ([]detect.Exception, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.list), nil
}

// Create cài api.Exceptions: từ chối lý do quá ngắn như kho thật, còn lại ghi lại.
func (f *fakeExceptions) Create(_ context.Context, by api.Caller, in detect.NewException) (uuid.UUID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len([]rune(in.Reason)) < 3 {
		return uuid.Nil, &detect.ExceptionError{Field: "reason", Msg: "must be 3 to 500 characters"}
	}
	id := uuid.New()
	f.created = append(f.created, in)
	f.list = append(f.list, detect.Exception{
		ID: id, RuleID: in.RuleID, Condition: in.Condition, Reason: in.Reason, Author: by.Actor,
		CreatedAt: time.Now(), ExpiresAt: in.ExpiresAt,
	})
	return id, nil
}

// Disable cài api.Exceptions.
func (f *fakeExceptions) Disable(_ context.Context, by api.Caller, id uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := slices.IndexFunc(f.list, func(e detect.Exception) bool { return e.ID == id })
	if i < 0 {
		return detect.ErrNoException
	}
	now := time.Now()
	f.list[i].DisabledAt, f.list[i].DisabledBy = &now, by.Actor
	return nil
}

// fakeRuleAlerts là api.RuleAlerts giả.
type fakeRuleAlerts []alert.Alert

// ByRule cài api.RuleAlerts.
func (f fakeRuleAlerts) ByRule(_ context.Context, scope contract.Scope, ruleID string, since time.Time, limit int) ([]alert.Alert, error) {
	var out []alert.Alert
	for _, a := range f {
		if a.RuleID == ruleID && scope.Covers(a.SourceIDs) && !a.CreatedAt.Before(since) && len(out) < limit {
			out = append(out, a)
		}
	}
	return out, nil
}

// noExceptions là bàn ngoại lệ rỗng cho những bài không xét ngoại lệ.
func noExceptions() *api.ExceptionDesk {
	return api.NewExceptionDesk(&fakeExceptions{}, &fakeRules{}, fakeRuleAlerts{}, noDenials{})
}

// exceptionFixture là cổng có trang ngoại lệ trên các kho giả.
type exceptionFixture struct {
	h       *api.Handler
	store   *fakeExceptions
	denials *fakeDenials
}

// userRule là một luật đếm theo người dùng, cho những bài cần giá trị do người gửi log đặt.
func userRule() string {
	return "id: theo-nguoi\nversion: 1\nname: Theo người\nseverity: high\nmode: alert\nevery: 1m\nwindow: 5m\nstep: 1m\n" +
		"entity: [user.name]\nquery: |\n  class_uid=3002 | stats count() as lan by user.name | where lan >= 10\n"
}

// newExceptionSite dựng cổng có trang cho who, với hai luật (theo địa chỉ và theo người) và các cảnh báo alerts.
func newExceptionSite(t *testing.T, who auth.Principal, alerts ...alert.Alert) exceptionFixture {
	t.Helper()
	return newRuleSite(t, who, newFakeRules(t, ruleFile("do-mat-khau", 1, "alert", 10), userRule()), alerts...)
}

// newRuleSite như newExceptionSite, với kho luật rules do bài chọn: cho bài mà trang cảnh báo đọc chính luật.
func newRuleSite(t *testing.T, who auth.Principal, rules *fakeRules, alerts ...alert.Alert) exceptionFixture {
	t.Helper()
	f := exceptionFixture{store: &fakeExceptions{}, denials: &fakeDenials{}}
	sessions := &fakeAuth{sessions: map[logging.Secret]auth.Principal{"token-cu": who}}
	site, err := web.New(web.Config{
		Dashboards: &fakeDashboards{}, Coverage: noCoverage(),
		Sources: noSources(), Parsers: noParsers(), Health: noHealth(), People: noPeople(), Channels: noChannels(), Feeds: noFeeds(), Chain: noChain{},
		Auth: sessions, Alerts: &fakeAlerts{rows: alerts}, Triage: &fakeTriage{}, History: &fakeHistory{},
		Searches: &fakeSearches{}, Rules: api.NewRuleDesk(rules, nil, f.denials),
		Exceptions: api.NewExceptionDesk(f.store, rules, fakeRuleAlerts(alerts), f.denials),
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

// fresh trả cảnh báo dò mật khẩu vừa tạo một giờ trước, mã lặp từ c, địa chỉ ip.
func fresh(c, ip string) alert.Alert {
	a := bruteForce()
	a.ID, a.CreatedAt = strings.Repeat(c, 64), time.Now().Add(-time.Hour)
	a.Entity = []ids.EntityField{{Name: "src_endpoint.ip", Value: ip}}
	return a
}

// userAlert là cảnh báo của luật theo người, với tên value.
func userAlert(value string, truncated bool) alert.Alert {
	a := fresh("c", "")
	a.RuleID, a.RuleName, a.EntityTruncated = "theo-nguoi", "Theo người", truncated
	a.Entity = []ids.EntityField{{Name: "user.name", Value: value}}
	return a
}

// createForm dựng form gửi từ trang form doc: các ô ẩn giữ nguyên, điều kiện lấy từ ô chữ nếu có.
func createForm(t *testing.T, doc *html.Node, action, reason string) url.Values {
	t.Helper()
	form := url.Values{"do": {action}, "reason": {reason}, "days": {"30"}}
	for _, name := range []string{"alert", "previewed", "built"} {
		if v := hiddenValue(t, doc, "/exceptions", name); len(v) == 1 {
			form.Set(name, v[0])
		}
	}
	if areas := elements(doc, "textarea"); len(areas) == 1 {
		// Trình duyệt gửi ô chữ với CRLF.
		form.Set("condition", strings.ReplaceAll(inner(areas[0]), "\n", "\r\n"))
	}
	return form
}

// TestWeb_Exception_FromAlert: từ cảnh báo, một liên kết tới form đã điền điều kiện và bảng cảnh báo sẽ bị chặn; gõ lý
// do rồi bấm Tạo là xong, và danh sách hiện nó.
func TestWeb_Exception_FromAlert(t *testing.T) {
	t.Parallel()
	mine, other := fresh("a", "10.0.0.7"), fresh("b", "45.9.1.2")
	f := newExceptionSite(t, analyst(), mine, other)
	_, doc, _ := page(t, f.h, "/alerts/"+mine.ID)
	to := "/new-exception?alert=" + mine.ID
	if !slices.Contains(hrefs(doc), to) || !slices.Contains(hrefs(doc), "/exceptions") {
		t.Fatalf("trang cảnh báo thiếu liên kết: %q", hrefs(doc))
	}

	code, doc, body := page(t, f.h, to)
	if code != http.StatusOK {
		t.Fatalf("= %d %s", code, body)
	}
	if got := inner(byName(t, doc, "textarea", "name", "condition")); got != "src_endpoint.ip=10.0.0.7" {
		t.Errorf("điều kiện = %q", got)
	}
	if main := mainText(doc); !strings.Contains(main, "có 2 cảnh báo; điều kiện này khớp 1 cái") {
		t.Errorf("xem trước:\n%s", main)
	}
	if got := rows(doc); len(got) != 1 || got[0][1] != "src_endpoint.ip = 10.0.0.7" {
		t.Errorf("cảnh báo sẽ bị chặn = %q", got)
	}

	code, loc, _, body := post(t, f.h, "/exceptions", createForm(t, doc, "create", "máy quét nội bộ"))
	if code != http.StatusSeeOther || loc != "/exceptions?created=1" {
		t.Fatalf("= %d %q %s", code, loc, body)
	}
	if len(f.store.created) != 1 {
		t.Fatalf("đã tạo %d", len(f.store.created))
	}
	got := f.store.created[0]
	if got.RuleID != "do-mat-khau" || got.Condition != "src_endpoint.ip=10.0.0.7" || got.Reason != "máy quét nội bộ" {
		t.Errorf("ngoại lệ = %+v", got)
	}
	if left := time.Until(got.ExpiresAt); left < 29*24*time.Hour || left > 30*24*time.Hour {
		t.Errorf("hạn còn %v, muốn 30 ngày", left)
	}
	_, doc, _ = page(t, f.h, loc)
	if main := mainText(doc); !strings.Contains(main, "Đã tạo ngoại lệ") || !strings.Contains(main, "máy quét nội bộ") {
		t.Errorf("danh sách:\n%s", main)
	}
}

// TestWeb_Exception_PreviewFirst: sửa điều kiện rồi bấm Tạo ngay thì chưa tạo: trang tính lại bảng cho điều kiện mới và
// đòi bấm lần nữa. Nút "xem" không bao giờ tạo.
func TestWeb_Exception_PreviewFirst(t *testing.T) {
	t.Parallel()
	mine, other := fresh("a", "10.0.0.7"), fresh("b", "10.0.0.8")
	f := newExceptionSite(t, admin(), mine, other)
	_, doc, _ := page(t, f.h, "/new-exception?alert="+mine.ID)
	form := createForm(t, doc, "create", "cả dải máy quét")
	form.Set("condition", "src_endpoint.ip=10.0.0.0/24")
	code, _, doc, body := post(t, f.h, "/exceptions", form)
	if code != http.StatusOK || len(f.store.created) != 0 {
		t.Fatalf("= %d, đã tạo %d: %s", code, len(f.store.created), body)
	}
	if main := mainText(doc); !strings.Contains(main, "khác với lần xem trước") || !strings.Contains(main, "khớp 2 cái") {
		t.Errorf("trang:\n%s", main)
	}
	if code, _, _, _ := post(t, f.h, "/exceptions", createForm(t, doc, "preview", "cả dải máy quét")); code != http.StatusOK || len(f.store.created) != 0 {
		t.Errorf("xem = %d, đã tạo %d", code, len(f.store.created))
	}
	if code, _, _, body := post(t, f.h, "/exceptions", createForm(t, doc, "create", "cả dải máy quét")); code != http.StatusSeeOther {
		t.Fatalf("tạo sau khi xem = %d %s", code, body)
	}
	if got := f.store.created[0].Condition; got != "src_endpoint.ip=10.0.0.0/24" {
		t.Errorf("điều kiện = %q", got)
	}
}

// TestException_PrefilledFromHostileEntity_T58: giá trị do người gửi log đặt. Dấu nháy và dấu cách được viết đúng; ký tự đảo chiều hiện
// thành dấu mà điều kiện lưu vẫn là byte gốc; giá trị bị cắt thì so phần đầu và trang nói điều đó.
func TestException_PrefilledFromHostileEntity_T58(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		value     string
		truncated bool
		want      string
		says      []string
		readOnly  bool
	}{
		"dấu nháy và dấu cách": {value: `a "b" \c`, want: `user.name="a \"b\" \\c"`, says: []string{"không phân biệt hoa thường"}},
		"trông như câu":        {value: `x" OR user.name=*`, want: `user.name="x\" OR user.name=*"`},
		"đảo chiều":            {value: "a\u202Eb", want: "user.name=\"a\u202Eb\"", readOnly: true},
		"dài 32 KB": {
			value: strings.Repeat("a", 1024), truncated: true, want: "user.name STARTSWITH " + strings.Repeat("a", 1024),
			says: []string{"đã bị cắt"},
		},
		"số":        {value: "007", want: "user.name=007", says: []string{"so theo số"}},
		"chữ ngoài": {value: "quản trị", want: `user.name="quản trị"`},
		"HTML":      {value: "</textarea><script>alert(1)</script>", want: `user.name="</textarea><script>alert(1)</script>"`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := userAlert(tc.value, tc.truncated)
			f := newExceptionSite(t, admin(), a)
			code, doc, body := page(t, f.h, "/new-exception?alert="+a.ID)
			if code != http.StatusOK {
				t.Fatalf("= %d %s", code, body)
			}
			if len(elements(doc, "script")) != 0 {
				t.Fatalf("có thẻ script: %s", body)
			}
			if tc.readOnly {
				if len(elements(doc, "textarea")) != 0 || strings.ContainsRune(body, '\u202E') || !strings.Contains(mainText(doc), "⟨U+202E⟩") {
					t.Errorf("phải chỉ đọc và hiện dấu:\n%s", mainText(doc))
				}
			} else if got := inner(byName(t, doc, "textarea", "name", "condition")); got != tc.want {
				t.Errorf("điều kiện = %q, muốn %q", got, tc.want)
			}
			for _, want := range tc.says {
				if !strings.Contains(mainText(doc), want) {
					t.Errorf("trang thiếu %q:\n%s", want, mainText(doc))
				}
			}
			if !strings.Contains(mainText(doc), "khớp 1 cái") {
				t.Errorf("điều kiện dựng ra không khớp chính cảnh báo của nó:\n%s", mainText(doc))
			}
			code, _, _, body = post(t, f.h, "/exceptions", createForm(t, doc, "create", "lý do"))
			if code != http.StatusSeeOther || len(f.store.created) != 1 {
				t.Fatalf("tạo = %d %s", code, body)
			}
			if got := f.store.created[0].Condition; got != tc.want {
				t.Errorf("điều kiện được lưu = %q, muốn %q", got, tc.want)
			}
		})
	}
}

// TestWeb_Exception_Errors: điều kiện sai, lý do ngắn, hạn sai: trang nói vì sao, giữ chữ đã gõ, và không tạo gì. Cảnh
// báo không dựng được điều kiện đúng thì ô để trống và trang nói vì sao, không điền sẵn một điều kiện rộng hơn: giá trị
// có byte đã bị thay, luật đã đổi cách gom (còn gom một trường, bỏ một trường), hay cảnh báo không có thực thể.
func TestWeb_Exception_Errors(t *testing.T) {
	t.Parallel()
	a := fresh("a", "10.0.0.7")
	broken := userAlert("ad\uFFFDmin", false)
	broken.ID = strings.Repeat("d", 64)
	regrouped := fresh("e", "10.0.0.7")
	regrouped.Entity = append(regrouped.Entity, ids.EntityField{Name: "user.name", Value: "bob"})
	whole := fresh("f", "")
	whole.Entity = nil
	f := newExceptionSite(t, admin(), a, broken, regrouped, whole)
	_, start, _ := page(t, f.h, "/new-exception?alert="+a.ID)

	for name, tc := range map[string]struct {
		field, value string
		status       int
		says         string
	}{
		"điều kiện sai": {"condition", "src_endpoint.ip=khong", http.StatusBadRequest, "Điều kiện chưa dùng được"},
		"lý do ngắn":    {"reason", "x", http.StatusBadRequest, "Chưa tạo: reason"},
		"hạn bằng 0":    {"days", "0", http.StatusBadRequest, "từ 1 tới 365"},
		"hạn quá dài":   {"days", "366", http.StatusBadRequest, "từ 1 tới 365"},
	} {
		form := createForm(t, start, "create", "lý do đủ dài")
		form.Set(tc.field, tc.value)
		if tc.field == "condition" {
			form.Set("do", "preview")
		}
		code, _, doc, body := post(t, f.h, "/exceptions", form)
		if code != tc.status || !strings.Contains(mainText(doc), tc.says) || len(f.store.created) != 0 {
			t.Errorf("%s = %d, đã tạo %d:\n%s", name, code, len(f.store.created), body)
		}
		if got := attr(byName(t, doc, "input", "name", "reason"), "value"); got != form.Get("reason") {
			t.Errorf("%s: lý do đã gõ thành %q", name, got)
		}
	}

	for id, says := range map[string]string{
		broken.ID:    "byte không đọc được",
		regrouped.ID: "không còn gom theo user.name",
		whole.ID:     "không có thực thể",
	} {
		_, doc, _ := page(t, f.h, "/new-exception?alert="+id)
		if got := inner(byName(t, doc, "textarea", "name", "condition")); got != "" || !strings.Contains(mainText(doc), says) {
			t.Errorf("điều kiện = %q, trang phải nói %q:\n%s", got, says, mainText(doc))
		}
	}
	if code, _, _ := page(t, f.h, "/new-exception?alert="+strings.Repeat("0", 64)); code != http.StatusNotFound {
		t.Errorf("cảnh báo không có = %d", code)
	}
}

// TestWeb_Exception_Permissions: không có exceptions.write thì không thấy liên kết và bị 403 kèm dòng kiểm toán; chỉ
// xem vài nguồn thì không đọc được danh sách.
func TestWeb_Exception_Permissions(t *testing.T) {
	t.Parallel()
	a := fresh("a", "10.0.0.7")
	reader := auth.UserPrincipal(auth.User{ID: uuid.New(), Login: "doc-1"},
		auth.NewRole("chi-doc", []string{string(auth.AlertsRead), string(auth.RulesRead)}, nil, false))
	f := newExceptionSite(t, reader, a)
	_, doc, _ := page(t, f.h, "/alerts/"+a.ID)
	if slices.ContainsFunc(hrefs(doc), func(h string) bool { return strings.HasPrefix(h, "/new-exception") }) {
		t.Errorf("người không tạo được mà thấy liên kết: %q", hrefs(doc))
	}
	if code, _, _ := page(t, f.h, "/new-exception?alert="+a.ID); code != http.StatusForbidden {
		t.Errorf("form = %d", code)
	}
	if code, _, _, _ := post(t, f.h, "/exceptions", url.Values{"alert": {a.ID}, "do": {"create"}}); code != http.StatusForbidden {
		t.Errorf("tạo = %d", code)
	}
	const target = "0199a1b2-0000-7000-8000-000000000001"
	if code, _, _, _ := post(t, f.h, "/exceptions/"+target+"/disable", url.Values{}); code != http.StatusForbidden {
		t.Errorf("tắt = %d", code)
	}
	// Đường GET không có tên việc riêng nên là "access.denied".
	want := []string{"access.denied ", "exception.create ", "exception.disable " + target}
	if diff := cmp.Diff(want, f.denials.lines); diff != "" {
		t.Errorf("dòng kiểm toán (-muốn +nhận):\n%s", diff)
	}

	limited := newExceptionSite(t, principal("truc-2", auth.RoleAnalyst, "bastion"), a)
	code, doc, _ := page(t, limited.h, "/exceptions")
	if code != http.StatusForbidden || slices.Contains(hrefs(doc), "/exceptions") || len(limited.denials.lines) != 1 {
		t.Errorf("người xem một nguồn = %d, liên kết %q, kiểm toán %q", code, hrefs(doc), limited.denials.lines)
	}
}

// TestWeb_Exceptions_List: sắp hết hạn đứng đầu, rồi đang bật, rồi đã hết; điều kiện không còn hợp luật được nói; tắt
// sớm bằng một nút.
func TestWeb_Exceptions_List(t *testing.T) {
	t.Parallel()
	f := newExceptionSite(t, admin())
	now := time.Now()
	gone := now.Add(-time.Hour)
	add := func(n byte, condition string, left time.Duration, disabled *time.Time) {
		f.store.list = append(f.store.list, detect.Exception{
			ID: uuid.UUID{15: n}, RuleID: "do-mat-khau", Condition: condition, Reason: "lý do " + strconv.Itoa(int(n)),
			Author: "truc-1", ExpiresAt: now.Add(left), DisabledAt: disabled, DisabledBy: "qt-1", Hits: int64(n),
		})
	}
	add(1, "src_endpoint.ip=10.0.0.1", 200*24*time.Hour, nil)
	add(2, "src_endpoint.ip=10.0.0.2", -time.Hour, nil)
	add(3, "src_endpoint.ip=10.0.0.3", 10*24*time.Hour, nil)
	add(4, "src_endpoint.ip=10.0.0.4", 2*24*time.Hour, nil)
	add(5, "count>3", 100*24*time.Hour, nil) // cột đếm của luật tên "lan", nên không còn hợp
	add(6, "src_endpoint.ip=10.0.0.6", 100*24*time.Hour, &gone)

	code, doc, body := page(t, f.h, "/exceptions")
	if code != http.StatusOK {
		t.Fatalf("= %d %s", code, body)
	}
	var reasons, stale []string
	for _, row := range rows(doc) {
		reason := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(row[2]), "truc-1"))
		reasons = append(reasons, reason)
		if strings.Contains(row[1], "không chặn gì") {
			stale = append(stale, reason)
		}
	}
	want := []string{"lý do 4", "lý do 3", "lý do 1", "lý do 5", "lý do 2", "lý do 6"}
	if diff := cmp.Diff(want, reasons); diff != "" {
		t.Errorf("thứ tự (-muốn +nhận):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"lý do 5"}, stale); diff != "" {
		t.Errorf("hết hợp (-muốn +nhận):\n%s", diff)
	}
	main := mainText(doc)
	for _, want := range []string{"còn 2 ngày", "đã hết hạn", "đã tắt bởi qt-1"} {
		if !strings.Contains(main, want) {
			t.Errorf("thiếu %q:\n%s", want, main)
		}
	}
	// Chỉ cái đang bật mới có nút tắt.
	if got := len(buttons(t, doc)); got != 4 {
		t.Errorf("%d nút tắt, muốn 4", got)
	}
	code, to, _, body := post(t, f.h, "/exceptions/"+uuid.UUID{15: 4}.String()+"/disable", url.Values{})
	if code != http.StatusSeeOther || to != "/exceptions?disabled=1" || f.store.list[3].DisabledBy != "qt-1" {
		t.Fatalf("tắt = %d %q %s", code, to, body)
	}
	if code, _, _, _ := post(t, f.h, "/exceptions/khong-phai-ma/disable", url.Values{}); code != http.StatusNotFound {
		t.Errorf("mã sai = %d", code)
	}
}

// TestWeb_EvilStrings_T04_Exceptions: chuỗi độc ở giá trị thực thể, tên luật, điều kiện, lý do và tên người chỉ hiện
// thành chữ ở form tạo ngoại lệ (kể cả bảng xem trước) và ở danh sách.
func TestWeb_EvilStrings_T04_Exceptions(t *testing.T) {
	t.Parallel()
	// stored là giá trị như kho cảnh báo giữ: NUL đã thành U+FFFD.
	stored := func(s string) string { return strings.ReplaceAll(s, "\x00", "\uFFFD") }
	// Trang đổi hình theo ba thứ của giá trị: có ký tự giấu mặt (ô chỉ đọc), có byte đã bị thay (không điền sẵn), hay
	// không. Bản lành mang đúng thứ đó để hai trang so được.
	benign := func(s string) string {
		switch s = stored(s); {
		case strings.ContainsRune(s, '\uFFFD'):
			return "lanh\uFFFD"
		case strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) }):
			return "lanh\u200B"
		}
		return "lanh"
	}
	for i, value := range evil {
		build := func(v string) (exceptionFixture, string) {
			a := userAlert(stored(v), false)
			a.RuleName = v
			f := newExceptionSite(t, admin(), a)
			f.store.list = []detect.Exception{{
				ID: uuid.UUID{15: 1}, RuleID: "luat-khac", Condition: v, Reason: v, Author: v, ExpiresAt: time.Now().Add(time.Hour),
			}}
			return f, a.ID
		}
		dirty, id := build(value)
		clean, _ := build(benign(value))
		for _, target := range []string{"/new-exception?alert=" + id, "/exceptions"} {
			code, doc, body := page(t, dirty.h, target)
			if code != http.StatusOK {
				t.Fatalf("chuỗi %d, %s = %d %s", i, target, code, body)
			}
			_, plain, _ := page(t, clean.h, target)
			wantInert(t, doc, plain, body)
		}
	}
}
