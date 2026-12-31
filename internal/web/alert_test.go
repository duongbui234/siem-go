package web_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Seam: api.Handler → web.Site → web.Alerts, api.Triage và web.History, cả ba giả. Đường đi tới PostgreSQL ở
// web_integration_test.go.

// triageCall là một lần trang gọi Triage.
type triageCall struct {
	action  string
	by      api.Caller
	id      string
	verdict alert.Verdict
	note    string
	seen    []string
}

// fakeTriage là api.Triage giả: ghi lại mọi lời gọi và trả err đã đặt.
type fakeTriage struct {
	mu    sync.Mutex
	calls []triageCall
	err   error
}

// Acknowledge cài api.Triage.
func (f *fakeTriage) Acknowledge(_ context.Context, by api.Caller, id string) (alert.Alert, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, triageCall{action: "ack", by: by, id: id})
	return alert.Alert{}, f.err
}

// CloseAlert cài api.Triage.
func (f *fakeTriage) CloseAlert(_ context.Context, by api.Caller, id string, v alert.Verdict, note string, seen []string) (alert.Alert, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, triageCall{action: "close", by: by, id: id, verdict: v, note: note, seen: seen})
	return alert.Alert{}, f.err
}

// fakeHistory là web.History giả.
type fakeHistory struct {
	mu    sync.Mutex
	actor string
	asked []string
	rows  []audit.Row  // dòng trả cho trang kiểm toán
	seen  audit.Filter // bộ lọc của lần hỏi cuối
}

// Search cài web.History: trả mọi dòng đã đặt, ghi lại bộ lọc.
func (f *fakeHistory) Search(_ context.Context, filter audit.Filter) ([]audit.Row, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seen = filter
	return f.rows, nil
}

// filter trả bộ lọc của lần hỏi cuối.
func (f *fakeHistory) filter() audit.Filter {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.seen
}

// ActorOf cài web.History.
func (f *fakeHistory) ActorOf(_ context.Context, action, object string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, action+" "+object)
	return f.actor, nil
}

// detailFixture là trang chi tiết dựng trên các kho giả.
type detailFixture struct {
	h       *api.Handler
	store   *fakeAlerts
	triage  *fakeTriage
	history *fakeHistory
	id      string
}

// newDetail dựng trang có một cảnh báo a, người đang đăng nhập là who.
func newDetail(t *testing.T, a alert.Alert, who auth.Principal) detailFixture {
	t.Helper()
	f := detailFixture{store: &fakeAlerts{rows: []alert.Alert{a}}, triage: &fakeTriage{}, history: &fakeHistory{actor: "truc-2"}, id: a.ID}
	f.h, _ = webHandler(t, f.store, f.triage, f.history, who)
	return f
}

// analyst là người trực xem mọi nguồn.
func analyst() auth.Principal { return principal("truc-1", auth.RoleAnalyst) }

// closedAs trả a đã đóng với kết luận v và ghi chú note.
func closedAs(a alert.Alert, v alert.Verdict, note string) alert.Alert {
	a.Status, a.Verdict, a.Note = alert.StatusClosed, v, note
	a.ClosedAt = a.CreatedAt.Add(4 * time.Minute)
	return a
}

// forms trả địa chỉ của mọi form trong phần thân trang, không tính form đăng xuất trên thanh đầu.
func forms(doc *html.Node) []string {
	var out []string
	for _, main := range elements(doc, "main") {
		for _, form := range elements(main, "form") {
			out = append(out, attr(form, "action"))
		}
	}
	return out
}

// mainText trả chữ của phần thân trang.
func mainText(doc *html.Node) string {
	var out []string
	for _, main := range elements(doc, "main") {
		out = append(out, text(main))
	}
	return strings.Join(out, " ")
}

// TestWeb_AlertPageCountIncomplete_INV10: cảnh báo mang dấu "đếm thiếu" thì trang nói ra, ngay cạnh con số, để người trực
// không coi nó là đủ (ADR-0055). Không mang dấu thì không có dòng nào: dòng luôn hiện sẽ không ai đọc nữa.
func TestWeb_AlertPageCountIncomplete_INV10(t *testing.T) {
	t.Parallel()
	const line = "Số sự kiện có thể thiếu: luật chạm trần tín hiệu."
	for name, incomplete := range map[string]bool{"mang dấu": true, "không mang dấu": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := bruteForce()
			a.CountIncomplete = incomplete
			code, doc, body := page(t, newDetail(t, a, analyst()).h, "/alerts/"+a.ID)
			if code != http.StatusOK {
				t.Fatalf("= %d %s", code, body)
			}
			if shown := mainText(doc); strings.Contains(shown, line) != incomplete {
				t.Errorf("dòng đếm thiếu hiện = %v, muốn %v: %s", !incomplete, incomplete, shown)
			}
		})
	}
}

// TestWeb_AlertPageRuleCredit: cảnh báo mang tên tác giả và bản gốc của luật thì trang hiện cả hai (DRL 1.1,
// ADR-0058); không mang thì không có mục trống. Tên tác giả là chữ của tệp luật nên được escape.
func TestWeb_AlertPageRuleCredit(t *testing.T) {
	t.Parallel()
	a := bruteForce()
	a.RuleAuthor, a.RuleReference = "Florian Roth <Nextron>", "https://example.org/luat/a.yml"
	code, doc, body := page(t, newDetail(t, a, analyst()).h, "/alerts/"+a.ID)
	if code != http.StatusOK || !strings.Contains(mainText(doc), "Tác giả luật Florian Roth <Nextron>") ||
		strings.Contains(body, "<Nextron>") || !slices.Contains(hrefs(doc), a.RuleReference) {
		t.Errorf("= %d, liên kết %v: %s", code, hrefs(doc), mainText(doc))
	}
	a.RuleAuthor, a.RuleReference = "", ""
	_, doc, _ = page(t, newDetail(t, a, analyst()).h, "/alerts/"+a.ID)
	if shown := mainText(doc); strings.Contains(shown, "Tác giả luật") || strings.Contains(shown, "Bản gốc") {
		t.Errorf("không có tác giả mà vẫn có mục: %s", shown)
	}
}

// TestWeb_AlertPage: trang nói vì sao cảnh báo kêu, số liệu của nó, câu truy vấn và khoảng giờ để chép, và đúng những
// thao tác mà trạng thái cho phép.
func TestWeb_AlertPage(t *testing.T) {
	t.Parallel()
	a := bruteForce()
	ackPath, closePath := "/alerts/"+a.ID+"/ack", "/alerts/"+a.ID+"/close"
	acked := a
	acked.Status, acked.AcknowledgedAt = alert.StatusAcknowledged, a.CreatedAt.Add(time.Minute)

	for name, tt := range map[string]struct {
		alert alert.Alert
		forms []string
		want  []string
	}{
		"mới": {a, []string{"/search", ackPath, closePath}, []string{
			`Luật "Dò mật khẩu SSH" (bản 1) thấy 31 sự kiện có src_endpoint.ip = 45.9.1.2`,
			"4 cao", "Mới", "31", "bastion, web-01", "28/12 09:02 +00:00",
			"class_uid=3002 | stats count() by src_endpoint.ip",
			"2026-12-28T09:00:00+00:00", "2026-12-28T09:05:00+00:00",
		}},
		"đã nhận": {acked, []string{"/search", closePath}, []string{"Đã nhận", "28/12 09:03 +00:00"}},
		"đã đóng": {closedAs(a, alert.FalsePositive, "máy quét nội bộ"), []string{"/search"}, []string{
			"Đã đóng", "Báo nhầm", "truc-2", "máy quét nội bộ", "28/12 09:06 +00:00",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newDetail(t, tt.alert, analyst())
			code, doc, body := page(t, f.h, "/alerts/"+a.ID)
			if code != http.StatusOK {
				t.Fatalf("= %d %s", code, body)
			}
			if got := forms(doc); !slices.Equal(got, tt.forms) {
				t.Errorf("form = %q, muốn %q", got, tt.forms)
			}
			shown := mainText(doc)
			for _, part := range tt.want {
				if !strings.Contains(shown, part) {
					t.Errorf("thiếu %q trong %s", part, shown)
				}
			}
			if strings.Contains(body, "siemctl") {
				t.Error("trang in một lệnh shell dựng sẵn từ chữ của người gửi log")
			}
			asked := []string(nil)
			if tt.alert.Status == alert.StatusClosed {
				asked = []string{"alert.close " + a.ID}
			}
			if !slices.Equal(f.history.asked, asked) {
				t.Errorf("hỏi kiểm toán %q, muốn %q", f.history.asked, asked)
			}
		})
	}

	t.Run("ba kết luận", func(t *testing.T) {
		t.Parallel()
		_, doc, _ := page(t, newDetail(t, a, analyst()).h, "/alerts/"+a.ID)
		var values []string
		for _, input := range elements(doc, "input") {
			if attr(input, "name") == "verdict" && attr(input, "type") == "radio" {
				values = append(values, attr(input, "value"))
			}
		}
		if want := []string{"true_positive", "false_positive", "benign"}; !slices.Equal(values, want) {
			t.Errorf("kết luận = %q, muốn %q", values, want)
		}
	})
	t.Run("danh sách dẫn tới trang", func(t *testing.T) {
		t.Parallel()
		_, doc, _ := page(t, newDetail(t, a, analyst()).h, "/alerts")
		var hrefs []string
		for _, body := range elements(doc, "tbody") {
			for _, link := range elements(body, "a") {
				hrefs = append(hrefs, attr(link, "href"))
			}
		}
		if want := []string{"/alerts/" + a.ID, "/profiles/ip?v=45.9.1.2"}; !slices.Equal(hrefs, want) {
			t.Errorf("đường trong bảng = %q, muốn %q", hrefs, want)
		}
	})
}

// TestWeb_AlertGuide: trang cảnh báo nói lại hai câu "bỏ qua khi" và "đáng ngờ khi" của luật cho người được xem luật,
// kèm số bản khi luật đã đổi sau lúc cảnh báo được dựng. Người chỉ xem không được gì, luật không khai thì trang không có
// mục đó, và chữ của luật được escape.
func TestWeb_AlertGuide(t *testing.T) {
	t.Parallel()
	a := bruteForce()
	const ignore, suspicious = "Máy quét nội bộ <script>x</script>.", "Có đăng nhập được sau đó."
	guided := func(version int) string {
		return ruleFile("do-mat-khau", version, "alert", 10) +
			"ignore_when: '" + ignore + "'\nsuspicious_when: '" + suspicious + "'\n"
	}
	stale := "Hai câu trên lấy từ bản 2 đang lưu của luật."

	for name, tt := range map[string]struct {
		rule        string
		who         auth.Principal
		want, never []string
	}{
		"cùng bản":    {guided(1), analyst(), []string{"Bỏ qua khi", ignore, "Đáng ngờ khi", suspicious}, []string{stale}},
		"luật đã đổi": {guided(2), analyst(), []string{ignore, suspicious, stale}, nil},
		"chỉ xem":     {guided(1), principal("xem-1", auth.RoleViewer), []string{"Vì sao"}, []string{"Bỏ qua khi", suspicious}},
		"không khai": {
			ruleFile("do-mat-khau", 2, "alert", 10), analyst(),
			[]string{"Vì sao"},
			[]string{"Bỏ qua khi", "Đáng ngờ khi", stale},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRuleSite(t, tt.who, newFakeRules(t, tt.rule), a)
			code, doc, body := page(t, f.h, "/alerts/"+a.ID)
			if code != http.StatusOK {
				t.Fatalf("= %d %s", code, body)
			}
			shown := mainText(doc)
			for _, part := range tt.want {
				if !strings.Contains(shown, part) {
					t.Errorf("thiếu %q trong %s", part, shown)
				}
			}
			for _, part := range tt.never {
				if strings.Contains(shown, part) {
					t.Errorf("không được có %q trong %s", part, shown)
				}
			}
			if strings.Contains(body, "<script>x") {
				t.Error("chữ của luật vào trang như HTML")
			}
		})
	}
}

// TestWeb_AlertNotFound: mã sai dạng, không có, hay ngoài phạm vi nguồn đều là cùng một trang 404, ở cả xem, nhận và
// đóng.
func TestWeb_AlertNotFound(t *testing.T) {
	t.Parallel()
	a := bruteForce() // góp từ bastion và web-01
	limited := auth.UserPrincipal(auth.User{Login: "truc-3"},
		auth.NewRole("truc-bastion", []string{"alerts.read", "alerts.triage"}, []string{"bastion"}, false))
	for name, tt := range map[string]struct {
		who auth.Principal
		id  string
	}{
		"ngoài phạm vi": {limited, a.ID},
		"không có":      {analyst(), strings.Repeat("0", 64)},
		"sai dạng":      {analyst(), "rows.."},
		"chữ hoa":       {analyst(), strings.ToUpper(a.ID)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newDetail(t, a, tt.who)
			f.triage.err = alert.ErrNotFound // kho thật trả đúng lỗi này khi ngoài phạm vi
			code, doc, body := page(t, f.h, "/alerts/"+tt.id)
			if code != http.StatusNotFound || !strings.Contains(mainText(doc), "Không có cảnh báo này.") ||
				strings.Contains(body, "Dò mật khẩu") {
				t.Errorf("xem = %d %s", code, body)
			}
			for _, action := range []string{"ack", "close"} {
				w := serve(f.h, request(t, http.MethodPost, "/alerts/"+tt.id+"/"+action, url.Values{"verdict": {"benign"}}, signedIn))
				if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "Không có cảnh báo này.") {
					t.Errorf("%s = %d %s", action, w.Code, w.Body)
				}
			}
		})
	}
}

// TestWeb_ViewerCannotTriage: người chỉ được xem không thấy nút nhận hay đóng (chỉ còn nút xem sự kiện), và gửi thẳng
// thì 403 mà kho không bị chạm.
func TestWeb_ViewerCannotTriage(t *testing.T) {
	t.Parallel()
	f := newDetail(t, bruteForce(), principal("xem-1", auth.RoleViewer))
	_, doc, _ := page(t, f.h, "/alerts/"+f.id)
	if got := forms(doc); !slices.Equal(got, []string{"/search"}) {
		t.Errorf("người xem thấy form %q", got)
	}
	for _, action := range []string{"ack", "close"} {
		w := serve(f.h, request(t, http.MethodPost, "/alerts/"+f.id+"/"+action, url.Values{"verdict": {"benign"}}, signedIn))
		if w.Code != http.StatusForbidden {
			t.Errorf("%s = %d, muốn 403", action, w.Code)
		}
	}
	if len(f.triage.calls) != 0 {
		t.Errorf("kho bị đổi: %+v", f.triage.calls)
	}
}

// TestWeb_AlertActions: nhận và đóng đưa đúng người, địa chỉ, mã yêu cầu và nội dung cho Triage, rồi chuyển về trang
// cảnh báo.
func TestWeb_AlertActions(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("ệ", 1365) + "x" // 4096 byte, mã hoá thành hơn 12 KiB
	for name, tt := range map[string]struct {
		action  string
		form    url.Values
		verdict alert.Verdict
		note    string
	}{
		"nhận": {"ack", url.Values{}, "", ""},
		"đóng, ô chữ gửi CRLF": {
			"close",
			url.Values{"verdict": {"true_positive"}, "note": {"dòng 1\r\ndòng 2\r\n"}},
			alert.TruePositive, "dòng 1\ndòng 2\n",
		},
		"ghi chú dài đúng trần": {"close", url.Values{"verdict": {"benign"}, "note": {long}}, alert.Benign, long},
		"byte không phải UTF-8": {
			"close", url.Values{"verdict": {"benign"}, "note": {"a\xffb"}}, alert.Benign, "a\uFFFDb",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newDetail(t, bruteForce(), analyst())
			w := serve(f.h, request(t, http.MethodPost, "/alerts/"+f.id+"/"+tt.action, tt.form, signedIn))
			if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/alerts/"+f.id {
				t.Fatalf("= %d %q %s", w.Code, w.Header().Get("Location"), w.Body)
			}
			if len(f.triage.calls) != 1 {
				t.Fatalf("Triage được gọi %d lần", len(f.triage.calls))
			}
			call := f.triage.calls[0]
			if call.action != tt.action || call.id != f.id || call.verdict != tt.verdict || call.note != tt.note {
				t.Errorf("Triage nhận %s %s %q %q", call.action, call.id, call.verdict, call.note)
			}
			if call.by.Actor != "truc-1" || !call.by.Scope.All() || call.by.ClientIP.String() != "192.0.2.1" ||
				call.by.RequestID != w.Header().Get("X-Request-Id") || call.by.RequestID == "" {
				t.Errorf("người làm = %+v", call.by)
			}
		})
	}
}

// TestWeb_CloseRefused: form đóng sai hiện lại trang với câu nói sai ở đâu, giữ chữ đã gõ, và không đổi gì.
func TestWeb_CloseRefused(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		form    url.Values
		message string
	}{
		"không chọn":  {url.Values{"note": {"chữ đã gõ"}}, "Chọn một kết luận"},
		"kết luận lạ": {url.Values{"verdict": {"deleted"}, "note": {"chữ đã gõ"}}, "Chọn một kết luận"},
		"ghi chú dài": {url.Values{"verdict": {"benign"}, "note": {"chữ đã gõ" + strings.Repeat("a", api.MaxNote)}}, "tối đa 4096 byte"},
		"ghi chú NUL": {url.Values{"verdict": {"benign"}, "note": {"chữ đã gõ\x00"}}, "ký tự NUL"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newDetail(t, bruteForce(), analyst())
			w := serve(f.h, request(t, http.MethodPost, "/alerts/"+f.id+"/close", tt.form, signedIn))
			doc, err := html.Parse(strings.NewReader(w.Body.String()))
			if err != nil {
				t.Fatal(err)
			}
			kept := ""
			for _, area := range elements(doc, "textarea") {
				kept = text(area)
			}
			if w.Code != http.StatusBadRequest || !strings.Contains(mainText(doc), tt.message) ||
				!strings.HasPrefix(kept, "chữ đã gõ") || len(f.triage.calls) != 0 {
				t.Errorf("= %d, giữ %q, %d lần đổi; %s", w.Code, kept[:min(40, len(kept))], len(f.triage.calls), mainText(doc))
			}
		})
	}
	// Chữ vừa gõ quay lại y nguyên, không qua bộ lọc ký tự giấu mặt: "⚠️" là hai mã, và lọc thì ô chữ chứa
	// "⚠⟨U+FE0F⟩", gửi lại là lưu đúng chuỗi đó.
	t.Run("ô chữ giữ nguyên biểu tượng", func(t *testing.T) {
		t.Parallel()
		f := newDetail(t, bruteForce(), analyst())
		note := "⚠️ 👨\u200d💻 </textarea><script>x</script> " + strings.Repeat("a", api.MaxNote)
		w := serve(f.h, request(t, http.MethodPost, "/alerts/"+f.id+"/close", url.Values{"verdict": {"benign"}, "note": {note}}, signedIn))
		doc, err := html.Parse(strings.NewReader(w.Body.String()))
		if err != nil {
			t.Fatal(err)
		}
		areas := elements(doc, "textarea")
		if len(areas) != 1 || areas[0].FirstChild == nil || areas[0].FirstChild.Data != note || len(elements(doc, "script")) != 0 {
			t.Errorf("= %d, ô chữ không giữ đúng ghi chú: %.200s", w.Code, w.Body)
		}
	})
	t.Run("thân quá lớn", func(t *testing.T) {
		t.Parallel()
		f := newDetail(t, bruteForce(), analyst())
		form := url.Values{"verdict": {"benign"}, "note": {strings.Repeat("a", 16<<10)}}
		w := serve(f.h, request(t, http.MethodPost, "/alerts/"+f.id+"/close", form, signedIn))
		if w.Code != http.StatusRequestEntityTooLarge || len(f.triage.calls) != 0 {
			t.Errorf("= %d, %d lần đổi", w.Code, len(f.triage.calls))
		}
	})
}

// TestWeb_AlreadyClosed: người thứ hai đóng với kết luận khác, hay nhận một cảnh báo đã đóng, thấy trang của cảnh báo
// với câu nói ai đã đóng và là gì, cùng ghi chú của chính họ để chép lại; không phải một trang lỗi trần.
func TestWeb_AlreadyClosed(t *testing.T) {
	t.Parallel()
	closed := closedAs(bruteForce(), alert.Benign, "của người trước")
	for action, form := range map[string]url.Values{
		"close": {"verdict": {"true_positive"}, "note": {"của người sau"}},
		"ack":   {},
	} {
		t.Run(action, func(t *testing.T) {
			t.Parallel()
			f := newDetail(t, closed, analyst())
			f.triage.err = alert.ErrClosed
			w := serve(f.h, request(t, http.MethodPost, "/alerts/"+f.id+"/"+action, form, signedIn))
			doc, err := html.Parse(strings.NewReader(w.Body.String()))
			if err != nil {
				t.Fatal(err)
			}
			shown := mainText(doc)
			for _, part := range []string{
				"Không ghi được thao tác của bạn: truc-2 đã đóng cảnh báo này", "Việc thật nhưng vô hại",
				"của người trước", "Dò mật khẩu SSH",
			} {
				if !strings.Contains(shown, part) {
					t.Errorf("thiếu %q trong %s", part, shown)
				}
			}
			// Đã đóng thì không còn nút nhận hay đóng; nút xem sự kiện vẫn còn.
			if w.Code != http.StatusConflict || !slices.Equal(forms(doc), []string{"/search"}) ||
				strings.Contains(shown, "của người sau") != (action == "close") {
				t.Errorf("= %d, form %q: %s", w.Code, forms(doc), shown)
			}
		})
	}
}

// TestWeb_CloseSendsSeenSources: form đóng gửi kèm đúng các nguồn trang vừa hiện. Cảnh báo thêm nguồn giữa lúc đó thì trả
// 409, nói vì sao, giữ form đã điền, và lần gửi sau mang danh sách mới (ADR-0047).
func TestWeb_CloseSendsSeenSources(t *testing.T) {
	t.Parallel()
	a := bruteForce()
	a.SourceIDs = []string{"bastion", "web"}
	f := newDetail(t, a, analyst())
	sent := func(doc *html.Node) (out []string) {
		for _, input := range elements(doc, "input") {
			if attr(input, "name") == "sources" {
				out = append(out, attr(input, "value"))
			}
		}
		return out
	}
	_, doc, _ := page(t, f.h, "/alerts/"+f.id)
	if got := sent(doc); !slices.Equal(got, a.SourceIDs) {
		t.Errorf("form mang %q, muốn %q", got, a.SourceIDs)
	}
	f.triage.err = alert.ErrNewSources
	w := serve(f.h, request(t, http.MethodPost, "/alerts/"+f.id+"/close",
		url.Values{"verdict": {"benign"}, "note": {"chữ đã gõ"}, "sources": {"bastion"}}, signedIn))
	doc, err := html.Parse(strings.NewReader(w.Body.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.triage.calls) != 1 || !slices.Equal(f.triage.calls[0].seen, []string{"bastion"}) {
		t.Errorf("Triage nhận %+v", f.triage.calls)
	}
	areas := elements(doc, "textarea")
	if w.Code != http.StatusConflict || !strings.Contains(mainText(doc), "Cảnh báo vừa thêm nguồn") ||
		len(areas) != 1 || areas[0].FirstChild == nil || areas[0].FirstChild.Data != "chữ đã gõ" {
		t.Errorf("= %d: %s", w.Code, mainText(doc))
	}
	if got := sent(doc); !slices.Equal(got, a.SourceIDs) {
		t.Errorf("trang sau 409 mang %q, muốn %q", got, a.SourceIDs)
	}
}

// TestWeb_AlertActionFailures: kho hỏng khi đổi là 503 nói đúng điều đã biết.
func TestWeb_AlertActionFailures(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		err  error
		want string
	}{
		"không biết đã ghi chưa": {pgdb.ErrCommitUnknown, "Không biết thao tác đã xong chưa"},
		"kho chết":               {errors.New("connection refused"), "không tới được kho"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newDetail(t, bruteForce(), analyst())
			f.triage.err = tt.err
			for _, action := range []string{"ack", "close"} {
				w := serve(f.h, request(t, http.MethodPost, "/alerts/"+f.id+"/"+action, url.Values{"verdict": {"benign"}}, signedIn))
				if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), tt.want) ||
					w.Header().Get("Retry-After") == "" || len(w.Result().Cookies()) != 0 {
					t.Errorf("%s = %d %s", action, w.Code, w.Body)
				}
			}
		})
	}
}

// evilAlert trả một cảnh báo đã đóng mà mọi chữ do người ngoài đặt được đều là value.
func evilAlert(value string) alert.Alert {
	a := closedAs(bruteForce(), alert.Benign, value)
	// Câu của luật là một cụm từ trong ngoặc kép: vẫn là chữ độc trên trang, mà vẫn biên dịch được, nên nút "Xem sự kiện"
	// có ở cả trang độc lẫn trang lành và hình hai trang so được với nhau.
	a.RuleName, a.RuleQuery = value, `"`+strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value)+`"`
	a.Entity[0].Name, a.Entity[0].Value = "user.name", value
	a.SourceIDs = []string{value}
	return a
}

// TestWeb_EvilStrings_Detail_T04: chuỗi độc trên trang một cảnh báo, kể cả ghi chú do người trực gõ và ghi chú vừa gõ
// mà không được ghi, chỉ hiện thành chữ.
func TestWeb_EvilStrings_Detail_T04(t *testing.T) {
	t.Parallel()
	for i, value := range evil {
		dirty, clean := newDetail(t, evilAlert(value), analyst()), newDetail(t, evilAlert(benign(value)), analyst())
		dirty.history.actor, clean.history.actor = value, "lanh"
		code, doc, body := page(t, dirty.h, "/alerts/"+dirty.id)
		if code != http.StatusOK {
			t.Fatalf("chuỗi %d: %d %s", i, code, body)
		}
		_, plain, _ := page(t, clean.h, "/alerts/"+clean.id)
		wantInert(t, doc, plain, body)

		// Đường 409: trang hiện cả ghi chú vừa gõ.
		post := func(f detailFixture, note string) (*html.Node, string) {
			f.triage.err = alert.ErrClosed
			w := serve(f.h, request(t, http.MethodPost, "/alerts/"+f.id+"/close",
				url.Values{"verdict": {"true_positive"}, "note": {note}}, signedIn))
			doc, err := html.Parse(strings.NewReader(w.Body.String()))
			if err != nil || w.Code != http.StatusConflict && w.Code != http.StatusBadRequest {
				t.Fatalf("chuỗi %d: %d %v", i, w.Code, err)
			}
			return doc, w.Body.String()
		}
		if strings.ContainsRune(value, 0) {
			continue // ghi chú có NUL bị từ chối trước khi tới kho
		}
		doc, body = post(dirty, value)
		plain, _ = post(clean, "lanh")
		wantInert(t, doc, plain, body)
	}
}

// TestReason_ShowsOffset: danh sách, mảnh tự hỏi lại và trang một cảnh báo in mọi giờ theo múi giờ của bản cài, giờ
// nào cũng kèm độ lệch, kể cả trong câu "vì sao" và hai mốc để chép.
func TestReason_ShowsOffset(t *testing.T) {
	t.Parallel()
	a := closedAs(bruteForce(), alert.Benign, "")
	a.AcknowledgedAt = a.CreatedAt.Add(time.Minute)
	clock := regexp.MustCompile(`\d\d/\d\d \d\d:\d\d( [+-]\d\d:\d\d)?`)
	stamp := regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(Z|[+-]\d\d:\d\d)?`)

	for zone, offset := range map[string]string{"Asia/Ho_Chi_Minh": "+07:00", "": "+00:00"} {
		who := analyst()
		who.TimeZone = zone
		f := newDetail(t, a, who)
		for _, path := range []string{"/alerts?status=closed", "/alerts/rows?status=closed", "/alerts/" + a.ID} {
			w := serve(f.h, request(t, http.MethodGet, path, nil, signedIn))
			doc, err := html.Parse(strings.NewReader(w.Body.String()))
			if err != nil || w.Code != http.StatusOK {
				t.Fatalf("%s: %d %v", path, w.Code, err)
			}
			shown := text(doc)
			times := clock.FindAllString(shown, -1)
			if len(times) == 0 {
				t.Fatalf("%s: không thấy giờ nào trong %s", path, shown)
			}
			for _, got := range append(times, stamp.FindAllString(shown, -1)...) {
				if !strings.HasSuffix(got, offset) {
					t.Errorf("%s, múi %q: giờ %q, muốn độ lệch %s", path, zone, got, offset)
				}
			}
		}
	}

	who := analyst()
	who.TimeZone = "Asia/Ho_Chi_Minh"
	_, doc, _ := page(t, newDetail(t, a, who).h, "/alerts/"+a.ID)
	for _, part := range []string{"từ 28/12 16:01 +07:00", "2026-12-28T16:00:00+07:00", "2026-12-28T16:05:00+07:00"} {
		if !strings.Contains(mainText(doc), part) {
			t.Errorf("trang thiếu %q: %s", part, mainText(doc))
		}
	}
}

// TestWeb_BackmatchLabel: cảnh báo phát hiện muộn mang nhãn ở danh sách và chi tiết, và chi tiết nói câu "Xem sự kiện"
// dùng danh sách hiện tại (ADR-0062). Cảnh báo thường không có chữ nào trong đó.
func TestWeb_BackmatchLabel(t *testing.T) {
	t.Parallel()
	for name, kind := range map[string]alert.RunKind{"phát hiện muộn": alert.RunBackmatch, "thường": alert.RunLive} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := bruteForce()
			a.RunKind = kind
			late := kind == alert.RunBackmatch
			h := newDetail(t, a, analyst()).h
			for _, path := range []string{"/alerts/" + a.ID, "/alerts"} {
				code, doc, body := page(t, h, path)
				if code != http.StatusOK {
					t.Fatalf("%s = %d %s", path, code, body)
				}
				if shown := mainText(doc); strings.Contains(shown, "phát hiện muộn") != late {
					t.Errorf("%s: nhãn hiện = %v, muốn %v: %s", path, !late, late, shown)
				}
			}
			_, doc, _ := page(t, h, "/alerts/"+a.ID)
			if strings.Contains(mainText(doc), "danh sách hiện tại") != late {
				t.Errorf("lời ghi về danh sách hiện = %v, muốn %v", !late, late)
			}
		})
	}
}
