package web_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/web"
)

// hostileText là chữ độc mà một dòng log hay một tệp parser có thể mang.
const hostileText = `<script>alert(1)</script></textarea><img src=x onerror=alert(2)>`

// fakeParsers là kho parser giả: một parser đi kèm và một của người vận hành.
type fakeParsers struct {
	tried []string // "múi giờ|dòng" của mỗi lần thử
	saved []string // "add|…" hay "update <tên>|…"
}

// gates trả sáu cổng, cổng thứ failed hỏng (0 là không cổng nào).
func gates(failed int) []api.ParserGate {
	out := make([]api.ParserGate, 6)
	for i := range out {
		out[i] = api.ParserGate{Number: i + 1, Title: "cổng thử"}
		if i+1 == failed {
			out[i].Problems, out[i].More = []string{"sample 1: " + hostileText}, 2
		}
	}
	return out
}

// Parsers cài api.ParserStore.
func (f *fakeParsers) Parsers(context.Context) ([]api.ParserInfo, error) {
	return []api.ParserInfo{
		{Name: "sshd", Version: "1.1.0", Shipped: true, Gates: gates(0)},
		{Name: "web-app", Version: "0.2.0", Revision: 2, UpdatedAt: time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC), Gates: gates(5)},
	}, nil
}

// Parser cài api.ParserStore.
func (f *fakeParsers) Parser(_ context.Context, name string) (api.ParserDetail, error) {
	list, _ := f.Parsers(context.Background())
	for _, p := range list {
		if p.Name == name {
			return api.ParserDetail{ParserInfo: p, Source: "id: " + name + "\n# " + hostileText, Samples: `{"line":"` + hostileText + `"}`}, nil
		}
	}
	return api.ParserDetail{}, api.ErrNoParser
}

// Try cài api.ParserStore: một dòng ra sự kiện mang chữ của dòng, một dòng bị bỏ.
func (f *fakeParsers) Try(_ context.Context, _, _ []byte, location *time.Location, lines [][]byte) (api.ParserTrial, error) {
	out := api.ParserTrial{Name: "moi", Gates: gates(3)}
	for i, line := range lines {
		f.tried = append(f.tried, location.String()+"|"+string(line))
		r := api.TrialResult{Line: string(line), Event: `{"user": {"name": "` + string(line) + `"}}`}
		if i == 1 {
			r = api.TrialResult{Line: string(line), Skipped: api.TrialDropped}
		}
		if string(line) == splitLine {
			// Một dòng được tách thành 25 sự kiện; cổng chỉ đưa lên mục đầu và mục thứ 20.
			out.Lines = append(out.Lines, api.TrialResult{Line: string(line), Part: 1, Parts: 25, Event: "{}"},
				api.TrialResult{Line: string(line), Part: 20, Parts: 25, Event: "{}"})
			continue
		}
		out.Lines = append(out.Lines, r)
	}
	return out, nil
}

// splitLine là dòng thử mà cổng giả trả lời như một dòng được tách.
const splitLine = "dong duoc tach"

// Add cài api.ParserStore: tệp có chữ "bad" bị cổng từ chối.
func (f *fakeParsers) Add(_ context.Context, _ api.Caller, source, samples []byte) (api.ParserInfo, error) {
	if bytes.Contains(source, []byte("bad")) {
		return api.ParserInfo{}, &api.ParserError{Msg: "1 of 6 gates failed"}
	}
	f.saved = append(f.saved, "add|"+string(source)+"|"+string(samples))
	return api.ParserInfo{Name: "moi"}, nil
}

// Update cài api.ParserStore.
func (f *fakeParsers) Update(_ context.Context, _ api.Caller, name string, source, _ []byte) (api.ParserInfo, error) {
	f.saved = append(f.saved, "update "+name+"|"+string(source))
	return api.ParserInfo{Name: name}, nil
}

// noParsers là bàn làm việc parser cho những bài không nói về parser.
func noParsers() *api.ParserDesk { return api.NewParserDesk(&fakeParsers{}, noDenials{}) }

// newParsers dựng cổng có trang cho who trên store.
func newParsers(t *testing.T, who auth.Principal, store *fakeParsers) (*api.Handler, *fakeDenials) {
	t.Helper()
	denials := &fakeDenials{}
	log := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	site, err := web.New(web.Config{
		Dashboards: &fakeDashboards{}, Coverage: noCoverage(),
		Auth:   &fakeAuth{sessions: map[logging.Secret]auth.Principal{"token-cu": who}},
		Alerts: &fakeAlerts{}, Triage: &fakeTriage{}, History: &fakeHistory{}, Searches: &fakeSearches{},
		Rules: api.NewRuleDesk(&fakeRules{}, nil, denials), Exceptions: noExceptions(), Sources: noSources(),
		Parsers: api.NewParserDesk(store, denials), Health: noHealth(), People: noPeople(), Channels: noChannels(), Feeds: noFeeds(), Chain: noChain{},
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

// TestWeb_Parsers_ListAndPage_T04: danh sách nói đúng parser nào của ai và đạt mấy cổng; chữ độc trong tệp, mẫu và lời của
// cổng chỉ hiện dạng chữ.
func TestWeb_Parsers_ListAndPage_T04(t *testing.T) {
	t.Parallel()
	h, _ := newParsers(t, admin(), &fakeParsers{})
	got := [][]string{cells(t, "/parsers", h, "/parsers/sshd"), cells(t, "/parsers", h, "/parsers/web-app")}
	want := [][]string{
		{"sshd", "1.1.0", "đi kèm", "", "6/6"},
		{"web-app", "0.2.0", "bản 2", "2026-12-30 03:00:00 UTC", "5/6"},
	}
	// Giờ hiện theo múi của người xem; chỉ so các cột không phụ thuộc nó.
	got[1][3], want[1][3] = "", ""
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("danh sách (-muốn +có):\n%s", diff)
	}
	for _, path := range []string{"/parsers/web-app", "/parsers/sshd"} {
		code, _, body := page(t, h, path)
		if code != http.StatusOK || strings.Contains(body, "<script>alert") || strings.Contains(body, "<img src=x") ||
			!strings.Contains(body, "&lt;script&gt;") {
			t.Errorf("%s = %d, chữ độc không được thoát:\n%s", path, code, body)
		}
	}
	// Parser đi kèm chỉ lưu được thành parser khác; parser của người vận hành lưu bản mới vào chính nó.
	_, _, shippedPage := page(t, h, "/parsers/sshd")
	_, _, userPage := page(t, h, "/parsers/web-app")
	if !strings.Contains(shippedPage, `formaction="/parsers"`) || !strings.Contains(userPage, `formaction="/parsers/web-app"`) {
		t.Error("nút lưu trỏ sai đường")
	}
	if code, _, _ := page(t, h, "/parsers/khong-co"); code != http.StatusNotFound {
		t.Errorf("parser không có = %d", code)
	}
}

// TestWeb_Parsers_Try: thử dòng log trên trang, kết quả hiện ngay, chữ đã gõ còn nguyên trong ô, không gì được lưu.
func TestWeb_Parsers_Try(t *testing.T) {
	t.Parallel()
	store := &fakeParsers{}
	h, _ := newParsers(t, admin(), store)
	source := "id: moi\n⚠️ <x>"
	code, _, _, body := post(t, h, "/parser-try", url.Values{
		"source": {source}, "lines": {hostileText + "\r\n\r\nbo dong nay"}, "timezone": {"Asia/Ho_Chi_Minh"},
	})
	if code != http.StatusOK {
		t.Fatalf("thử = %d %s", code, body)
	}
	if want := []string{"Asia/Ho_Chi_Minh|" + hostileText, "Asia/Ho_Chi_Minh|bo dong nay"}; !slices.Equal(store.tried, want) || len(store.saved) != 0 {
		t.Errorf("đã thử %q, đã lưu %q", store.tried, store.saved)
	}
	for _, want := range []string{"Cổng 3 <strong>hỏng</strong>", "và 2 lỗi nữa", "Bước <code>drop</code>", "id: moi\n⚠️ &lt;x&gt;"} {
		if !strings.Contains(body, want) {
			t.Errorf("trang thử thiếu %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "<script>alert") || strings.Contains(body, "<img src=x") {
		t.Errorf("chữ độc không được thoát:\n%s", body)
	}
}

// TestWeb_Parsers_Save: thêm thì chuyển tới trang của parser, bị cổng từ chối thì ở lại form với chữ đã gõ, lưu bản mới đi
// đúng tên trên đường. Người không có quyền ghi nguồn không mở được trang nào.
func TestWeb_Parsers_Save(t *testing.T) {
	t.Parallel()
	store := &fakeParsers{}
	h, _ := newParsers(t, admin(), store)
	code, location, _, _ := post(t, h, "/parsers", url.Values{"source": {"id: moi\r\nx: 1"}, "samples": {"{}\r\n"}})
	if code != http.StatusSeeOther || location != "/parsers/moi?saved=1" {
		t.Errorf("thêm = %d %q", code, location)
	}
	code, _, _, body := post(t, h, "/parsers", url.Values{"source": {"bad: file"}})
	if code != http.StatusBadRequest || !strings.Contains(body, "Chưa lưu: 1 of 6 gates failed") || !strings.Contains(body, "bad: file") {
		t.Errorf("bị từ chối = %d:\n%s", code, body)
	}
	if code, location, _, _ = post(t, h, "/parsers/web-app", url.Values{"source": {"id: web-app"}}); code != http.StatusSeeOther ||
		location != "/parsers/web-app?saved=1" {
		t.Errorf("lưu bản mới = %d %q", code, location)
	}
	if want := []string{"add|id: moi\nx: 1|{}\n", "update web-app|id: web-app"}; !slices.Equal(store.saved, want) {
		t.Errorf("kho nhận %q, muốn %q", store.saved, want)
	}

	viewer, denials := newParsers(t, analyst(), store)
	for _, path := range []string{"/parsers", "/parsers/sshd", "/new-parser"} {
		if code, _, _ := page(t, viewer, path); code != http.StatusForbidden {
			t.Errorf("analyst mở %s = %d", path, code)
		}
	}
	if code, _, _, _ := post(t, viewer, "/parser-try", url.Values{"source": {"id: a"}}); code != http.StatusForbidden || len(store.tried) != 0 {
		t.Errorf("analyst thử = %d", code)
	}
	if len(denials.lines) == 0 {
		t.Error("không có dòng kiểm toán bị từ chối")
	}
}

// TestWeb_Parsers_TrySplit_T39: trang thử đánh số sự kiện của một dòng được tách, chỉ in dòng một lần và nói khi còn sự
// kiện không hiện.
func TestWeb_Parsers_TrySplit_T39(t *testing.T) {
	t.Parallel()
	h, _ := newParsers(t, admin(), &fakeParsers{})
	code, _, _, body := post(t, h, "/parser-try", url.Values{"source": {"id: moi"}, "lines": {splitLine}})
	if code != http.StatusOK {
		t.Fatalf("thử = %d %s", code, body)
	}
	for _, want := range []string{"Sự kiện 1 trên 25", "Sự kiện 20 trên 25", "Trang chỉ hiện 20 sự kiện đầu"} {
		if !strings.Contains(body, want) {
			t.Errorf("trang thử thiếu %q:\n%s", want, body)
		}
	}
	if got := strings.Count(body, `<pre class="copy">`+splitLine); got != 1 {
		t.Errorf("dòng thử in %d lần, muốn 1", got)
	}
}
