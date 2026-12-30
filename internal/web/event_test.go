package web_test

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/net/html"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
	"github.com/duongbui234/siem-go/internal/web"
)

// Seam: api.Handler → web.Site → web.Alerts và web.Searches giả. Quyền theo nguồn và kho thật có bài ở gói search và
// storage; đường trình duyệt thật ở gói e2e.

// eventsHandler dựng cổng có trang trên kho cảnh báo giả store và dịch vụ câu tìm giả f, với phiên "token-cu" của who.
func eventsHandler(t *testing.T, store *fakeAlerts, f *fakeSearches, who auth.Principal) *api.Handler {
	t.Helper()
	sessions := &fakeAuth{sessions: map[logging.Secret]auth.Principal{"token-cu": who}}
	site, err := web.New(web.Config{
		Dashboards: &fakeDashboards{}, Coverage: noCoverage(),
		Sources: noSources(), Parsers: noParsers(), Health: noHealth(), People: noPeople(), Channels: noChannels(), Feeds: noFeeds(), Chain: noChain{},
		Rules:      api.NewRuleDesk(&fakeRules{}, nil, noDenials{}),
		Exceptions: noExceptions(),
		Auth:       sessions, Alerts: store, Triage: &fakeTriage{}, History: &fakeHistory{}, Searches: f,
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

// Nút "Xem sự kiện" chỉ gửi mã cảnh báo; máy chủ dựng câu từ cảnh báo đọc lại, đúng bộ lọc của luật, đúng thực thể,
// đúng cửa sổ theo múi của người xem.
func TestWeb_AlertEvents(t *testing.T) {
	t.Parallel()
	const window = "earliest=2026-12-28T16:00:00+07:00 latest=2026-12-28T16:05:00+07:00 "
	long := strings.Repeat("a", 1024)
	for _, tt := range []struct {
		name  string
		edit  func(*alert.Alert)
		query string
		notes []string // mỗi mẩu phải có trên trang cảnh báo; rỗng: không có ghi chú nào
	}{
		{
			name:  "địa chỉ IP",
			edit:  func(*alert.Alert) {},
			query: window + "class_uid=3002 src_endpoint.ip=45.9.1.2",
		},
		{
			name: "tên người dùng: phép bằng không phân biệt hoa thường",
			edit: func(a *alert.Alert) {
				a.RuleQuery = "status_id=2 | stats count() by user.name"
				a.Entity = []ids.EntityField{{Name: "user.name", Value: "root"}}
			},
			query: window + "status_id=2 user.name=root",
			notes: []string{"không phân biệt hoa thường"},
		},
		{
			name: "tên trông như số: phép bằng so theo số",
			edit: func(a *alert.Alert) {
				a.RuleQuery = "status_id=2 | stats count() by user.name"
				a.Entity = []ids.EntityField{{Name: "user.name", Value: "007"}}
			},
			query: window + "status_id=2 user.name=007",
			notes: []string{"câu tìm so theo số"},
		},
		{
			name: "giá trị bị cắt thì so phần đầu",
			edit: func(a *alert.Alert) {
				a.RuleQuery = "* | stats count() by user.name"
				a.Entity, a.EntityTruncated = []ids.EntityField{{Name: "user.name", Value: long}}, true
			},
			query: window + "user.name STARTSWITH " + long,
			notes: []string{"đã bị cắt"},
		},
		{
			name: "chỉ thực thể dài mới là thực thể bị cắt",
			edit: func(a *alert.Alert) {
				a.RuleQuery = "* | stats count() by user.name, device.hostname"
				a.Entity = []ids.EntityField{{Name: "user.name", Value: "ad"}, {Name: "device.hostname", Value: long}}
				a.EntityTruncated = true
			},
			query: window + "user.name=ad device.hostname STARTSWITH " + long,
			notes: []string{"device.hostname đã bị cắt"},
		},
		{
			name: "byte hỏng thì bỏ điều kiện đó",
			edit: func(a *alert.Alert) {
				a.RuleQuery = "status_id=2 | stats count() by user.name, src_endpoint.ip"
				a.Entity = []ids.EntityField{{Name: "user.name", Value: "ro\uFFFDt"}, {Name: "src_endpoint.ip", Value: "45.9.1.2"}}
			},
			query: window + "status_id=2 src_endpoint.ip=45.9.1.2",
			notes: []string{"user.name có byte không đọc được"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a := bruteForce()
			tt.edit(&a)
			f := &fakeSearches{}
			h := eventsHandler(t, &fakeAlerts{rows: []alert.Alert{a}}, f, vnAnalyst())

			_, doc, body := page(t, h, "/alerts/"+a.ID)
			if !slices.Contains(forms(doc), "/search") {
				t.Fatalf("không có nút xem sự kiện: %s", body)
			}
			if got := attr(byName(t, doc, "input", "name", "alert"), "value"); got != a.ID {
				t.Errorf("form gửi %q", got)
			}
			shown := mainText(doc)
			for _, note := range tt.notes {
				if !strings.Contains(shown, note) {
					t.Errorf("thiếu ghi chú %q: %s", note, shown)
				}
			}
			if len(tt.notes) == 0 && strings.Contains(shown, "ra nhiều hơn") {
				t.Errorf("ghi chú thừa: %s", shown)
			}

			w := serve(h, request(t, http.MethodPost, "/search", url.Values{"alert": {a.ID}}, signedIn))
			if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/search/"+jobID.String() {
				t.Fatalf("= %d %q %s", w.Code, w.Header().Get("Location"), w.Body)
			}
			// Câu nào cũng loại tín hiệu ra: luật không đọc chúng (query.Narrow).
			if want := (search.Request{Query: tt.query + " source_id!=findings source_id!=audit"}); len(f.created) != 1 || f.created[0] != want {
				t.Errorf("Create(%+v)\nmuốn %+v", f.created, want)
			}
		})
	}
}

// TestAlert_NarrowCoversMergedWindows: cảnh báo đã nhập thêm cửa sổ (cả sớm hơn lẫn muộn hơn) thì câu "Xem sự kiện" lấy
// từ sự kiện đầu tới hết giây của sự kiện cuối, không chỉ cửa sổ tạo ra nó.
func TestAlert_NarrowCoversMergedWindows(t *testing.T) {
	t.Parallel()
	a := bruteForce() // cửa sổ 09:00–09:05 UTC
	a.MergedWindows = 2
	a.FirstEventTime = time.Date(2026, 12, 28, 8, 58, 30, 500e6, time.UTC)
	a.LastEventTime = time.Date(2026, 12, 28, 9, 41, 7, 200e6, time.UTC)
	f := &fakeSearches{}
	h := eventsHandler(t, &fakeAlerts{rows: []alert.Alert{a}}, f, vnAnalyst())
	w := serve(h, request(t, http.MethodPost, "/search", url.Values{"alert": {a.ID}}, signedIn))
	const want = "earliest=2026-12-28T15:58:30+07:00 latest=2026-12-28T16:41:08+07:00 class_uid=3002 src_endpoint.ip=45.9.1.2 source_id!=findings source_id!=audit"
	if w.Code != http.StatusSeeOther || len(f.created) != 1 || f.created[0] != (search.Request{Query: want}) {
		t.Errorf("= %d, Create(%+v)\nmuốn %s", w.Code, f.created, want)
	}
}

// Không dựng được câu, hay không được xem cảnh báo, thì không đặt câu nào.
func TestWeb_AlertEvents_Refused(t *testing.T) {
	t.Parallel()
	old := bruteForce()
	old.RuleQuery = "field.gone=1 | stats count() by src_endpoint.ip"
	for name, tt := range map[string]struct {
		alert alert.Alert
		who   auth.Principal
		id    string
		full  bool
		code  int
		want  string
	}{
		"luật không còn biên dịch được": {alert: old, who: analyst(), id: old.ID, code: http.StatusConflict, want: "Không dựng được câu tìm"},
		"ngoài phạm vi nguồn": {
			alert: bruteForce(), who: principal("truc-1", auth.RoleAnalyst, "bastion"), id: old.ID,
			code: http.StatusNotFound, want: "Không có cảnh báo này",
		},
		"mã sai dạng":  {alert: bruteForce(), who: analyst(), id: "1 OR 1", code: http.StatusNotFound, want: "Không có cảnh báo này"},
		"hàng chờ đầy": {alert: bruteForce(), who: analyst(), id: old.ID, full: true, code: http.StatusTooManyRequests, want: "quá nhiều câu đang chờ"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := &fakeSearches{}
			if tt.full {
				f.err = search.ErrQueueFull
			}
			h := eventsHandler(t, &fakeAlerts{rows: []alert.Alert{tt.alert}}, f, tt.who)
			w := serve(h, request(t, http.MethodPost, "/search", url.Values{"alert": {tt.id}}, signedIn))
			if w.Code != tt.code || !strings.Contains(w.Body.String(), tt.want) {
				t.Errorf("= %d %s", w.Code, w.Body)
			}
			if !tt.full && len(f.created) != 0 {
				t.Errorf("đã đặt câu %+v", f.created)
			}
		})
	}
	t.Run("trang nói vì sao không có nút", func(t *testing.T) {
		t.Parallel()
		_, doc, body := page(t, eventsHandler(t, &fakeAlerts{rows: []alert.Alert{old}}, &fakeSearches{}, analyst()), "/alerts/"+old.ID)
		if slices.Contains(forms(doc), "/search") || !strings.Contains(mainText(doc), "Không dựng được câu tìm") {
			t.Errorf("trang: %s", body)
		}
	})
}

// eventID và eventAt là mã và giờ của sự kiện trong các bài.
const (
	eventID = "0123456789abcdef0123456789abcdef"
	eventAt = "2026-12-28T02:00:00.123Z"
)

// eventPath là địa chỉ trang của sự kiện đó.
const eventPath = "/events/" + eventID + "?time=" + eventAt

// record dựng sự kiện của các bài, rồi cho edit sửa các trường.
func record(edit func(v *[query.NumFields]string)) query.Record {
	at := time.Date(2026, 12, 28, 2, 0, 0, 123_000_000, time.UTC)
	rec := query.Record{
		Row: query.Row{Time: at}, ReceivedAt: at.Add(time.Second), IngestedAt: at.Add(2 * time.Second),
		Others: []query.Column{{Name: "source_auth", Value: "token"}, {Name: "http_url", Value: ""}},
	}
	v := &rec.Row.Values
	v[query.FieldEventID], v[query.FieldSourceID], v[query.FieldUserName] = eventID, "bastion", "root"
	v[query.FieldSrcIP], v[query.FieldClassUID] = "45.9.1.2", "3002"
	v[query.FieldRawData] = "Failed password for root from 45.9.1.2"
	v[query.FieldDNSQuery], v[query.FieldUnmapped] = "evil.example", `{"port_name":"ssh","tags":["a b","c"],"o":{"k":1}}`
	edit(v)
	return rec
}

// Trang sự kiện có mọi trường đã chuẩn hoá cạnh log gốc và unmapped; mỗi giá trị tìm được là một liên kết điền sẵn
// câu lọc, giá trị không tìm được thì chỉ là chữ.
func TestWeb_EventPage(t *testing.T) {
	t.Parallel()
	f := &fakeSearches{events: map[string]query.Record{eventID: record(func(*[query.NumFields]string) {})}}
	h := eventsHandler(t, &fakeAlerts{}, f, vnAnalyst())

	code, doc, body := page(t, h, eventPath)
	if code != http.StatusOK {
		t.Fatalf("= %d %s", code, body)
	}
	shown := mainText(doc)
	for _, part := range []string{
		"28/12/2026 09:00:00.123 +07:00", "Failed password for root from 45.9.1.2", "user.name", "root", "evil.example",
		"port_name", "ssh", "a b", `{"k":1}`, "source_auth", "token", "received_at", "28/12/2026 09:00:01.123 +07:00",
	} {
		if !strings.Contains(shown, part) {
			t.Errorf("thiếu %q trong %s", part, shown)
		}
	}
	if strings.Contains(shown, "http_url") {
		t.Errorf("cột rỗng vẫn hiện: %s", shown)
	}
	var queries []string
	for _, href := range hrefs(doc) {
		if rest, ok := strings.CutPrefix(href, "/search?q="); ok {
			q, err := url.QueryUnescape(rest)
			if err != nil {
				t.Fatal(err)
			}
			queries = append(queries, q)
		}
	}
	for _, want := range []string{
		"user.name=root", "src_endpoint.ip=45.9.1.2", "class_uid=3002", "source_id=bastion", "event_id=" + eventID,
		"unmapped.port_name=ssh", `unmapped.tags="a b"`, "unmapped.tags=c",
		`raw_data="Failed password for root from 45.9.1.2"`, "query.hostname=evil.example",
	} {
		if !slices.Contains(queries, want) {
			t.Errorf("thiếu liên kết lọc %q trong %q", want, queries)
		}
	}
	for _, q := range queries {
		if strings.Contains(q, "unmapped.o") {
			t.Errorf("liên kết cho thứ không tìm được: %q", q)
		}
	}
	if want := []time.Time{time.Date(2026, 12, 28, 2, 0, 0, 123_000_000, time.UTC)}; !slices.EqualFunc(f.eventTimes, want, time.Time.Equal) {
		t.Errorf("hỏi kho với giờ %v", f.eventTimes)
	}
}

// Thiếu giờ là 400 (kho không được quét mọi ngày); sai dạng mã, không có hay ngoài phạm vi là 404; kho chết là 503.
func TestWeb_EventPage_Refused(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		target string
		err    error
		code   int
		asked  bool
	}{
		"không có giờ":  {target: "/events/" + eventID, code: http.StatusBadRequest},
		"giờ sai":       {target: "/events/" + eventID + "?time=hôm+qua", code: http.StatusBadRequest},
		"mã sai dạng":   {target: "/events/abc?time=" + eventAt, code: http.StatusNotFound},
		"mã viết hoa":   {target: "/events/" + strings.ToUpper(eventID) + "?time=" + eventAt, code: http.StatusNotFound},
		"không có":      {target: eventPath, code: http.StatusNotFound, asked: true},
		"kho không đáp": {target: eventPath, err: errors.New("mất kết nối"), code: http.StatusServiceUnavailable, asked: true},
		"ngoài phạm vi": {target: eventPath, err: search.ErrNoEvent, code: http.StatusNotFound, asked: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := &fakeSearches{eventErr: tt.err}
			code, _, body := page(t, eventsHandler(t, &fakeAlerts{}, f, analyst()), tt.target)
			if code != tt.code {
				t.Errorf("= %d, muốn %d: %s", code, tt.code, body)
			}
			if asked := len(f.eventTimes) == 1; asked != tt.asked {
				t.Errorf("đã hỏi kho = %v", asked)
			}
		})
	}
}

// Log gốc và mọi trường do người gửi log đặt: thẻ script thành chữ, ký tự đảo chiều, ESC và byte hỏng hiện thành dấu
// thấy được, dòng 64 KiB không làm hỏng trang, và giá trị bẩn không có liên kết lọc.
func TestWeb_EvilStrings_T04_Event(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("A", 64<<10)
	for name, tt := range map[string]struct {
		value  string
		shown  []string
		linked bool
	}{
		"thẻ script": {value: `<script>alert(1)</script>"><img src=x>`, shown: []string{`<script>alert(1)</script>"><img src=x>`}, linked: true},
		"đảo chiều":  {value: "nvmd\u202Etxt.exe", shown: []string{"nvmd⟨U+202E⟩txt.exe"}},
		"ESC":        {value: "\x1b[2Jxoá", shown: []string{"⟨U+001B⟩[2Jxoá"}},
		"byte hỏng":  {value: "ro\xff\x07t\xc0", shown: []string{`ro⟨\xFF⟩⟨U+0007⟩t⟨\xC0⟩`}},
		"NUL":        {value: "a\x00b", shown: []string{"a⟨U+0000⟩b"}},
		"64 KiB":     {value: long, shown: []string{long}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := &fakeSearches{events: map[string]query.Record{eventID: record(func(v *[query.NumFields]string) {
				v[query.FieldRawData], v[query.FieldUserName], v[query.FieldDNSQuery] = tt.value, tt.value, tt.value
				v[query.FieldUnmapped] = ""
			})}}
			w := serve(eventsHandler(t, &fakeAlerts{}, f, analyst()), request(t, http.MethodGet, eventPath, nil, signedIn))
			if w.Code != http.StatusOK {
				t.Fatalf("= %d %s", w.Code, w.Body)
			}
			body := w.Body.String()
			for _, bad := range []string{"<script>alert", "<img", "\u202E", "\x1b", "\x00"} {
				if strings.Contains(body, bad) {
					t.Errorf("trang còn %q", bad)
				}
			}
			doc, err := html.Parse(strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			raw := inner(elements(doc, "pre")[0])
			for _, want := range tt.shown {
				if raw != want {
					t.Errorf("log gốc hiện %.200q, muốn %.200q", raw, want)
				}
			}
			links := 0
			for _, href := range hrefs(doc) {
				if strings.HasPrefix(href, "/search?q=user.name") || strings.HasPrefix(href, "/search?q=raw_data") {
					links++
				}
			}
			if tt.linked != (links > 0) {
				t.Errorf("số liên kết lọc = %d", links)
			}
			if len(body) > 512<<10 {
				t.Errorf("trang dài %d byte", len(body))
			}
		})
	}
	t.Run("khoá unmapped độc", func(t *testing.T) {
		t.Parallel()
		f := &fakeSearches{events: map[string]query.Record{eventID: record(func(v *[query.NumFields]string) {
			v[query.FieldUnmapped] = `{"a OR user.name":"x","<b>":"y","k\u202e":"z"}`
		})}}
		_, doc, body := page(t, eventsHandler(t, &fakeAlerts{}, f, analyst()), eventPath)
		if strings.Contains(body, "<b>") || strings.Contains(body, "\u202e") {
			t.Errorf("khoá ra nguyên văn: %s", body)
		}
		for _, href := range hrefs(doc) {
			if strings.Contains(href, "unmapped") {
				t.Errorf("khoá không viết được trong câu vẫn có liên kết: %s", href)
			}
		}
	})
	t.Run("unmapped không phải đối tượng", func(t *testing.T) {
		t.Parallel()
		f := &fakeSearches{events: map[string]query.Record{eventID: record(func(v *[query.NumFields]string) {
			v[query.FieldUnmapped] = "{hỏng"
		})}}
		code, doc, _ := page(t, eventsHandler(t, &fakeAlerts{}, f, analyst()), eventPath)
		if code != http.StatusOK || !strings.Contains(mainText(doc), "{hỏng") {
			t.Errorf("= %d %s", code, mainText(doc))
		}
	})
}

// Ô giờ của bảng kết quả dẫn tới trang sự kiện, mang đúng chuỗi giờ đã cất; bảng không có mã sự kiện thì không.
func TestWeb_ResultRowsLinkToEvents(t *testing.T) {
	t.Parallel()
	link := []string{"/events/" + eventID + "?time=2026-12-28T02%3A00%3A00.123Z"}
	columns, row := []string{"time", "event_id"}, []string{eventAt, eventID}
	for name, tt := range map[string]struct {
		query        string
		columns, row []string
		want         []string
	}{
		"danh sách": {"*", columns, row, link},
		"mã lạ":     {"*", columns, []string{eventAt, "../../alerts"}, nil},
		"giờ lạ":    {"*", columns, []string{"hôm qua", eventID}, nil},
		"không mã":  {"*", []string{"time", "count"}, []string{eventAt, "3"}, nil},
		// Giờ đã bin là đầu ô, không phải giờ của sự kiện: liên kết sẽ đọc nhầm giờ. Sau stats thì dòng không phải sự kiện.
		"giờ đã bin":     {"* | bin span=1d time", columns, row, nil},
		"bảng sau stats": {"* | bin span=1h time | stats count by time, event_id", columns, row, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := withJob(job(search.Done, tt.query))
			f.pages = map[int]search.Page{0: {Columns: tt.columns, Rows: [][]string{tt.row}, Path: query.PathGo}}
			code, doc, body := page(t, eventsHandler(t, &fakeAlerts{}, f, analyst()), "/search/"+jobID.String())
			if code != http.StatusOK {
				t.Fatalf("= %d %s", code, body)
			}
			var got []string
			for _, tbody := range elements(doc, "tbody") {
				for _, a := range elements(tbody, "a") {
					got = append(got, attr(a, "href"))
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("liên kết = %q, muốn %q", got, tt.want)
			}
		})
	}
}
