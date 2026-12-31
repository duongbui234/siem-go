package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
)

// Seam: ba đường REST của câu tìm qua api.Handler, trên một gói search giả (LLD 08 mục 3.2).

// searchID là mã câu tìm của các bài này.
var searchID = uuid.MustParse("0199b1c2-0000-7000-8000-000000000001")

// fakeSearches trả đúng những gì bài đặt và ghi lại lời gọi. Dùng đồng thời được.
type fakeSearches struct {
	mu    sync.Mutex
	calls []string

	err    error
	found  search.Search
	states []search.Search // Get trả lần lượt những phần tử này; phần tử cuối lặp lại. Rỗng thì trả found
	saved  []search.Saved
	page   search.Page
	asked  int // số trang của lần gọi Page gần nhất
	wanted search.Request
	tried  search.Backtest // lần thử luật được đặt gần nhất
}

// CreateBacktest cài api.Searches.
func (f *fakeSearches) CreateBacktest(_ context.Context, _ auth.Principal, req search.Backtest, _ search.Origin) (search.Search, error) {
	f.record("backtest")
	f.tried = req
	if req.Days < 1 || req.Days > search.MaxBacktestDays {
		return search.Search{}, search.ErrBadDays
	}
	return search.Search{ID: searchID, State: search.Queued}, f.err
}

// record ghi một lời gọi.
func (f *fakeSearches) record(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

// Create cài api.Searches.
func (f *fakeSearches) Create(_ context.Context, _ auth.Principal, req search.Request, _ search.Origin) (search.Search, error) {
	f.record("create")
	f.wanted = req
	return search.Search{ID: searchID, State: search.Queued}, f.err
}

// Get cài api.Searches.
func (f *fakeSearches) Get(context.Context, auth.Principal, uuid.UUID) (search.Search, error) {
	f.record("get")
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.states) > 0 {
		s := f.states[0]
		if len(f.states) > 1 {
			f.states = f.states[1:]
		}
		return s, f.err
	}
	return f.found, f.err
}

// Cancel cài api.Searches.
func (f *fakeSearches) Cancel(context.Context, auth.Principal, uuid.UUID, search.Origin) error {
	f.record("cancel")
	return f.err
}

// Save cài api.Searches.
func (f *fakeSearches) Save(_ context.Context, _ auth.Principal, name, q string, _ search.Origin) (search.Saved, error) {
	f.record("save " + name + " " + q)
	return search.Saved{ID: searchID, Name: name, Query: q, CreatedAt: time.Date(2026, 12, 28, 3, 0, 0, 0, time.UTC)}, f.err
}

// SavedSearches cài api.Searches.
func (f *fakeSearches) SavedSearches(context.Context, auth.Principal) ([]search.Saved, error) {
	f.record("saved")
	return f.saved, f.err
}

// Unsave cài api.Searches.
func (f *fakeSearches) Unsave(context.Context, auth.Principal, uuid.UUID, search.Origin) error {
	f.record("unsave")
	return f.err
}

// Page cài api.Searches.
func (f *fakeSearches) Page(_ context.Context, _ auth.Principal, _ uuid.UUID, page int) (search.Page, error) {
	f.record("page")
	f.asked = page
	return f.page, f.err
}

// searchHandler dựng cổng có các đường câu tìm, với khoá của một người trực được tìm.
func searchHandler(t *testing.T, f *fakeSearches) http.Handler {
	t.Helper()
	return newHandler(t, &fakeStore{}, func(c *api.HandlerConfig) {
		c.Searches = f
		c.Key = func(_ context.Context, got logging.Secret) (auth.Principal, error) {
			if got.Reveal() != token {
				return auth.Principal{}, nil
			}
			return auth.UserPrincipal(auth.User{ID: uuid.New(), Login: "truc-1"}, auth.NewRole(auth.RoleAnalyst, nil, nil, true)), nil
		}
	})
}

// send gọi một đường bằng khoá đúng.
func send(t *testing.T, h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := newRequest(t, method, target, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// searchProblem là những trường riêng của câu tìm trong một thân lỗi.
type searchProblem struct {
	Position *int   `json:"position"`
	Hint     string `json:"hint"`
	State    string `json:"state"`
}

// decode đọc thân JSON của w vào v.
func decode(t *testing.T, w *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
		t.Fatalf("thân không phải JSON: %v: %s", err, w.Body)
	}
}

// TestSearchAPI_Create: đặt câu trả 202 kèm Location; thân sai, câu sai, khoảng sai và hàng đầy mỗi thứ một mã riêng.
func TestSearchAPI_Create(t *testing.T) {
	t.Parallel()
	const ok = `{"query":"user.name=root","earliest":"-1h","latest":"now"}`
	for _, tt := range []struct {
		name, target, body string
		err                error
		status             int
		kind               string
		called             bool
	}{
		{name: "đặt được", body: ok, status: http.StatusAccepted, called: true},
		{name: "không phải JSON", body: "user.name=root", status: http.StatusBadRequest, kind: "invalid-parameter"},
		{name: "trường lạ", body: `{"query":"*","limit":5}`, status: http.StatusBadRequest, kind: "invalid-parameter"},
		{name: "hai object", body: ok + ok, status: http.StatusBadRequest, kind: "invalid-parameter"},
		{name: "quá to", body: `{"query":"` + strings.Repeat("a", 64<<10) + `"}`, status: http.StatusBadRequest, kind: "invalid-parameter"},
		{name: "có tham số", target: "/v1/searches?x=1", body: ok, status: http.StatusBadRequest, kind: "invalid-parameter"},
		{name: "câu sai", body: ok, err: &query.SyntaxError{Pos: 12, Msg: "unknown command", Hint: "use stats"}, status: http.StatusBadRequest, kind: "invalid-query", called: true},
		{name: "khoảng ngược", body: ok, err: search.ErrBadRange, status: http.StatusBadRequest, kind: "invalid-parameter", called: true},
		{name: "mốc sai", body: ok, err: &search.TimeError{Param: "earliest"}, status: http.StatusBadRequest, kind: "invalid-parameter", called: true},
		{name: "thiếu quyền mọi nguồn", body: ok, err: query.ErrNeedAllSources, status: http.StatusForbidden, kind: "forbidden", called: true},
		{name: "hàng đầy", body: ok, err: search.ErrQueueFull, status: http.StatusTooManyRequests, kind: "too-many-requests", called: true},
		{name: "PostgreSQL chết", body: ok, err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("refused")}, status: http.StatusServiceUnavailable, kind: "unavailable", called: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeSearches{err: tt.err}
			target := tt.target
			if target == "" {
				target = "/v1/searches"
			}
			w := send(t, searchHandler(t, f), http.MethodPost, target, tt.body)
			if called := len(f.calls) > 0; called != tt.called {
				t.Errorf("gọi search = %v, muốn %v", called, tt.called)
			}
			if tt.kind != "" {
				wantProblem(t, w, tt.status, tt.kind)
				var p searchProblem
				decode(t, w, &p)
				if tt.kind == "invalid-query" && (p.Position == nil || *p.Position != 12 || p.Hint != "use stats") {
					t.Errorf("thân lỗi %s, muốn có position 12 và hint", w.Body)
				}
				if tt.status == http.StatusTooManyRequests && w.Header().Get("Retry-After") != "5" {
					t.Errorf("Retry-After = %q, muốn 5", w.Header().Get("Retry-After"))
				}
				return
			}
			want := `{"search_id":"` + searchID.String() + `","state":"queued"}`
			if w.Code != tt.status || strings.TrimSpace(w.Body.String()) != want || w.Header().Get("Location") != "/v1/searches/"+searchID.String() {
				t.Errorf("= %d %s, Location %q", w.Code, w.Body, w.Header().Get("Location"))
			}
			if want := (search.Request{Query: "user.name=root", Earliest: "-1h", Latest: "now"}); f.wanted != want {
				t.Errorf("search nhận %+v, muốn %+v", f.wanted, want)
			}
		})
	}
}

// TestSearchAPI_Get: trạng thái của một câu, giờ theo UTC; câu hỏng mang lý do; mã sai dạng là 404 mà không hỏi kho.
func TestSearchAPI_Get(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 28, 10, 0, 0, 0, time.FixedZone("ICT", 7*3600))
	found := search.Search{
		ID: searchID, State: search.Failed, Query: "*", Earliest: at.Add(-time.Hour), Latest: at, CreatedAt: at, FinishedAt: at.Add(time.Second),
		RowsRead: 10, RowsTotal: 20, ErrorCode: search.CodeLimitTime, ErrorText: "too slow", Warnings: []string{"nhớ bỏ ngoặc"},
	}
	f := &fakeSearches{found: found}
	w := send(t, searchHandler(t, f), http.MethodGet, "/v1/searches/"+searchID.String(), "")
	want := `{"search_id":"` + searchID.String() + `","state":"failed","query":"*","earliest":"2026-12-28T02:00:00Z","latest":"2026-12-28T03:00:00Z",` +
		`"created_at":"2026-12-28T03:00:00Z","finished_at":"2026-12-28T03:00:01Z","rows_read":10,"rows_total":20,"partial":[],"warnings":["nhớ bỏ ngoặc"],` +
		`"error":{"code":"limit-time","detail":"too slow"}}`
	if diff := cmp.Diff(want, strings.TrimSpace(w.Body.String())); w.Code != http.StatusOK || diff != "" {
		t.Errorf("= %d, thân (-muốn +nhận):\n%s", w.Code, diff)
	}
	for _, id := range []string{"abc", "urn:uuid:" + searchID.String(), "{" + searchID.String() + "}", strings.ReplaceAll(searchID.String(), "-", "")} {
		f := &fakeSearches{}
		wantProblem(t, send(t, searchHandler(t, f), http.MethodGet, "/v1/searches/"+id, ""), http.StatusNotFound, "not-found")
		if len(f.calls) != 0 {
			t.Errorf("mã %q vẫn hỏi kho", id)
		}
	}
	gone := &fakeSearches{err: search.ErrNotFound}
	wantProblem(t, send(t, searchHandler(t, gone), http.MethodGet, "/v1/searches/"+searchID.String(), ""), http.StatusNotFound, "not-found")
}

// TestSearchAPI_Results: trang đầu trả con trỏ tới trang sau; con trỏ chỉ dùng được cho đúng câu đã sinh ra nó; chưa
// xong, hết hạn và mất kết quả mỗi thứ một mã riêng.
func TestSearchAPI_Results(t *testing.T) {
	t.Parallel()
	f := &fakeSearches{page: search.Page{Columns: []string{"user.name"}, Rows: [][]string{{"root"}}, Next: 1, Path: query.PathGo}}
	h := searchHandler(t, f)
	base := "/v1/searches/" + searchID.String() + "/results"
	w := send(t, h, http.MethodGet, base, "")
	var first struct {
		Columns []string   `json:"columns"`
		Rows    [][]string `json:"rows"`
		Next    string     `json:"next_cursor"`
		Partial []string   `json:"partial"`
		Path    string     `json:"path"`
	}
	decode(t, w, &first)
	// So cả thân: tên trường, thứ tự và dạng "partial":[] là hợp đồng với client (F-08). Con trỏ đổi theo câu nên lấy từ
	// chính phản hồi.
	want := `{"columns":["user.name"],"rows":[["root"]],"next_cursor":"` + first.Next + `","partial":[],"path":"go"}`
	if diff := cmp.Diff(want, strings.TrimSpace(w.Body.String())); w.Code != http.StatusOK || f.asked != 0 || first.Next == "" || diff != "" {
		t.Fatalf("trang đầu = %d, hỏi trang %d, thân (-muốn +nhận):\n%s", w.Code, f.asked, diff)
	}
	if w := send(t, h, http.MethodGet, base+"?cursor="+first.Next, ""); w.Code != http.StatusOK || f.asked != 1 {
		t.Errorf("trang sau = %d %s, hỏi trang %d", w.Code, w.Body, f.asked)
	}
	other := "/v1/searches/" + uuid.New().String() + "/results"
	for name, target := range map[string]string{
		"con trỏ của câu khác": other + "?cursor=" + first.Next,
		"con trỏ bị sửa":       base + "?cursor=" + first.Next[:len(first.Next)-2],
		"con trỏ rác":          base + "?cursor=xyz",
	} {
		t.Run(name, func(t *testing.T) {
			wantProblem(t, send(t, h, http.MethodGet, target, ""), http.StatusBadRequest, "invalid-cursor")
		})
	}
	wantProblem(t, send(t, h, http.MethodGet, base+"?page=1", ""), http.StatusBadRequest, "invalid-parameter")

	for _, tt := range []struct {
		name   string
		err    error
		status int
		kind   string
		state  string
	}{
		{"chưa xong", &search.NotDoneError{State: search.Running}, http.StatusConflict, "search-not-done", "running"},
		{"hết hạn", search.ErrExpired, http.StatusGone, "expired", ""},
		{"mất kết quả", search.ErrResultLost, http.StatusGone, "result-lost", ""},
		{"không có", search.ErrNotFound, http.StatusNotFound, "not-found", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := send(t, searchHandler(t, &fakeSearches{err: tt.err}), http.MethodGet, base, "")
			wantProblem(t, w, tt.status, tt.kind)
			var p searchProblem
			decode(t, w, &p)
			if p.State != tt.state {
				t.Errorf("state = %q, muốn %q", p.State, tt.state)
			}
		})
	}
}

// TestSearchAPI_Cancel: huỷ trả 204 không thân; không có hay không phải của mình là 404; mã sai dạng không tới kho.
func TestSearchAPI_Cancel(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, id string
		err      error
		status   int
		kind     string
		called   bool
	}{
		{name: "huỷ được", status: http.StatusNoContent, called: true},
		{name: "không có", err: search.ErrNotFound, status: http.StatusNotFound, kind: "not-found", called: true},
		{name: "mã sai dạng", id: "abc", status: http.StatusNotFound, kind: "not-found"},
		{name: "có tham số", id: searchID.String() + "?force=1", status: http.StatusBadRequest, kind: "invalid-parameter"},
		{name: "không biết đã ghi chưa", err: pgdb.ErrCommitUnknown, status: http.StatusServiceUnavailable, kind: "unavailable", called: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeSearches{err: tt.err}
			id := tt.id
			if id == "" {
				id = searchID.String()
			}
			w := send(t, searchHandler(t, f), http.MethodDelete, "/v1/searches/"+id, "")
			if called := len(f.calls) > 0; called != tt.called {
				t.Errorf("gọi search = %v, muốn %v", called, tt.called)
			}
			if tt.kind != "" {
				wantProblem(t, w, tt.status, tt.kind)
			} else if w.Code != tt.status || w.Body.Len() != 0 {
				t.Errorf("= %d %q, muốn %d không thân", w.Code, w.Body, tt.status)
			}
		})
	}
}

// TestSearchAPI_Saved: danh sách, lưu (201) và xoá (204) câu đã lưu; mỗi lời từ chối của gói search một mã.
func TestSearchAPI_Saved(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 28, 10, 0, 0, 0, time.FixedZone("ICT", 7*3600))
	f := &fakeSearches{saved: []search.Saved{{ID: searchID, Name: "hỏng", Query: "*", CreatedAt: at}}}
	h := searchHandler(t, f)
	one := `{"saved_id":"` + searchID.String() + `","name":"hỏng","query":"*","created_at":"2026-12-28T03:00:00Z"}`
	if w := send(t, h, http.MethodGet, "/v1/saved-searches", ""); w.Code != http.StatusOK || w.Body.String() != `{"saved_searches":[`+one+`]}` {
		t.Errorf("GET = %d %s", w.Code, w.Body)
	}
	if w := send(t, searchHandler(t, &fakeSearches{}), http.MethodGet, "/v1/saved-searches", ""); w.Body.String() != `{"saved_searches":[]}` {
		t.Errorf("chưa lưu câu nào = %s, muốn mảng rỗng chứ không null", w.Body)
	}
	if w := send(t, h, http.MethodPost, "/v1/saved-searches", `{"name":"hỏng","query":"*"}`); w.Code != http.StatusCreated || w.Body.String() != one {
		t.Errorf("POST = %d %s", w.Code, w.Body)
	}
	if w := send(t, h, http.MethodDelete, "/v1/saved-searches/"+searchID.String(), ""); w.Code != http.StatusNoContent {
		t.Errorf("DELETE = %d %s", w.Code, w.Body)
	}
	if diff := cmp.Diff([]string{"saved", "save hỏng *", "unsave"}, f.calls); diff != "" {
		t.Errorf("lời gọi (-muốn +nhận):\n%s", diff)
	}
	for _, tt := range []struct {
		name   string
		err    error
		body   string
		status int
		kind   string
	}{
		{"trùng tên", search.ErrNameTaken, "", http.StatusConflict, "conflict"},
		{"đủ số", search.ErrSavedFull, "", http.StatusConflict, "conflict"},
		{"tên xấu", search.ErrSavedName, "", http.StatusBadRequest, "invalid-parameter"},
		{"câu sai", &query.SyntaxError{Pos: 3, Msg: "bad"}, "", http.StatusBadRequest, "invalid-query"},
		{"trường lạ", nil, `{"name":"a","query":"*","owner":"b"}`, http.StatusBadRequest, "invalid-parameter"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			body := tt.body
			if body == "" {
				body = `{"name":"a","query":"*"}`
			}
			wantProblem(t, send(t, searchHandler(t, &fakeSearches{err: tt.err}), http.MethodPost, "/v1/saved-searches", body), tt.status, tt.kind)
		})
	}
	gone := searchHandler(t, &fakeSearches{err: search.ErrNotFound})
	wantProblem(t, send(t, gone, http.MethodDelete, "/v1/saved-searches/"+searchID.String(), ""), http.StatusNotFound, "not-found")
}
