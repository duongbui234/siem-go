package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Seam: api.Handler với kho giả ở interface của gói api (LLD 04 mục 3.5). SQL thật đã có ở test
// integration của gói alert và của target.

const (
	token   = "test-only-token-0123456789abcdef" // khoá mà testKeys nhận
	alertID = "b2112e3434e29b0b33c4fd55bbdccb96a972e848b6f0e1d61592ef497eac352b"
)

// fakeStore trả alerts theo đúng luật của alert.Store.List (lọc theo trạng thái, đứng sau after, tối
// đa limit) và ghi lại mọi lời gọi để test thấy kho có bị chạm hay không.
type fakeStore struct {
	alerts []alert.Alert // mới tạo trước
	err    error
	block  bool // chờ tới khi ctx hết hạn, như PostgreSQL treo
	calls  []call
	// actionErr là lỗi mà Acknowledge và CloseAlert trả; kho giả không diễn lại máy trạng thái của
	// kho thật, cái đó test ở gói alert.
	actionErr error
	actions   []action     // mọi lời gọi Get, Acknowledge, CloseAlert
	callers   []api.Caller // người đứng sau mỗi lời gọi đổi dữ liệu
}

// action là một lời gọi theo mã mà kho giả nhận.
type action struct {
	Name, ID string
	Verdict  alert.Verdict
	Note     string
	Seen     []string
}

// find trả cảnh báo mã id trong f.alerts, hay ErrNotFound.
func (f *fakeStore) find(id string) (alert.Alert, error) {
	if f.err != nil {
		return alert.Alert{}, f.err
	}
	for _, a := range f.alerts {
		if a.ID == id {
			return a, nil
		}
	}
	return alert.Alert{}, alert.ErrNotFound
}

// Get ghi lời gọi rồi tìm trong f.alerts; ngoài phạm vi là ErrNotFound, như kho thật.
func (f *fakeStore) Get(_ context.Context, scope contract.Scope, id string) (alert.Alert, error) {
	f.actions = append(f.actions, action{Name: "get", ID: id})
	return f.within(scope, id)
}

// within là find rồi lọc theo scope.
func (f *fakeStore) within(scope contract.Scope, id string) (alert.Alert, error) {
	a, err := f.find(id)
	if err == nil && !scope.Covers(a.SourceIDs) {
		return alert.Alert{}, alert.ErrNotFound
	}
	return a, err
}

// Acknowledge ghi lời gọi rồi trả actionErr hay cảnh báo, như api.Triage.
func (f *fakeStore) Acknowledge(_ context.Context, by api.Caller, id string) (alert.Alert, error) {
	f.actions = append(f.actions, action{Name: "ack", ID: id})
	f.callers = append(f.callers, by)
	if f.actionErr != nil {
		return alert.Alert{}, f.actionErr
	}
	return f.within(by.Scope, id)
}

// CloseAlert ghi lời gọi rồi trả actionErr hay cảnh báo, như api.Triage.
func (f *fakeStore) CloseAlert(_ context.Context, by api.Caller, id string, v alert.Verdict, note string, seen []string) (alert.Alert, error) {
	f.actions = append(f.actions, action{Name: "close", ID: id, Verdict: v, Note: note, Seen: seen})
	f.callers = append(f.callers, by)
	if f.actionErr != nil {
		return alert.Alert{}, f.actionErr
	}
	return f.within(by.Scope, id)
}

// call là một lời gọi List mà kho giả nhận.
type call struct {
	Status alert.Status
	After  alert.Position
	Limit  int
}

// List trả một trang của f.alerts, hay err, hay chờ ctx khi block.
func (f *fakeStore) List(ctx context.Context, scope contract.Scope, status alert.Status, after alert.Position, limit int) ([]alert.Alert, error) {
	f.calls = append(f.calls, call{status, after, limit})
	if f.block {
		<-ctx.Done()
		return nil, fmt.Errorf("list alerts: %w", ctx.Err())
	}
	if f.err != nil {
		return nil, f.err
	}
	rest := f.alerts
	if !after.CreatedAt.IsZero() {
		for i, a := range f.alerts {
			if a.CreatedAt.Equal(after.CreatedAt) && a.ID == after.AlertID {
				rest = f.alerts[i+1:]
			}
		}
	}
	var out []alert.Alert
	for _, a := range rest {
		if len(out) < limit && (status == "" || a.Status == status) && scope.Covers(a.SourceIDs) {
			out = append(out, a)
		}
	}
	return out, nil
}

// fakeDenials là api.Denials giả: giữ lại mọi dòng được đưa tới.
type fakeDenials struct {
	mu  sync.Mutex
	got []audit.Entry
}

// Denied cài api.Denials.
func (d *fakeDenials) Denied(_ context.Context, _ string, e audit.Entry) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.got = append(d.got, e)
}

// testKeys giả auth.Authenticator.Key: đúng chuỗi token là khoá "script-1" của một người trực, chuỗi khác không là ai.
func testKeys(_ context.Context, got logging.Secret) (auth.Principal, error) {
	if got.Reveal() != token {
		return auth.Principal{}, nil
	}
	return auth.KeyPrincipal(auth.User{Login: "truc-1"}, auth.NewRole(auth.RoleAnalyst, nil, nil, true), uuid.Nil,
		"script-1", []string{string(auth.AlertsRead), string(auth.AlertsTriage)}), nil
}

// newHandler dựng Handler trên kho giả f; edit đổi cấu hình trước khi dựng.
func newHandler(t *testing.T, f *fakeStore, edit ...func(*api.HandlerConfig)) http.Handler {
	t.Helper()
	cfg := api.HandlerConfig{Key: testKeys, Alerts: f, Triage: f, Denials: &fakeDenials{}, Log: slog.New(slog.DiscardHandler)}
	for _, e := range edit {
		e(&cfg)
	}
	h, err := api.NewHandler(cfg)
	if err != nil {
		t.Fatalf("api.NewHandler: %v", err)
	}
	return h
}

// newRequest dựng yêu cầu như từ trình duyệt hay curl trên chính máy đó: Host là localhost. httptest.NewRequest mặc
// định đặt Host là example.com, mà cổng từ chối.
func newRequest(t testing.TB, method, target string, body io.Reader) *http.Request {
	r := httptest.NewRequestWithContext(t.Context(), method, target, body)
	r.Host = "localhost"
	return r
}

// get gọi GET target với token đúng; edit đổi yêu cầu trước khi gửi.
func get(t *testing.T, h http.Handler, target string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	r := newRequest(t, http.MethodGet, target, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	for _, e := range edit {
		e(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// post gọi POST target với token đúng và thân body.
func post(t *testing.T, h http.Handler, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := newRequest(t, http.MethodPost, target, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// problem là thân lỗi RFC 9457.
type problem struct {
	Type      string `json:"type"`
	Title     string `json:"title"`
	Status    int    `json:"status"`
	Detail    string `json:"detail"`
	Instance  string `json:"instance"`
	RequestID string `json:"request_id"`
}

// wantProblem kiểm phản hồi lỗi theo RFC 9457 và quy ước 06-3 mục 3.1.
func wantProblem(t *testing.T, w *httptest.ResponseRecorder, status int, kind string) {
	t.Helper()
	var p problem
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Errorf("thân lỗi không phải JSON: %v: %q", err, w.Body)
		return
	}
	if w.Code != status || p.Status != status || p.Type != "urn:siem:problem:"+kind || p.Title == "" {
		t.Errorf("phản hồi = %d %+v; muốn %d %s", w.Code, p, status, kind)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, muốn application/problem+json", ct)
	}
	if id := w.Header().Get("X-Request-Id"); id == "" || id != p.RequestID {
		t.Errorf("X-Request-Id = %q, request_id = %q; muốn bằng nhau, khác rỗng", id, p.RequestID)
	}
}

// sampleAlerts trả n cảnh báo ở trạng thái new, mới tạo trước.
func sampleAlerts(n int) []alert.Alert {
	out := make([]alert.Alert, n)
	for i := range out {
		out[i] = alert.Alert{
			ID:        fmt.Sprintf("%064x", n-i),
			Severity:  alert.SeverityLow,
			Status:    alert.StatusNew,
			CreatedAt: time.Date(2026, 12, 24, 10, 0, 0, (n-i)*1000, time.UTC),
		}
	}
	return out
}

// hcm là múi giờ của máy phát triển: pgx trả giờ theo múi giờ máy, JSON vẫn phải là UTC.
var hcm = time.FixedZone("+07", 7*3600)

// goldenAlerts là hai cảnh báo của các tệp golden: một mới, một đã đóng có đủ mọi trường.
func goldenAlerts() []alert.Alert {
	at := func(h, m, s, ms int) time.Time { return time.Date(2026, 12, 24, h, m, s, ms*1_000_000, hcm) }
	return []alert.Alert{
		{
			ID: alertID, RuleID: "do-mat-khau", RuleVersion: 1, RuleName: "Dò mật khẩu SSH",
			RuleAuthor: "Nhóm trực", RuleReference: "https://example.org/luat/do-mat-khau",
			Severity: alert.SeverityHigh, RuleQuery: "class_uid=3002 | stats count() by src_endpoint.ip",
			Entity:      []ids.EntityField{{Name: "src_endpoint.ip", Value: "45.9.1.2"}},
			WindowStart: at(16, 0, 0, 0), WindowEnd: at(16, 5, 0, 0),
			EventCount: 31, FirstEventTime: at(16, 1, 0, 0), LastEventTime: at(16, 1, 20, 0),
			SourceIDs: []string{"bastion"}, Status: alert.StatusNew, CountIncomplete: true, RunKind: alert.RunLive,
			CreatedAt: at(16, 2, 5, 120), UpdatedAt: at(16, 2, 5, 120),
		},
		{
			ID: strings.Repeat("0", 64), RuleID: "r", RuleVersion: 2, RuleName: "Đã đóng", Severity: alert.SeverityInfo,
			Entity:          []ids.EntityField{{Name: "user.name", Value: "root"}, {Name: "src_endpoint.ip", Value: ""}},
			EntityTruncated: true, WindowStart: at(16, 0, 0, 0), WindowEnd: at(16, 5, 0, 0), EventCount: 1,
			FirstEventTime: at(16, 0, 1, 0), LastEventTime: at(16, 0, 1, 0), SourceIDs: []string{"a", "b"},
			Status: alert.StatusClosed, Verdict: alert.FalsePositive, Note: "máy quét của mình", RunKind: alert.RunBackmatch,
			AcknowledgedAt: at(16, 10, 0, 0), ClosedAt: at(16, 20, 0, 0),
			CreatedAt: at(16, 2, 0, 0), UpdatedAt: at(16, 20, 0, 0),
		},
	}
}

// TestAPI_Golden_F08: JSON của danh sách và của một cảnh báo đúng từng byte với tệp đã commit. Đổi
// hay bỏ một trường là phá hợp đồng với client; test này đỏ để người đổi thấy trước.
func TestAPI_Golden_F08(t *testing.T) {
	t.Parallel()
	for name, target := range map[string]string{
		"alerts.golden.json": "/v1/alerts",
		"alert.golden.json":  "/v1/alerts/" + alertID,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			golden(t, get(t, newHandler(t, &fakeStore{alerts: goldenAlerts()}), target), "testdata/"+name)
		})
	}
}

// golden so thân JSON đã thụt lề của một phản hồi 200 với tệp path.
func golden(t *testing.T, w *httptest.ResponseRecorder, path string) {
	t.Helper()
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("GET = %d %s %s", w.Code, w.Header().Get("Content-Type"), w.Body)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, muốn no-store", cc)
	}
	var got bytes.Buffer
	if err := json.Indent(&got, w.Body.Bytes(), "", "  "); err != nil {
		t.Fatalf("JSON: %v: %s", err, w.Body)
	}
	got.WriteByte('\n')
	want, err := os.ReadFile(path) //nolint:gosec // G304: đường dẫn do chính bài test chọn
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(want), got.String()); diff != "" {
		t.Errorf("JSON (-%s +nhận):\n%s", path, diff)
	}
}

// TestAPI_EvilStrings_T04: giá trị do kẻ tấn công đặt đi tới client nguyên vẹn như dữ liệu JSON,
// không thành HTML hay ký tự điều khiển trần, và trình duyệt được dặn không đoán kiểu nội dung.
func TestAPI_EvilStrings_T04(t *testing.T) {
	t.Parallel()
	const evil = "<script>alert(1)</script>\x1b[31m\u2028\"}]\n&"
	f := &fakeStore{alerts: sampleAlerts(1)}
	f.alerts[0].Entity = []ids.EntityField{{Name: "user.name", Value: evil}}
	f.alerts[0].ID = alertID
	h := newHandler(t, f)
	detail := get(t, h, "/v1/alerts/"+alertID)
	if detail.Code != http.StatusOK || bytes.ContainsAny(detail.Body.Bytes(), "<>&\x1b") {
		t.Errorf("GET một cảnh báo = %d %q; muốn 200 không có ký tự HTML hay điều khiển trần", detail.Code, detail.Body)
	}
	w := get(t, h, "/v1/alerts")
	body := w.Body.Bytes()
	for _, raw := range []string{"<", ">", "&", "\x1b", "\u2028"} {
		if bytes.Contains(body, []byte(raw)) {
			t.Errorf("thân phản hồi chứa %q trần: %q", raw, body)
		}
	}
	var got struct {
		Alerts []struct {
			Entity []struct{ Value string }
		}
	}
	if err := json.Unmarshal(body, &got); err != nil || len(got.Alerts) != 1 || got.Alerts[0].Entity[0].Value != evil {
		t.Errorf("giải mã = %+v, %v; muốn đúng giá trị gốc", got, err)
	}
	if h := w.Header(); h.Get("Content-Type") != "application/json" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("header = %v; muốn application/json và nosniff", h)
	}
}

// Chưa có cảnh báo nào: mảng rỗng chứ không phải null.
func TestListAlerts_Empty(t *testing.T) {
	t.Parallel()
	w := get(t, newHandler(t, &fakeStore{}), "/v1/alerts")
	if got := strings.TrimSpace(w.Body.String()); w.Code != http.StatusOK || got != `{"alerts":[],"next_cursor":""}` {
		t.Errorf("GET = %d %s", w.Code, got)
	}
}

// T-25: thiếu hay sai token thì 401 trước mọi kiểm khác, và kho không bị chạm.
func TestUnauthenticated_T25(t *testing.T) {
	t.Parallel()
	auth := func(v ...string) func(*http.Request) {
		return func(r *http.Request) { r.Header["Authorization"] = v }
	}
	tests := []struct {
		name   string
		target string
		edit   func(*http.Request)
	}{
		{"không có header", "/v1/alerts", func(r *http.Request) { r.Header.Del("Authorization") }},
		{"token sai", "/v1/alerts", auth("Bearer " + strings.Repeat("x", 32))},
		{"token đúng cắt một ký tự", "/v1/alerts", auth("Bearer " + token[:31])},
		{"token đúng thêm một ký tự", "/v1/alerts", auth("Bearer " + token + "x")},
		{"token rỗng", "/v1/alerts", auth("Bearer ")},
		{"không có lược đồ", "/v1/alerts", auth(token)},
		{"lược đồ khác", "/v1/alerts", auth("Basic " + token)},
		{"hai header, một đúng", "/v1/alerts", auth("Bearer x", "Bearer "+token)},
		{"token ở query", "/v1/alerts?access_token=" + token, func(r *http.Request) { r.Header.Del("Authorization") }},
		{"đường dẫn lạ không lộ là lạ", "/v1/khong-co", auth("Bearer x")},
		{"tham số sai không lộ là sai", "/v1/alerts?limit=x", auth("Bearer x")},
		{"xem một cảnh báo", "/v1/alerts/" + alertID, auth("Bearer x")},
		{"đóng", "/v1/alerts/" + alertID + "/close", func(r *http.Request) {
			r.Method = http.MethodPost
			r.Header.Del("Authorization")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeStore{alerts: sampleAlerts(1)}
			w := get(t, newHandler(t, f), tt.target, tt.edit)
			wantProblem(t, w, http.StatusUnauthorized, "unauthenticated")
			if w.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Errorf("WWW-Authenticate = %q, muốn Bearer", w.Header().Get("WWW-Authenticate"))
			}
			if len(f.calls)+len(f.actions) != 0 {
				t.Errorf("kho bị gọi %d lần khi chưa xác thực", len(f.calls)+len(f.actions))
			}
		})
	}
}

// Tên lược đồ xác thực không phân biệt hoa thường (RFC 9110 mục 11.1).
func TestBearerSchemeCaseInsensitive(t *testing.T) {
	t.Parallel()
	w := get(t, newHandler(t, &fakeStore{}), "/v1/alerts", func(r *http.Request) { r.Header.Set("Authorization", "bearer "+token) })
	if w.Code != http.StatusOK {
		t.Errorf("GET với \"bearer\" = %d, muốn 200", w.Code)
	}
}

// Tham số, đường dẫn và phương thức sai ra đúng mã lỗi và không chạm kho.
func TestRejectsRequest(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		target string
		edit   func(*http.Request)
		status int
		kind   string
	}{
		{"limit không phải số", "/v1/alerts?limit=x", nil, 400, "invalid-parameter"},
		{"limit rỗng", "/v1/alerts?limit=", nil, 400, "invalid-parameter"},
		{"limit 0", "/v1/alerts?limit=0", nil, 400, "invalid-parameter"},
		{"limit âm", "/v1/alerts?limit=-1", nil, 400, "invalid-parameter"},
		{"limit 501", "/v1/alerts?limit=501", nil, 400, "invalid-parameter"},
		{"query hỏng", "/v1/alerts?limit=%zz", nil, 400, "invalid-parameter"},
		{"limit hai lần", "/v1/alerts?limit=1&limit=2", nil, 400, "invalid-parameter"},
		{"status lạ", "/v1/alerts?status=open", nil, 400, "invalid-parameter"},
		{"status rỗng", "/v1/alerts?status=", nil, 400, "invalid-parameter"},
		{"tham số viết sai", "/v1/alerts?stauts=new", nil, 400, "invalid-parameter"},
		{"con trỏ rác", "/v1/alerts?cursor=abc", nil, 400, "invalid-cursor"},
		{"con trỏ không phải base64", "/v1/alerts?cursor=%21%21", nil, 400, "invalid-cursor"},
		{"đường dẫn khác", "/v1/alerts/", nil, 404, "not-found"},
		{"phương thức khác", "/v1/alerts", func(r *http.Request) { r.Method = http.MethodPost }, 405, "method-not-allowed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeStore{alerts: sampleAlerts(1)}
			edit := tt.edit
			if edit == nil {
				edit = func(*http.Request) {}
			}
			w := get(t, newHandler(t, f), tt.target, edit)
			wantProblem(t, w, tt.status, tt.kind)
			if len(f.calls) != 0 {
				t.Errorf("kho bị gọi %d lần với yêu cầu bị từ chối", len(f.calls))
			}
			if tt.status == 405 && w.Header().Get("Allow") != "GET, HEAD" {
				t.Errorf("Allow = %q, muốn GET, HEAD", w.Header().Get("Allow"))
			}
		})
	}
}

// Bộ lọc status tới đúng kho, và kho được hỏi dư một dòng so với limit, để biết còn trang sau mà không cần câu đếm riêng.
func TestListAlerts_AsksOneExtra(t *testing.T) {
	t.Parallel()
	for target, want := range map[string]call{
		"/v1/alerts":                       {Limit: 51},
		"/v1/alerts?limit=1":               {Limit: 2},
		"/v1/alerts?limit=500":             {Limit: 501},
		"/v1/alerts?status=new":            {Status: alert.StatusNew, Limit: 51},
		"/v1/alerts?status=acknowledged":   {Status: alert.StatusAcknowledged, Limit: 51},
		"/v1/alerts?status=closed&limit=3": {Status: alert.StatusClosed, Limit: 4},
	} {
		f := &fakeStore{}
		w := get(t, newHandler(t, f), target)
		if diff := cmp.Diff([]call{want}, f.calls); w.Code != 200 || diff != "" {
			t.Errorf("GET %s = %d, lời gọi kho (-muốn +nhận):\n%s", target, w.Code, diff)
		}
	}
}

// page là phần của danh sách mà các bài phân trang cần.
type page struct {
	Alerts []struct {
		AlertID string `json:"alert_id"`
	} `json:"alerts"`
	NextCursor string `json:"next_cursor"`
}

// getPage đọc một trang và dừng bài khi không phải 200.
func getPage(t *testing.T, h http.Handler, target string) page {
	t.Helper()
	w := get(t, h, target)
	if w.Code != http.StatusOK {
		t.Fatalf("GET %s = %d %s", target, w.Code, w.Body)
	}
	var p page
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatalf("JSON: %v", err)
	}
	return p
}

// Đi hết mọi trang bằng next_cursor được đúng mọi cảnh báo, mỗi cái một lần.
func TestCursor_WalksAllPages(t *testing.T) {
	t.Parallel()
	f := &fakeStore{alerts: sampleAlerts(5)}
	h := newHandler(t, f)
	var got []string
	target := "/v1/alerts?limit=2"
	for range 5 {
		p := getPage(t, h, target)
		for _, a := range p.Alerts {
			got = append(got, a.AlertID)
		}
		if p.NextCursor == "" {
			break
		}
		target = "/v1/alerts?limit=2&cursor=" + url.QueryEscape(p.NextCursor)
	}
	var want []string
	for _, a := range f.alerts {
		want = append(want, a.ID)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("mọi trang (-muốn +nhận):\n%s", diff)
	}
	if len(f.calls) != 3 {
		t.Errorf("kho bị hỏi %d lần, muốn 3 trang", len(f.calls))
	}
}

// TestAPI_AlertRoutes: mỗi đường và phương thức ra đúng mã, đúng lời gọi kho. Mã cảnh báo không
// đúng dạng thì 404 mà không chạm kho: PostgreSQL từ chối NUL bằng một lỗi, không bằng "không có".
func TestAPI_AlertRoutes(t *testing.T) {
	t.Parallel()
	one := "/v1/alerts/" + alertID
	missing := "/v1/alerts/" + strings.Repeat("a", 64)
	tests := []struct {
		name, method, target string
		body                 string
		actionErr            error
		status               int
		kind, allow          string
		calls                []string // tên các lời gọi theo mã
	}{
		{name: "xem", method: "GET", target: one, status: 200, calls: []string{"get"}},
		{name: "xem mã không có", method: "GET", target: missing, status: 404, kind: "not-found", calls: []string{"get"}},
		{name: "mã không phải hex", method: "GET", target: "/v1/alerts/" + strings.Repeat("z", 64), status: 404, kind: "not-found"},
		{name: "mã ngắn", method: "GET", target: "/v1/alerts/abc", status: 404, kind: "not-found"},
		{name: "mã có NUL", method: "GET", target: "/v1/alerts/%00", status: 404, kind: "not-found"},
		{name: "mã viết hoa", method: "GET", target: "/v1/alerts/" + strings.ToUpper(alertID), status: 404, kind: "not-found"},
		{name: "xem kèm tham số", method: "GET", target: one + "?x=1", status: 400, kind: "invalid-parameter"},
		{name: "nhận", method: "POST", target: one + "/ack", status: 200, calls: []string{"ack"}},
		{name: "nhận mã không có", method: "POST", target: missing + "/ack", status: 404, kind: "not-found", calls: []string{"ack"}},
		{
			name: "nhận cảnh báo đã đóng", method: "POST", target: one + "/ack", actionErr: alert.ErrClosed,
			status: 409, kind: "conflict", calls: []string{"ack"},
		},
		{
			name: "đóng cảnh báo vừa thêm nguồn", method: "POST", target: one + "/close", actionErr: alert.ErrNewSources,
			body: `{"verdict":"benign","sources":["bastion"]}`, status: 409, kind: "conflict", calls: []string{"close"},
		},
		{name: "đường lạ dưới một cảnh báo", method: "POST", target: one + "/reopen", status: 404, kind: "not-found"},
		{name: "gạch chéo thừa", method: "GET", target: one + "/", status: 404, kind: "not-found"},
		{name: "xem bằng POST", method: "POST", target: one, status: 405, kind: "method-not-allowed", allow: "GET, HEAD"},
		{name: "nhận bằng GET", method: "GET", target: one + "/ack", status: 405, kind: "method-not-allowed", allow: "POST"},
		{name: "đóng bằng DELETE", method: "DELETE", target: one + "/close", status: 405, kind: "method-not-allowed", allow: "POST"},
		{name: "danh sách bằng POST", method: "POST", target: "/v1/alerts", status: 405, kind: "method-not-allowed", allow: "GET, HEAD"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeStore{alerts: goldenAlerts(), actionErr: tt.actionErr}
			w := get(t, newHandler(t, f), tt.target, func(r *http.Request) {
				r.Method = tt.method
				if tt.body != "" {
					r.Body, r.ContentLength = io.NopCloser(strings.NewReader(tt.body)), int64(len(tt.body))
				}
			})
			if tt.kind == "" {
				if w.Code != tt.status {
					t.Errorf("%s %s = %d %s, muốn %d", tt.method, tt.target, w.Code, w.Body, tt.status)
				}
			} else {
				wantProblem(t, w, tt.status, tt.kind)
			}
			if got := w.Header().Get("Allow"); got != tt.allow {
				t.Errorf("Allow = %q, muốn %q", got, tt.allow)
			}
			var calls []string
			for _, a := range f.actions {
				calls = append(calls, a.Name)
			}
			if diff := cmp.Diff(tt.calls, calls); diff != "" {
				t.Errorf("lời gọi kho (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// TestAPI_CloseBody: thân close được kiểm trước khi chạm kho; kết luận và ghi chú đúng thì tới kho
// nguyên vẹn.
func TestAPI_CloseBody(t *testing.T) {
	t.Parallel()
	note4k := strings.Repeat("g", 4096)
	tests := []struct {
		name, body string
		status     int
		kind       string
		want       []action // nil: kho không bị chạm
	}{
		{
			name: "đủ", body: `{"verdict":"benign","note":"máy quét"}`, status: 200,
			want: []action{{Name: "close", ID: alertID, Verdict: alert.Benign, Note: "máy quét"}},
		},
		{
			name: "không ghi chú", body: `{"verdict":"true_positive"}`, status: 200,
			want: []action{{Name: "close", ID: alertID, Verdict: alert.TruePositive}},
		},
		{
			name: "ghi chú đúng 4 KiB", body: `{"verdict":"benign","note":"` + note4k + `"}`, status: 200,
			want: []action{{Name: "close", ID: alertID, Verdict: alert.Benign, Note: note4k}},
		},
		{name: "thân rỗng", body: "", status: 400, kind: "invalid-parameter"},
		{name: "không phải JSON", body: "verdict=benign", status: 400, kind: "invalid-parameter"},
		{name: "thiếu verdict", body: `{"note":"x"}`, status: 400, kind: "invalid-parameter"},
		{name: "verdict lạ", body: `{"verdict":"maybe"}`, status: 400, kind: "invalid-parameter"},
		{
			name: "kèm nguồn đã thấy", body: `{"verdict":"benign","sources":["bastion","web"]}`, status: 200,
			want: []action{{Name: "close", ID: alertID, Verdict: alert.Benign, Seen: []string{"bastion", "web"}}},
		},
		{name: "nguồn không phải mảng chữ", body: `{"verdict":"benign","sources":"bastion"}`, status: 400, kind: "invalid-parameter"},
		{name: "trường lạ", body: `{"verdict":"benign","status":"closed"}`, status: 400, kind: "invalid-parameter"},
		{name: "hai giá trị JSON", body: `{"verdict":"benign"}{"verdict":"benign"}`, status: 400, kind: "invalid-parameter"},
		{name: "rác sau JSON", body: `{"verdict":"benign"} x`, status: 400, kind: "invalid-parameter"},
		{name: "ghi chú quá 4 KiB", body: `{"verdict":"benign","note":"` + note4k + `g"}`, status: 400, kind: "invalid-parameter"},
		{name: "ghi chú có NUL", body: `{"verdict":"benign","note":"a\u0000b"}`, status: 400, kind: "invalid-parameter"},
		{name: "thân quá 8 KiB", body: `{"verdict":"benign"}` + strings.Repeat(" ", 8<<10), status: 400, kind: "invalid-parameter"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeStore{alerts: goldenAlerts()}
			w := post(t, newHandler(t, f), "/v1/alerts/"+alertID+"/close", tt.body)
			if tt.kind == "" {
				if w.Code != tt.status {
					t.Errorf("POST = %d %s, muốn %d", w.Code, w.Body, tt.status)
				}
			} else {
				wantProblem(t, w, tt.status, tt.kind)
			}
			if diff := cmp.Diff(tt.want, f.actions); diff != "" {
				t.Errorf("lời gọi kho (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// Kho lỗi khi nhận hay đóng cũng ra 503 hay 500 như khi đọc, không phải 409 hay 404.
func TestAPI_ActionStoreError(t *testing.T) {
	t.Parallel()
	f := &fakeStore{alerts: goldenAlerts(), actionErr: &net.OpError{Op: "dial", Err: errors.New("refused")}}
	w := post(t, newHandler(t, f), "/v1/alerts/"+alertID+"/ack", "")
	wantProblem(t, w, 503, "unavailable")
}

// TestAPI_LogsNoEntity_T17: xem và đóng một cảnh báo không đưa giá trị thực thể, ghi chú hay câu
// luật vào log.
func TestAPI_LogsNoEntity_T17(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	f := &fakeStore{alerts: goldenAlerts()}
	f.alerts[0].Entity = []ids.EntityField{{Name: "user.name", Value: "canary-entity"}}
	f.alerts[0].RuleQuery = "user.name=canary-query"
	h := newHandler(t, f, func(c *api.HandlerConfig) {
		c.Log = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	get(t, h, "/v1/alerts/"+alertID)
	post(t, h, "/v1/alerts/"+alertID+"/close", `{"verdict":"benign","note":"canary-note"}`)
	post(t, h, "/v1/alerts/"+alertID+"/close", `{"verdict":"canary-verdict"}`)
	post(t, h, "/v1/alerts/"+alertID+"/close", `{"canary-field":1}`)
	if s := logs.String(); strings.Count(s, "api request") != 4 || strings.Contains(s, "canary") {
		t.Errorf("log = %s; muốn 4 dòng api request, không có canary", s)
	}
}

// TestAPI_CursorOtherFilter: con trỏ gắn với bộ lọc đã sinh ra nó. Đem con trỏ của status=new sang
// status khác sẽ lật trang từ một vị trí không có nghĩa, nên bị từ chối.
func TestAPI_CursorOtherFilter(t *testing.T) {
	t.Parallel()
	h := newHandler(t, &fakeStore{alerts: sampleAlerts(3)})
	filtered := url.QueryEscape(getPage(t, h, "/v1/alerts?status=new&limit=1").NextCursor)
	unfiltered := url.QueryEscape(getPage(t, h, "/v1/alerts?limit=1").NextCursor)
	if w := get(t, h, "/v1/alerts?status=new&cursor="+filtered); w.Code != http.StatusOK {
		t.Errorf("con trỏ dùng lại đúng bộ lọc = %d, muốn 200", w.Code)
	}
	for _, target := range []string{
		"/v1/alerts?status=closed&cursor=" + filtered,
		"/v1/alerts?cursor=" + filtered,
		"/v1/alerts?status=new&cursor=" + unfiltered,
	} {
		wantProblem(t, get(t, h, target), 400, "invalid-cursor")
	}
}

// Con trỏ là dữ liệu client gửi lại: sửa một byte, ký bằng khoá khác hay quá 1 giờ đều bị từ chối.
func TestCursor_Rejected(t *testing.T) {
	t.Parallel()
	t.Run("sửa một ký tự ở bất kỳ đâu", func(t *testing.T) {
		t.Parallel()
		h := newHandler(t, &fakeStore{alerts: sampleAlerts(3)})
		cur := getPage(t, h, "/v1/alerts?limit=1").NextCursor
		for i := range cur {
			b := []byte(cur)
			if b[i]++; cur[i] == 'z' || cur[i] == 'Z' || cur[i] == '9' || cur[i] == '-' || cur[i] == '_' {
				b[i] = 'A'
			}
			if w := get(t, h, "/v1/alerts?cursor="+url.QueryEscape(string(b))); w.Code != http.StatusBadRequest {
				t.Errorf("con trỏ sửa ở vị trí %d = %d, muốn 400", i, w.Code)
			}
		}
		if w := get(t, h, "/v1/alerts?cursor="+url.QueryEscape(cur[:len(cur)-4])); w.Code != http.StatusBadRequest {
			t.Errorf("con trỏ cắt ngắn = %d, muốn 400", w.Code)
		}
	})
	t.Run("tiến trình khác, khoá khác", func(t *testing.T) {
		t.Parallel()
		cur := getPage(t, newHandler(t, &fakeStore{alerts: sampleAlerts(3)}), "/v1/alerts?limit=1").NextCursor
		wantProblem(t, get(t, newHandler(t, &fakeStore{}), "/v1/alerts?cursor="+url.QueryEscape(cur)), 400, "invalid-cursor")
	})
	t.Run("hết hạn", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			h := newHandler(t, &fakeStore{alerts: sampleAlerts(3)})
			target := "/v1/alerts?cursor=" + url.QueryEscape(getPage(t, h, "/v1/alerts?limit=1").NextCursor)
			time.Sleep(time.Hour - time.Second)
			if w := get(t, h, target); w.Code != http.StatusOK {
				t.Errorf("con trỏ sau 59 phút 59 giây = %d, muốn 200", w.Code)
			}
			time.Sleep(2 * time.Second)
			wantProblem(t, get(t, h, target), 400, "invalid-cursor")
		})
	})
}

// Lỗi của kho ra đúng mã: tạm thời thì 503 kèm Retry-After và báo kho chết, lỗi lập trình thì 500;
// phản hồi không lộ lỗi nội bộ.
func TestStoreErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		err    error
		status int
		kind   string
		level  string
		up     []bool // các lần báo trạng thái kho
	}{
		{"PostgreSQL không tới được", &net.OpError{Op: "dial", Err: errors.New("refused")}, 503, "unavailable", "WARN", []bool{false}},
		{"thiếu bảng", &pgconn.PgError{Code: "42P01", Message: "relation secret_table does not exist"}, 500, "internal", "ERROR", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			var up []bool
			h := newHandler(t, &fakeStore{err: tt.err}, func(c *api.HandlerConfig) {
				c.Log = slog.New(slog.NewJSONHandler(&logs, nil))
				c.StoreUp = func(ok bool) { up = append(up, ok) }
			})
			w := get(t, h, "/v1/alerts")
			wantProblem(t, w, tt.status, tt.kind)
			if diff := cmp.Diff(tt.up, up); diff != "" {
				t.Errorf("báo trạng thái kho (-muốn +nhận):\n%s", diff)
			}
			if got := w.Header().Get("Retry-After"); (got != "") != (tt.status == 503) {
				t.Errorf("Retry-After = %q với %d", got, tt.status)
			}
			if strings.Contains(w.Body.String(), "secret_table") || strings.Contains(w.Body.String(), "refused") {
				t.Errorf("phản hồi lộ lỗi nội bộ: %s", w.Body)
			}
			id := w.Header().Get("X-Request-Id")
			if !strings.Contains(logs.String(), `"level":"`+tt.level+`"`) || strings.Count(logs.String(), id) != 2 {
				t.Errorf("log thiếu dòng %s hay request_id %s:\n%s", tt.level, id, &logs)
			}
		})
	}
	t.Run("PostgreSQL treo quá 5 giây", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			w := get(t, newHandler(t, &fakeStore{block: true}), "/v1/alerts")
			wantProblem(t, w, 503, "unavailable")
			if d := time.Since(start); d != 5*time.Second {
				t.Errorf("trả lời sau %s, muốn 5s", d)
			}
		})
	})
	// Client bỏ đi giữa chừng không phải sự cố của siem-go: không WARN, không ERROR.
	t.Run("client đóng kết nối", func(t *testing.T) {
		t.Parallel()
		var logs bytes.Buffer
		h := newHandler(t, &fakeStore{block: true}, func(c *api.HandlerConfig) { c.Log = slog.New(slog.NewJSONHandler(&logs, nil)) })
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		get(t, h, "/v1/alerts", func(r *http.Request) { *r = *r.WithContext(ctx) })
		if s := logs.String(); !strings.Contains(s, `"status":499`) || strings.Contains(s, "WARN") || strings.Contains(s, "ERROR") {
			t.Errorf("log = %s; muốn một dòng INFO status 499", s)
		}
	})
}

// Đọc được kho thì báo kho sống, để số đo dependency trở lại 1 sau sự cố.
func TestStoreUpAfterSuccess(t *testing.T) {
	t.Parallel()
	var up []bool
	h := newHandler(t, &fakeStore{}, func(c *api.HandlerConfig) { c.StoreUp = func(ok bool) { up = append(up, ok) } })
	if w := get(t, h, "/v1/alerts"); w.Code != http.StatusOK || !slices.Equal(up, []bool{true}) {
		t.Errorf("GET = %d, báo %v; muốn 200 và [true]", w.Code, up)
	}
}

// Kho chưa được kiểm lúc khởi động thì 503 và không chạm kho.
func TestNotReady(t *testing.T) {
	t.Parallel()
	f := &fakeStore{}
	h := newHandler(t, f, func(c *api.HandlerConfig) { c.Ready = func() bool { return false } })
	w := get(t, h, "/v1/alerts")
	wantProblem(t, w, http.StatusServiceUnavailable, "unavailable")
	if len(f.calls) != 0 || w.Header().Get("Retry-After") == "" {
		t.Errorf("lời gọi kho %d, Retry-After %q", len(f.calls), w.Header().Get("Retry-After"))
	}
}

// Mỗi yêu cầu một dòng log INFO đủ trường để truy vết; không có token (T-17), và request_id là
// của server chứ không phải của client.
func TestRequestLog_T17(t *testing.T) {
	t.Parallel()
	const wrong = "wrong-token-that-must-not-be-logged"
	var logs bytes.Buffer
	h := newHandler(t, &fakeStore{}, func(c *api.HandlerConfig) { c.Log = slog.New(slog.NewJSONHandler(&logs, nil)) })
	forge := func(r *http.Request) { r.Header.Set("X-Request-Id", "client-forged"); r.RemoteAddr = "10.0.0.9:5555" }
	ok := get(t, h, "/v1/alerts?limit=7", forge)
	denied := get(t, h, "/v1/alerts", forge, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+wrong) })

	var got []map[string]any
	dec := json.NewDecoder(bytes.NewReader(logs.Bytes()))
	for {
		var line map[string]any
		if err := dec.Decode(&line); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("log không phải JSON: %v", err)
		}
		if _, ok := line["duration"]; !ok {
			t.Errorf("dòng log thiếu duration: %v", line)
		}
		delete(line, "time")
		delete(line, "duration")
		got = append(got, line)
	}
	want := []map[string]any{
		{
			"level": "INFO", "msg": "api request", "request_id": ok.Header().Get("X-Request-Id"), "status": 200.0,
			"addr": "10.0.0.9:5555", "route": "GET /v1/alerts", "actor": "key:truc-1/script-1",
		},
		{
			"level": "INFO", "msg": "api request", "request_id": denied.Header().Get("X-Request-Id"), "status": 401.0,
			"addr": "10.0.0.9:5555", "route": "GET /v1/alerts", "actor": "",
		},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("log (-muốn +nhận):\n%s", diff)
	}
	if s := logs.String(); strings.Contains(s, token) || strings.Contains(s, wrong) || strings.Contains(s, "client-forged") {
		t.Errorf("log chứa token hoặc request id của client: %s", s)
	}
}

// TestNewHandler_RejectsConfig: thiếu chỗ ghi lần bị từ chối thì không dựng được.
func TestNewHandler_RejectsConfig(t *testing.T) {
	t.Parallel()
	_, err := api.NewHandler(api.HandlerConfig{Alerts: &fakeStore{}, Triage: &fakeStore{}, Log: slog.New(slog.DiscardHandler)})
	if err == nil || !strings.Contains(err.Error(), "Denials") {
		t.Errorf("New = %v, muốn lỗi nêu Denials", err)
	}
}
