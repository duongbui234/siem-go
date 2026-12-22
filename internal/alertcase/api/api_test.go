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
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/mini-siem/internal/alertcase/api"
	"github.com/duongbui234/mini-siem/internal/alertcase/store"
	"github.com/duongbui234/mini-siem/internal/platform/logging"
	"github.com/duongbui234/mini-siem/internal/tenant"
)

// Seam: api.Handler với kho giả ở interface của gói api (LLD 06-7 mục 9). SQL thật và cách ly
// tenant trong kho đã có ở test integration của store và của target.

const (
	token   = "test-only-token-0123456789abcdef" // 32 ký tự
	alertID = "b2112e3434e29b0b33c4fd55bbdccb96a972e848b6f0e1d61592ef497eac352b"
)

// fakeStore trả alerts theo đúng luật của store.List (đứng sau after, tối đa limit) và ghi lại
// mọi lời gọi để test thấy kho có bị chạm hay không.
type fakeStore struct {
	alerts []store.Alert
	err    error
	block  bool // chờ tới khi ctx hết hạn, như PostgreSQL treo
	calls  []call
}

type call struct {
	Tenant string
	After  store.Position
	Limit  int
}

func (f *fakeStore) List(ctx context.Context, t tenant.ID, after store.Position, limit int) ([]store.Alert, error) {
	f.calls = append(f.calls, call{t.String(), after, limit})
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
			if a.CreatedAt.Equal(after.CreatedAt) && a.AlertID == after.AlertID {
				rest = f.alerts[i+1:]
			}
		}
	}
	return rest[:min(limit, len(rest))], nil
}

func newHandler(t *testing.T, f *fakeStore, edit ...func(*api.Config)) http.Handler {
	t.Helper()
	cfg := api.Config{Token: token, Tenant: "acme", Alerts: f, Log: slog.New(slog.DiscardHandler)}
	for _, e := range edit {
		e(&cfg)
	}
	h, err := api.New(cfg)
	if err != nil {
		t.Fatalf("api.New: %v", err)
	}
	return h
}

func get(t *testing.T, h http.Handler, target string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	for _, e := range edit {
		e(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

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

func sampleAlerts(n int) []store.Alert {
	out := make([]store.Alert, n)
	for i := range out {
		out[i] = store.Alert{
			AlertID:   fmt.Sprintf("%064x", n-i),
			Severity:  store.SeverityLow,
			CreatedAt: time.Date(2026, 11, 25, 10, 0, 0, (n-i)*1000, time.UTC),
		}
	}
	return out
}

// Phản hồi đúng từng byte ý nghĩa của ví dụ trong LLD 06-7 mục 3.2.
func TestListAlerts_JSON(t *testing.T) {
	t.Parallel()
	hcm := time.FixedZone("+07", 7*3600) // pgx trả giờ theo múi giờ máy; JSON vẫn phải là UTC
	f := &fakeStore{alerts: []store.Alert{
		{
			AlertID: alertID, RuleID: "ssh-bruteforce", RuleVersion: 3, RuleName: "SSH brute force",
			Origin: "scheduled_rule", Severity: store.SeverityHigh, RiskScore: 60, EntityKey: "ip:45.9.1.2",
			WindowStart:    time.Date(2026, 11, 25, 17, 0, 0, 0, hcm),
			FirstEventTime: time.Date(2026, 11, 25, 17, 0, 3, 120_000_000, hcm),
			LastEventTime:  time.Date(2026, 11, 25, 17, 1, 41, 0, hcm),
			EventCount:     12, HitCount: 1,
			SampleEventIDs:  []string{"675b1b9cc1722078e1e30a469d45718f"},
			Fields:          map[string]string{"src_ip": "45.9.1.2"},
			MITRETechniques: []string{"T1110"}, MITRETactics: []string{"TA0006"},
			DetectedAt: time.Date(2026, 11, 25, 17, 2, 0, 0, hcm),
			CreatedAt:  time.Date(2026, 11, 25, 17, 2, 0, 412_345_000, hcm),
			UpdatedAt:  time.Date(2026, 11, 25, 17, 2, 0, 412_345_000, hcm),
		},
		{AlertID: strings.Repeat("0", 64), Severity: store.SeverityInfo}, // mọi mảng nil
	}}
	w := get(t, newHandler(t, f), "/v1/alerts")
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("GET = %d %s %s", w.Code, w.Header().Get("Content-Type"), w.Body)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, muốn no-store", cc)
	}
	var got struct {
		Alerts     []map[string]any `json:"alerts"`
		NextCursor *string          `json:"next_cursor"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if got.NextCursor == nil || *got.NextCursor != "" || len(got.Alerts) != 2 {
		t.Fatalf("phản hồi = %s; muốn 2 cảnh báo, next_cursor rỗng", w.Body)
	}
	want := map[string]any{
		"alert_id": alertID, "tenant_id": "acme", "rule_id": "ssh-bruteforce", "rule_version": 3.0,
		"rule_name": "SSH brute force", "origin": "scheduled_rule", "origin_ref": "", "severity": "high",
		"risk_score": 60.0, "entity_key": "ip:45.9.1.2", "window_start": "2026-11-25T10:00:00.000Z",
		"first_event_time": "2026-11-25T10:00:03.120Z", "last_event_time": "2026-11-25T10:01:41.000Z",
		"event_count": 12.0, "hit_count": 1.0, "sample_event_ids": []any{"675b1b9cc1722078e1e30a469d45718f"},
		"fields": map[string]any{"src_ip": "45.9.1.2"}, "mitre_techniques": []any{"T1110"},
		"mitre_tactics": []any{"TA0006"}, "detected_at": "2026-11-25T10:02:00.000Z",
		"created_at": "2026-11-25T10:02:00.412Z", "updated_at": "2026-11-25T10:02:00.412Z",
	}
	if diff := cmp.Diff(want, got.Alerts[0]); diff != "" {
		t.Errorf("cảnh báo (-muốn +nhận):\n%s", diff)
	}
	for _, k := range []string{"sample_event_ids", "mitre_techniques", "mitre_tactics"} {
		if v, ok := got.Alerts[1][k].([]any); !ok || len(v) != 0 {
			t.Errorf("%s rỗng ra %v, muốn []", k, got.Alerts[1][k])
		}
	}
	if v, ok := got.Alerts[1]["fields"].(map[string]any); !ok || len(v) != 0 {
		t.Errorf("fields rỗng ra %v, muốn {}", got.Alerts[1]["fields"])
	}
}

// Tenant chưa có cảnh báo: mảng rỗng chứ không phải null.
func TestListAlerts_Empty(t *testing.T) {
	t.Parallel()
	w := get(t, newHandler(t, &fakeStore{}), "/v1/alerts")
	if got := strings.TrimSpace(w.Body.String()); w.Code != http.StatusOK || got != `{"alerts":[],"next_cursor":""}` {
		t.Errorf("GET = %d %s", w.Code, got)
	}
}

// F-03: thiếu hay sai token thì 401 trước mọi kiểm khác, và kho không bị chạm.
func TestUnauthenticated_F03(t *testing.T) {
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
		{"tham số sai không lộ là sai", "/v1/alerts?limit=x&tenant=globex", auth("Bearer x")},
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
			if len(f.calls) != 0 {
				t.Errorf("kho bị gọi %d lần khi chưa xác thực", len(f.calls))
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
		{"con trỏ rác", "/v1/alerts?cursor=abc", nil, 400, "invalid-cursor"},
		{"con trỏ không phải base64", "/v1/alerts?cursor=%21%21", nil, 400, "invalid-cursor"},
		{"tenant khác", "/v1/alerts?tenant=globex", nil, 403, "tenant-forbidden"},
		{"tenant của mình lẫn tenant khác", "/v1/alerts?tenant=acme&tenant=globex", nil, 403, "tenant-forbidden"},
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
			if tt.status == 405 && w.Header().Get("Allow") != "GET" {
				t.Errorf("Allow = %q, muốn GET", w.Header().Get("Allow"))
			}
		})
	}
}

// Kho luôn được hỏi bằng tenant của token, và hỏi dư một dòng để biết còn trang sau không.
func TestQueriesStoreWithTokenTenant_F03(t *testing.T) {
	t.Parallel()
	for target, limit := range map[string]int{
		"/v1/alerts":                       50,
		"/v1/alerts?limit=1":               1,
		"/v1/alerts?limit=500&tenant=acme": 500,
	} {
		f := &fakeStore{}
		w := get(t, newHandler(t, f), target)
		if diff := cmp.Diff([]call{{Tenant: "acme", Limit: limit + 1}}, f.calls); w.Code != 200 || diff != "" {
			t.Errorf("GET %s = %d, lời gọi kho (-muốn +nhận):\n%s", target, w.Code, diff)
		}
	}
}

type page struct {
	Alerts []struct {
		AlertID string `json:"alert_id"`
	} `json:"alerts"`
	NextCursor string `json:"next_cursor"`
}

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
		want = append(want, a.AlertID)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("mọi trang (-muốn +nhận):\n%s", diff)
	}
	if len(f.calls) != 3 {
		t.Errorf("kho bị hỏi %d lần, muốn 3 trang", len(f.calls))
	}
}

// Con trỏ là dữ liệu client gửi lại: sửa một byte, dùng ở tenant khác hay quá 1 giờ đều bị từ chối.
func TestCursor_Rejected(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{7}, 32)
	withKey := func(c *api.Config) { c.CursorKey = key }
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
	t.Run("của tenant khác, cùng khoá ký", func(t *testing.T) {
		t.Parallel()
		globex := newHandler(t, &fakeStore{alerts: sampleAlerts(3)}, withKey, func(c *api.Config) { c.Tenant = "globex" })
		cur := getPage(t, globex, "/v1/alerts?limit=1").NextCursor
		f := &fakeStore{alerts: sampleAlerts(3)}
		wantProblem(t, get(t, newHandler(t, f, withKey), "/v1/alerts?cursor="+url.QueryEscape(cur)), 400, "invalid-cursor")
		if len(f.calls) != 0 {
			t.Error("kho bị chạm với con trỏ của tenant khác")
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

func TestStoreErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		err    error
		status int
		kind   string
		level  string
	}{
		{"PostgreSQL không tới được", &net.OpError{Op: "dial", Err: errors.New("refused")}, 503, "unavailable", "WARN"},
		{"thiếu bảng", &pgconn.PgError{Code: "42P01", Message: "relation secret_table does not exist"}, 500, "internal", "ERROR"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			h := newHandler(t, &fakeStore{err: tt.err}, func(c *api.Config) { c.Log = slog.New(slog.NewJSONHandler(&logs, nil)) })
			w := get(t, h, "/v1/alerts")
			wantProblem(t, w, tt.status, tt.kind)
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
	// Client bỏ đi giữa chừng không phải sự cố của mini-siem: không WARN, không ERROR.
	t.Run("client đóng kết nối", func(t *testing.T) {
		t.Parallel()
		var logs bytes.Buffer
		h := newHandler(t, &fakeStore{block: true}, func(c *api.Config) { c.Log = slog.New(slog.NewJSONHandler(&logs, nil)) })
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		get(t, h, "/v1/alerts", func(r *http.Request) { *r = *r.WithContext(ctx) })
		if s := logs.String(); !strings.Contains(s, `"status":499`) || strings.Contains(s, "WARN") || strings.Contains(s, "ERROR") {
			t.Errorf("log = %s; muốn một dòng INFO status 499", s)
		}
	})
}

// Mỗi yêu cầu một dòng log INFO đủ trường để truy vết; không có token (T-17), và request_id là
// của server chứ không phải của client.
func TestRequestLog_T17(t *testing.T) {
	t.Parallel()
	const wrong = "wrong-token-that-must-not-be-logged"
	var logs bytes.Buffer
	h := newHandler(t, &fakeStore{}, func(c *api.Config) { c.Log = slog.New(slog.NewJSONHandler(&logs, nil)) })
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
			"addr": "10.0.0.9:5555", "tenant_id": "acme",
		},
		{
			"level": "INFO", "msg": "api request", "request_id": denied.Header().Get("X-Request-Id"), "status": 401.0,
			"addr": "10.0.0.9:5555",
		},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("log (-muốn +nhận):\n%s", diff)
	}
	if s := logs.String(); strings.Contains(s, token) || strings.Contains(s, wrong) || strings.Contains(s, "client-forged") {
		t.Errorf("log chứa token hoặc request id của client: %s", s)
	}
}

func TestNew_RejectsConfig(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		edit func(*api.Config)
		want string
	}{
		"không có token":        {func(c *api.Config) { c.Token = "" }, "api_token"},
		"token 31 ký tự":        {func(c *api.Config) { c.Token = logging.Secret(token[:31]) }, "api_token"},
		"token có khoảng trắng": {func(c *api.Config) { c.Token = token + "\n" }, "api_token"},
		"không có tenant":       {func(c *api.Config) { c.Tenant = "" }, "api_tenant"},
		"tenant sai dạng":       {func(c *api.Config) { c.Tenant = "ACME Corp" }, "api_tenant"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := api.Config{Token: token, Tenant: "acme", Alerts: &fakeStore{}, Log: slog.New(slog.DiscardHandler)}
			tt.edit(&cfg)
			_, err := api.New(cfg)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("New = %v, muốn lỗi nêu %s", err, tt.want)
			}
			if err != nil && strings.Contains(err.Error(), token[:31]) {
				t.Errorf("lỗi lộ token: %v", err)
			}
		})
	}
}
