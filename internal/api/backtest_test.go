package api_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/detect"
)

// Seam: POST /v1/rules/{id}/test qua api.Handler, với kho luật và hàng chờ tìm kiếm giả. Việc tính thử ở gói detect,
// việc chạy nền ở gói search.

// testHandler dựng cổng có kho luật f và hàng chờ s, người gọi là who.
func testHandler(t *testing.T, f *fakeRules, s *fakeSearches, who auth.Principal, denials *fakeDenials) http.Handler {
	t.Helper()
	return newHandler(t, &fakeStore{}, func(c *api.HandlerConfig) {
		c.Rules, c.Searches, c.Denials = f, s, denials
		c.Session = func(*http.Request) (auth.Principal, error) { return who, nil }
	})
}

// TestRules_Test: không gửi source thì thử bản đang lưu; gửi thì thử đúng tệp đó, kể cả khi luật chưa được lưu. Trả 202
// cùng địa chỉ của câu tìm, và phần việc đưa cho bộ tính là mã luật cùng tệp.
func TestRules_Test(t *testing.T) {
	t.Parallel()
	recording := storedRule("moi-ghi")
	recording.Mode, recording.ModeSince = "record", time.Now().Add(-24*time.Hour)
	long := storedRule("ghi-lau")
	long.Mode, long.ModeSince = "record", time.Now().Add(-8*24*time.Hour)
	unsaved := newRule("draft") // id: moi
	absent := strings.Replace(unsaved, "n > 3", "n < 3", 1)
	for _, tc := range []struct {
		name, id, body string
		source         string   // tệp mà bộ tính phải nhận
		warnings       []string // đoạn chữ phải có trong từng câu nhắc
	}{
		{name: "bản đang lưu", id: "a", body: `{"days":7}`, source: storedRule("a").Source},
		{name: "mới ghi nhận", id: "moi-ghi", body: `{"days":7}`, source: recording.Source, warnings: []string{"less than 7 days"}},
		{name: "ghi nhận đã lâu", id: "ghi-lau", body: `{"days":7}`, source: long.Source},
		{name: "bản chưa lưu của luật chưa có", id: "moi", body: `{"days":30,"source":` + quoted(t, unsaved) + `}`, source: unsaved},
		{
			name: "luật ít hơn N", id: "moi", body: `{"days":1,"source":` + quoted(t, absent) + `}`, source: absent,
			warnings: []string{"sends nothing is not noticed"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := &fakeSearches{}
			h := testHandler(t, &fakeRules{rules: []detect.Stored{storedRule("a"), recording, long}}, s, builtin("truc-1", auth.RoleAnalyst), &fakeDenials{})
			w := ruleRequest(t, h, http.MethodPost, "/v1/rules/"+tc.id+"/test", tc.body)
			if w.Code != http.StatusAccepted || w.Header().Get("Location") != "/v1/searches/"+searchID.String() {
				t.Fatalf("POST = %d %s, Location %q", w.Code, w.Body, w.Header().Get("Location"))
			}
			var job detect.BacktestJob
			if err := json.Unmarshal(s.tried.Job, &job); err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(detect.BacktestJob{RuleID: tc.id, Source: tc.source}, job); diff != "" {
				t.Errorf("phần việc (-muốn +nhận):\n%s", diff)
			}
			if s.tried.Rule != tc.id || !strings.Contains(s.tried.Query, "stats count()") {
				t.Errorf("câu đặt: luật %q, query %q", s.tried.Rule, s.tried.Query)
			}
			if len(s.tried.Warnings) != len(tc.warnings) {
				t.Fatalf("câu nhắc %q, muốn %d câu", s.tried.Warnings, len(tc.warnings))
			}
			for i, part := range tc.warnings {
				if !strings.Contains(s.tried.Warnings[i], part) {
					t.Errorf("câu nhắc %q không có %q", s.tried.Warnings[i], part)
				}
			}
		})
	}
}

// quoted viết s thành một chuỗi JSON.
func quoted(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestRules_TestRefused: tệp sai là 400 chỉ đúng chỗ như lúc lưu, số ngày ngoài 1..30 là 400, luật không có mà không gửi
// tệp là 404, và không trường hợp nào đặt được câu tìm.
func TestRules_TestRefused(t *testing.T) {
	t.Parallel()
	broken := strings.Replace(newRule("draft"), "severity: low", "severity: rất nặng", 1)
	for _, tc := range []struct {
		name, id, body string
		status         int
		kind           string
		asks           bool // số ngày là việc gói search kiểm, nên yêu cầu tới hàng chờ rồi mới bị từ chối
	}{
		{"tệp sai", "moi", `{"days":7,"source":` + quoted(t, broken) + `}`, http.StatusBadRequest, "invalid-rule", false},
		{"tệp của luật khác", "a", `{"days":7,"source":` + quoted(t, newRule("draft")) + `}`, http.StatusBadRequest, "invalid-rule", false},
		{"byte NUL", "moi", `{"days":7,"source":` + quoted(t, newRule("draft")+"# \x00") + `}`, http.StatusBadRequest, "invalid-rule", false},
		{"không có luật", "khong-co", `{"days":7}`, http.StatusNotFound, "not-found", false},
		{"thiếu số ngày", "a", `{}`, http.StatusBadRequest, "invalid-parameter", true},
		{"quá 30 ngày", "a", `{"days":31}`, http.StatusBadRequest, "invalid-parameter", true},
		{"trường lạ", "a", `{"days":7,"mode":"alert"}`, http.StatusBadRequest, "invalid-parameter", false},
		{"không phải JSON", "a", `days: 7`, http.StatusBadRequest, "invalid-parameter", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := &fakeSearches{}
			h := testHandler(t, &fakeRules{rules: []detect.Stored{storedRule("a")}}, s, builtin("truc-1", auth.RoleAnalyst), &fakeDenials{})
			w := ruleRequest(t, h, http.MethodPost, "/v1/rules/"+tc.id+"/test", tc.body)
			wantProblem(t, w, tc.status, tc.kind)
			if asked := slices.Contains(s.calls, "backtest"); asked != tc.asks || w.Header().Get("Location") != "" {
				t.Errorf("hàng chờ được gọi = %v, muốn %v; Location %q", asked, tc.asks, w.Header().Get("Location"))
			}
		})
	}
}

// TestRules_TestSeenNeedsAllSources_T89: luật đọc lịch sử lần đầu thấy không thử được bằng tài khoản chỉ đọc vài nguồn: trả
// 403 kèm lý do, ghi kiểm toán, và không đặt câu nào. Người đọc được mọi nguồn thì thử được.
func TestRules_TestSeenNeedsAllSources_T89(t *testing.T) {
	t.Parallel()
	const seen = `id: moi
version: 1
name: Tên miền mới
severity: low
mode: draft
every: 1m
window: 10m
entity: [query.hostname]
query: class_uid=4003 | lookup first_seen_domain query.hostname as fs | where fs.age < 86400 | stats count() by query.hostname
`
	body := `{"days":7,"source":` + quoted(t, seen) + `}`
	limited := auth.UserPrincipal(auth.User{Login: "gioi-han"},
		auth.NewRole("vai-web", []string{"events.search", "rules.draft", "rules.read"}, []string{"web-01"}, false))
	s, denials := &fakeSearches{}, &fakeDenials{}
	h := testHandler(t, &fakeRules{}, s, limited, denials)
	wantProblem(t, ruleRequest(t, h, http.MethodPost, "/v1/rules/moi/test", body), http.StatusForbidden, "forbidden")
	if len(s.calls) != 0 {
		t.Errorf("hàng chờ bị gọi: %v", s.calls)
	}
	wantDenied(t, denials, "gioi-han events.search moi")

	s = &fakeSearches{}
	h = testHandler(t, &fakeRules{}, s, builtin("truc-1", auth.RoleAnalyst), &fakeDenials{})
	if w := ruleRequest(t, h, http.MethodPost, "/v1/rules/moi/test", body); w.Code != http.StatusAccepted {
		t.Errorf("người đọc mọi nguồn: %d %s", w.Code, w.Body)
	}
}

// TestRules_TestNeedsSearch_T56: viết được nháp mà không được xem sự kiện thì không thử được: kết quả thử là số đếm trên
// sự kiện. Từ chối để lại dấu trong kiểm toán.
func TestRules_TestNeedsSearch_T56(t *testing.T) {
	t.Parallel()
	who := auth.UserPrincipal(auth.User{Login: "nhap-1"}, auth.NewRole("chi-viet", []string{"rules.draft", "rules.read"}, nil, false))
	s, denials := &fakeSearches{}, &fakeDenials{}
	h := testHandler(t, &fakeRules{rules: []detect.Stored{storedRule("a")}}, s, who, denials)
	wantProblem(t, ruleRequest(t, h, http.MethodPost, "/v1/rules/a/test", `{"days":7}`), http.StatusForbidden, "forbidden")
	if len(s.calls) != 0 {
		t.Errorf("hàng chờ bị gọi: %v", s.calls)
	}
	wantDenied(t, denials, "nhap-1 events.search a")
}
