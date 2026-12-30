package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/query"
)

// Seam: các đường /v1/rules qua api.Handler, với kho luật giả. Phần ghi PostgreSQL và kiểm toán thật ở
// rules_integration_test.go.

// fakeRules là api.Rules giả.
type fakeRules struct {
	rules  []detect.Stored
	health map[string]detect.Health
	err    error // lỗi Update trả về
	calls  []string
}

// Health cài api.Rules.
func (f *fakeRules) Health(context.Context) (map[string]detect.Health, error) { return f.health, nil }

// List cài api.Rules.
func (f *fakeRules) List(context.Context) ([]detect.Stored, error) {
	f.calls = append(f.calls, "list")
	return f.rules, nil
}

// Get cài api.Rules.
func (f *fakeRules) Get(_ context.Context, id string) (detect.Stored, []detect.Revision, error) {
	f.calls = append(f.calls, "get "+id)
	for _, r := range f.rules {
		if r.ID == id {
			return r, []detect.Revision{{Version: r.Version, Author: r.Author, Source: r.Source, CreatedAt: r.UpdatedAt}}, nil
		}
	}
	return detect.Stored{}, nil, detect.ErrNoRule
}

// Update cài api.Rules.
func (f *fakeRules) Update(_ context.Context, by api.Caller, id string, data []byte) (detect.Change, error) {
	f.calls = append(f.calls, fmt.Sprintf("update %s by %s: %d byte", id, by.Actor, len(data)))
	if f.err != nil {
		return detect.Change{}, f.err
	}
	return detect.Change{From: 1, To: 2}, nil
}

// Create cài api.Rules.
func (f *fakeRules) Create(_ context.Context, by api.Caller, data []byte) (string, error) {
	f.calls = append(f.calls, fmt.Sprintf("create by %s: %d byte", by.Actor, len(data)))
	if f.err != nil {
		return "", f.err
	}
	return "moi", nil
}

// SetMode cài api.Rules.
func (f *fakeRules) SetMode(_ context.Context, by api.Caller, id string, to detect.Mode, _ int32) (detect.Switch, error) {
	f.calls = append(f.calls, fmt.Sprintf("mode %s to %s by %s", id, to, by.Actor))
	if f.err != nil {
		return detect.Switch{}, f.err
	}
	return detect.Switch{Change: detect.Change{From: 1, To: 2}, From: detect.ModeAlert}, nil
}

// storedRule là một luật như bảng giữ nó.
func storedRule(id string) detect.Stored {
	at := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	return detect.Stored{
		ID: id, Version: 1, Mode: "alert", ModeSince: time.Unix(0, 0), UpdatedAt: at, Author: "siemctl",
		Source: "id: " + id + "\nversion: 1\nname: Dò mật khẩu\nseverity: high\nmode: alert\nevery: 1m\nwindow: 5m\n" +
			"entity: [src_endpoint.ip]\nquery: '* | stats count() as n by src_endpoint.ip | where n > 3'\n",
	}
}

// rulesHandler dựng cổng có kho luật f, người gọi là who.
func rulesHandler(t *testing.T, f *fakeRules, who auth.Principal, denials *fakeDenials) http.Handler {
	t.Helper()
	return newHandler(t, &fakeStore{}, func(c *api.HandlerConfig) {
		c.Rules = f
		c.Denials = denials
		c.Session = func(*http.Request) (auth.Principal, error) { return who, nil }
	})
}

// builtin trả người mang vai trò dựng sẵn role.
func builtin(login, role string) auth.Principal {
	return auth.UserPrincipal(auth.User{Login: login}, auth.NewRole(role, nil, nil, true))
}

// ruleRequest gọi method target với thân body bằng phiên của người đã đặt ở handler.
func ruleRequest(t *testing.T, h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, newRequest(t, method, target, strings.NewReader(body)))
	return w
}

// TestRules_Read: danh sách và chi tiết cho đủ thứ người viết luật cần, gồm nguyên văn và mọi phiên bản.
func TestRules_Read(t *testing.T) {
	t.Parallel()
	broken := storedRule("hong")
	broken.Source = strings.Replace(broken.Source, "stats count()", "stats nope()", 1)
	at := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	f := &fakeRules{rules: []detect.Stored{storedRule("do-mat-khau"), broken}, health: map[string]detect.Health{
		"do-mat-khau": {
			State: detect.HealthPartial, LastRun: at, LastOK: at, LastMatch: at, PartialAt: at, Matches: 8, EmptyEntities: 2,
			Gaps: []detect.HealthGap{{Cause: "cut", Reason: "too_many_results", From: at, To: at.Add(5 * time.Minute)}},
		},
		"hong": {State: detect.HealthBroken, LastRun: at, Error: "query-error", ErrorSince: at},
	}}
	h := rulesHandler(t, f, builtin("truc-1", auth.RoleAnalyst), &fakeDenials{})

	w := ruleRequest(t, h, http.MethodGet, "/v1/rules", "")
	var list struct{ Rules []map[string]any }
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || w.Code != http.StatusOK || len(list.Rules) != 2 {
		t.Fatalf("GET /v1/rules = %d %s", w.Code, w.Body)
	}
	want := map[string]any{
		"rule_id": "do-mat-khau", "version": 1.0, "name": "Dò mật khẩu", "severity": "high", "mode": "alert", "every": "1m0s",
		"window": "5m0s", "entity": []any{"src_endpoint.ip"}, "mode_since": "1970-01-01T00:00:00Z",
		"updated_at": "2026-12-28T09:00:00Z", "updated_by": "siemctl",
		"health": map[string]any{
			"state": "partial", "last_run_at": "2026-12-28T09:00:00Z", "last_ok_at": "2026-12-28T09:00:00Z",
			"last_match_at": "2026-12-28T09:00:00Z", "partial_at": "2026-12-28T09:00:00Z", "matches": 8.0,
			"empty_entity": map[string]any{"ratio": 0.25, "sample": 8.0},
			"gaps":         []any{map[string]any{"kind": "cut", "reason": "too_many_results", "from": "2026-12-28T09:00:00Z", "to": "2026-12-28T09:05:00Z"}},
		},
	}
	if diff := cmp.Diff(want, list.Rules[0]); diff != "" {
		t.Errorf("luật (-muốn +nhận):\n%s", diff)
	}
	// Luật chưa khớp gì thì không có tỉ lệ nào để nói: không cỡ mẫu thì không có ô đó.
	bad := map[string]any{
		"state": "broken", "last_run_at": "2026-12-28T09:00:00Z", "error": "query-error", "error_since": "2026-12-28T09:00:00Z",
		"matches": 0.0, "gaps": []any{},
	}
	if diff := cmp.Diff(bad, list.Rules[1]["health"]); diff != "" {
		t.Errorf("sức khoẻ luật hỏng (-muốn +nhận):\n%s", diff)
	}
	if got, _ := list.Rules[1]["broken"].(string); !strings.Contains(got, "nope") {
		t.Errorf("luật hỏng = %v, muốn nói vì sao", list.Rules[1])
	}

	w = ruleRequest(t, h, http.MethodGet, "/v1/rules/do-mat-khau", "")
	var one struct {
		RuleID   string `json:"rule_id"`
		Source   string `json:"source"`
		Versions []struct {
			Version int32  `json:"version"`
			Author  string `json:"author"`
			Source  string `json:"source"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &one); err != nil || w.Code != http.StatusOK {
		t.Fatalf("GET một luật = %d %s", w.Code, w.Body)
	}
	if one.RuleID != "do-mat-khau" || one.Source != f.rules[0].Source || len(one.Versions) != 1 || one.Versions[0].Author != "siemctl" {
		t.Errorf("chi tiết = %+v", one)
	}
	for _, id := range []string{"khong-co", "KHONG-DUNG-DANG"} {
		wantProblem(t, ruleRequest(t, h, http.MethodGet, "/v1/rules/"+id, ""), http.StatusNotFound, "not-found")
	}
}

// TestRules_Update: admin sửa được; lỗi của tệp là 400 kèm dòng và khoá, bản lệch là 409, luật không có là 404.
func TestRules_Update(t *testing.T) {
	t.Parallel()
	admin := builtin("qt-1", auth.RoleAdmin)
	f := &fakeRules{rules: []detect.Stored{storedRule("a")}}
	h := rulesHandler(t, f, admin, &fakeDenials{})

	w := ruleRequest(t, h, http.MethodPut, "/v1/rules/a", "id: a\n")
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"rule_id":"a","version":2,"previous_version":1}` {
		t.Errorf("PUT = %d %s", w.Code, w.Body)
	}
	if diff := cmp.Diff([]string{"get a", "update a by qt-1: 6 byte"}, f.calls); diff != "" {
		t.Errorf("lời gọi (-muốn +nhận):\n%s", diff)
	}

	_, parseErr := detect.Parse("a.yaml", []byte("id: a\nversion: 2\nname: A\nseverity: low\nmode: alert\nevery: 1m\nwindow: 5m\nentity: [user.name]\nquery: '* | head 1'\nthreshold: 1\n"))
	f.err = &detect.InvalidError{Err: parseErr}
	w = ruleRequest(t, h, http.MethodPut, "/v1/rules/a", "x")
	wantProblem(t, w, http.StatusBadRequest, "invalid-rule")
	var p struct {
		Errors []struct {
			Line         int
			Key, Message string
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range p.Errors {
		got = append(got, fmt.Sprintf("%d %s", e.Line, e.Key))
	}
	if diff := cmp.Diff([]string{"9 query", "10 threshold"}, got); diff != "" {
		t.Errorf("chỗ sai (-muốn +nhận):\n%s", diff)
	}

	for _, tc := range []struct {
		err    error
		status int
		kind   string
	}{
		{&detect.VersionError{Current: 3}, http.StatusConflict, "conflict"},
		{detect.ErrNoRule, http.StatusNotFound, "not-found"},
		{&detect.InvalidError{Err: fmt.Errorf("a.yaml: file is empty")}, http.StatusBadRequest, "invalid-rule"},
	} {
		f.err = tc.err
		wantProblem(t, ruleRequest(t, h, http.MethodPut, "/v1/rules/a", "x"), tc.status, tc.kind)
	}
	f.err, f.calls = nil, nil
	wantProblem(t, ruleRequest(t, h, http.MethodPut, "/v1/rules/a", strings.Repeat("x", detect.MaxFileBytes+1)), http.StatusBadRequest, "invalid-rule")
	wantProblem(t, ruleRequest(t, h, http.MethodPut, "/v1/rules/khong-co", "x"), http.StatusNotFound, "not-found")
}

// TestRules_PublishRequired_T56: sửa một luật đang canh đòi rules.publish. analyst bị từ chối bằng 403 và để lại dấu
// trong kiểm toán; vai trò chỉ xem vài nguồn không bao giờ có rules.publish.
func TestRules_PublishRequired_T56(t *testing.T) {
	t.Parallel()
	for name, who := range map[string]auth.Principal{
		"analyst": builtin("truc-1", auth.RoleAnalyst),
		"admin bị giới hạn nguồn": auth.UserPrincipal(auth.User{Login: "truc-1"},
			auth.NewRole(auth.RoleAdmin, nil, []string{"bastion"}, true)),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := &fakeRules{rules: []detect.Stored{storedRule("a")}}
			denials := &fakeDenials{}
			h := rulesHandler(t, f, who, denials)
			wantProblem(t, ruleRequest(t, h, http.MethodPut, "/v1/rules/a", "x"), http.StatusForbidden, "forbidden")
			if diff := cmp.Diff([]string{"get a"}, f.calls); diff != "" {
				t.Errorf("kho bị ghi khi từ chối (-muốn +nhận):\n%s", diff)
			}
			var got []string
			for _, e := range denials.got {
				got = append(got, e.Actor+" "+e.Action+" "+e.Object)
			}
			if diff := cmp.Diff([]string{"truc-1 rule.update a"}, got); diff != "" {
				t.Errorf("dòng bị từ chối (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// TestRules_AbsenceWarning_TD16: lưu luật "ít hơn N" thì câu trả lời kèm lời nhắc máy im hẳn không được thấy; lưu luật
// "nhiều hơn N" (TestRules_Create_T56) thì không có khoá warnings.
func TestRules_AbsenceWarning_TD16(t *testing.T) {
	t.Parallel()
	less := strings.Replace(newRule("draft"), "n > 3", "n < 3", 1)
	f := &fakeRules{rules: []detect.Stored{storedRule("a")}}
	h := rulesHandler(t, f, builtin("qt-1", auth.RoleAdmin), &fakeDenials{})
	for _, tc := range []struct{ method, path string }{{http.MethodPost, "/v1/rules"}, {http.MethodPut, "/v1/rules/a"}} {
		var out struct {
			Warnings []string `json:"warnings"`
		}
		w := ruleRequest(t, h, tc.method, tc.path, less)
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s: %d %s", tc.method, w.Code, w.Body)
		}
		if len(out.Warnings) != 1 || !strings.Contains(out.Warnings[0], "sends nothing is not noticed") {
			t.Errorf("%s: warnings = %q", tc.method, out.Warnings)
		}
	}
}

// newRule là YAML của một luật mới ở chế độ mode.
func newRule(mode string) string {
	return "id: moi\nversion: 1\nname: Luật mới\nseverity: low\nmode: " + mode + "\nevery: 1m\nwindow: 5m\n" +
		"entity: [src_endpoint.ip]\nquery: '* | stats count() as n by src_endpoint.ip | where n > 3'\n"
}

// TestRules_DraftWithoutPublish_T56: người chỉ xem vài nguồn vẫn viết nháp: tạo được và sửa được luật đang là nháp,
// dù không bao giờ có rules.publish (G3A-5).
func TestRules_DraftWithoutPublish_T56(t *testing.T) {
	t.Parallel()
	who := auth.UserPrincipal(auth.User{Login: "truc-1"}, auth.NewRole(auth.RoleAnalyst, nil, []string{"bastion"}, true))
	draft := storedRule("a")
	draft.Mode, draft.Source = "draft", strings.Replace(draft.Source, "mode: alert", "mode: draft", 1)
	f, denials := &fakeRules{rules: []detect.Stored{draft}}, &fakeDenials{}
	h := rulesHandler(t, f, who, denials)
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/v1/rules", newRule("draft")},
		{http.MethodPut, "/v1/rules/a", "x"},
	} {
		want := http.StatusOK
		if tc.method == http.MethodPost {
			want = http.StatusCreated
		}
		if w := ruleRequest(t, h, tc.method, tc.path, tc.body); w.Code != want {
			t.Errorf("%s %s = %d %s", tc.method, tc.path, w.Code, w.Body)
		}
	}
	if len(f.calls) != 3 || len(denials.got) != 0 {
		t.Errorf("kho %v, từ chối %+v", f.calls, denials.got)
	}
}

// wantDenied đòi đúng một dòng "bị từ chối" nêu người, việc và luật.
func wantDenied(t *testing.T, d *fakeDenials, want string) {
	t.Helper()
	var got []string
	for _, e := range d.got {
		got = append(got, e.Actor+" "+e.Action+" "+e.Object)
	}
	if diff := cmp.Diff([]string{want}, got); diff != "" {
		t.Errorf("dòng bị từ chối (-muốn +nhận):\n%s", diff)
	}
}

// TestRules_Create_T56: analyst tạo được luật nháp; luật vào "chỉ ghi nhận" ngay đòi rules.publish, điều chỉ biết sau
// khi đọc thân. Phản hồi của luật mới không có previous_version.
func TestRules_Create_T56(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, role, mode string
		status           int
	}{
		{"analyst tạo nháp", auth.RoleAnalyst, "draft", http.StatusOK},
		{"analyst không ghi nhận được", auth.RoleAnalyst, "record", http.StatusForbidden},
		{"admin ghi nhận được", auth.RoleAdmin, "record", http.StatusOK},
		{"viewer không tạo được", auth.RoleViewer, "draft", http.StatusForbidden},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f, denials := &fakeRules{}, &fakeDenials{}
			h := rulesHandler(t, f, builtin("u-1", tt.role), denials)
			w := ruleRequest(t, h, http.MethodPost, "/v1/rules", newRule(tt.mode))
			if tt.status != http.StatusOK {
				wantProblem(t, w, tt.status, "forbidden")
				if len(f.calls) != 0 || len(denials.got) != 1 || denials.got[0].Action != api.ActionRuleCreate {
					t.Errorf("kho %v, từ chối %+v", f.calls, denials.got)
				}
				return
			}
			if w.Code != http.StatusCreated || strings.TrimSpace(w.Body.String()) != `{"rule_id":"moi","version":1}` {
				t.Errorf("POST = %d %s", w.Code, w.Body)
			}
			if len(f.calls) != 1 || !strings.HasPrefix(f.calls[0], "create by u-1: ") {
				t.Errorf("lời gọi = %v", f.calls)
			}
		})
	}
}

// TestRules_CreateRefused: tệp quá trần, mã đã có hay bảng đầy không tạo được gì và nói vì sao.
func TestRules_CreateRefused(t *testing.T) {
	t.Parallel()
	f := &fakeRules{}
	h := rulesHandler(t, f, builtin("qt-1", auth.RoleAdmin), &fakeDenials{})
	big := strings.Repeat("x", detect.MaxFileBytes+1)
	wantProblem(t, ruleRequest(t, h, http.MethodPost, "/v1/rules", big), http.StatusBadRequest, "invalid-rule")
	if len(f.calls) != 0 {
		t.Errorf("tệp quá trần vẫn tới kho: %v", f.calls)
	}
	for _, tc := range []struct {
		err    error
		status int
		kind   string
	}{
		{detect.ErrRuleExists, http.StatusConflict, "conflict"},
		{detect.ErrTooManyRules, http.StatusConflict, "conflict"},
		{&detect.InvalidError{Err: fmt.Errorf("rule.yaml: file is empty")}, http.StatusBadRequest, "invalid-rule"},
	} {
		f.err = tc.err
		wantProblem(t, ruleRequest(t, h, http.MethodPost, "/v1/rules", "x"), tc.status, tc.kind)
	}
}

// TestRules_Mode: đổi chế độ trả số bản và chế độ trước, sau; chuyển không có trong bảng là 409; thân sai là 400.
func TestRules_Mode(t *testing.T) {
	t.Parallel()
	f := &fakeRules{}
	h := rulesHandler(t, f, builtin("qt-1", auth.RoleAdmin), &fakeDenials{})
	w := ruleRequest(t, h, http.MethodPost, "/v1/rules/a/mode", `{"mode":"paused"}`)
	want := `{"rule_id":"a","version":2,"previous_version":1,"mode":"paused","previous_mode":"alert"}`
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != want {
		t.Errorf("đổi chế độ = %d %s", w.Code, w.Body)
	}
	if diff := cmp.Diff([]string{"mode a to paused by qt-1"}, f.calls); diff != "" {
		t.Errorf("lời gọi (-muốn +nhận):\n%s", diff)
	}

	f.calls = nil
	for _, body := range []string{``, `{"mode":"enabled"}`, `{"mode":"alert","x":1}`, `["alert"]`} {
		wantProblem(t, ruleRequest(t, h, http.MethodPost, "/v1/rules/a/mode", body), http.StatusBadRequest, "invalid-parameter")
	}
	wantProblem(t, ruleRequest(t, h, http.MethodPost, "/v1/rules/KHONG-DUNG-DANG/mode", `{"mode":"alert"}`), http.StatusNotFound, "not-found")
	if len(f.calls) != 0 {
		t.Errorf("thân sai vẫn tới kho: %v", f.calls)
	}

	f.err = &detect.ModeError{From: detect.ModeAlert, To: detect.ModeDraft}
	wantProblem(t, ruleRequest(t, h, http.MethodPost, "/v1/rules/a/mode", `{"mode":"draft"}`), http.StatusConflict, "conflict")
	f.err = detect.ErrNoRule
	wantProblem(t, ruleRequest(t, h, http.MethodPost, "/v1/rules/a/mode", `{"mode":"draft"}`), http.StatusNotFound, "not-found")
}

// TestRules_ModeNeedsPublish_T56: đổi chế độ đòi rules.publish, và vai trò chỉ xem vài nguồn không bao giờ có nó.
func TestRules_ModeNeedsPublish_T56(t *testing.T) {
	t.Parallel()
	for name, who := range map[string]auth.Principal{
		"analyst": builtin("truc-1", auth.RoleAnalyst),
		"admin bị giới hạn nguồn": auth.UserPrincipal(auth.User{Login: "truc-1"},
			auth.NewRole(auth.RoleAdmin, nil, []string{"bastion"}, true)),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, denials := &fakeRules{}, &fakeDenials{}
			h := rulesHandler(t, f, who, denials)
			wantProblem(t, ruleRequest(t, h, http.MethodPost, "/v1/rules/a/mode", `{"mode":"paused"}`), http.StatusForbidden, "forbidden")
			if len(f.calls) != 0 {
				t.Errorf("kho bị gọi khi từ chối: %v", f.calls)
			}
			wantDenied(t, denials, "truc-1 rule.mode a")
		})
	}
}

// TestRules_RawSampleRefused: lưu một luật có mẫu dòng thô mà parser không cho ra đúng điều mẫu nói thì 400 trước khi
// tới kho, ở cả đường tạo lẫn đường sửa. Không có bước này thì sửa câu trên web làm hỏng mẫu mà không ai hay, vì
// detect.Parse chỉ kiểm dạng của mẫu dòng thô.
func TestRules_RawSampleRefused(t *testing.T) {
	t.Parallel()
	const sample = "tests:\n  - match: {parser: sshd, raw: x}\n"
	edited := storedRule("do-mat-khau")
	for _, tt := range []struct {
		name, method, target, body string
	}{
		{"tạo", http.MethodPost, "/v1/rules", newRule("draft") + sample},
		{"sửa", http.MethodPut, "/v1/rules/do-mat-khau", strings.Replace(edited.Source, "version: 1", "version: 2", 1) + sample},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeRules{rules: []detect.Stored{edited}}
			h := newHandler(t, &fakeStore{}, func(c *api.HandlerConfig) {
				c.Rules = f
				c.Denials = &fakeDenials{}
				c.Samples = detect.Runner{Raw: func(detect.RawSample) ([]*query.Row, error) {
					return nil, errors.New("parser giả không đọc được")
				}}
				c.Session = func(*http.Request) (auth.Principal, error) { return builtin("qt-1", auth.RoleAdmin), nil }
			})
			w := ruleRequest(t, h, tt.method, tt.target, tt.body)
			wantProblem(t, w, http.StatusBadRequest, "invalid-rule")
			if !strings.Contains(w.Body.String(), "parser giả không đọc được") {
				t.Errorf("thân không nói mẫu nào trượt: %s", w.Body)
			}
			if slices.ContainsFunc(f.calls, func(c string) bool { return !strings.HasPrefix(c, "get ") }) {
				t.Errorf("luật vẫn tới kho: %v", f.calls)
			}
		})
	}
}
