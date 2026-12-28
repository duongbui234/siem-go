package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/detect"
)

// Seam: ba đường /v1/exceptions qua api.Handler, với kho giả. Phần ghi PostgreSQL và kiểm toán thật ở
// audit_integration_test.go.

// fakeExceptions là api.Exceptions giả.
type fakeExceptions struct {
	list  []detect.Exception
	err   error // lỗi các lần ghi trả về
	calls []string
}

// List cài api.Exceptions.
func (f *fakeExceptions) List(context.Context) ([]detect.Exception, error) {
	f.calls = append(f.calls, "list")
	return f.list, nil
}

// Create cài api.Exceptions.
func (f *fakeExceptions) Create(_ context.Context, by api.Caller, in detect.NewException) (uuid.UUID, error) {
	f.calls = append(f.calls, fmt.Sprintf("create by %s: %q %q %q %s", by.Actor, in.RuleID, in.Condition, in.Reason,
		in.ExpiresAt.UTC().Format(time.RFC3339)))
	if f.err != nil {
		return uuid.Nil, f.err
	}
	return uuid.UUID{15: 9}, nil
}

// Disable cài api.Exceptions.
func (f *fakeExceptions) Disable(_ context.Context, by api.Caller, id uuid.UUID) error {
	f.calls = append(f.calls, fmt.Sprintf("disable %s by %s", id, by.Actor))
	return f.err
}

// exceptionsHandler dựng cổng có kho ngoại lệ f, người gọi là who.
func exceptionsHandler(t *testing.T, f *fakeExceptions, who auth.Principal, denials *fakeDenials) http.Handler {
	t.Helper()
	h, err := api.NewHandler(api.HandlerConfig{
		Alerts: &fakeStore{}, Triage: &fakeStore{}, Exceptions: f, Denials: denials, Log: slog.New(slog.DiscardHandler),
		Session: func(*http.Request) (auth.Principal, error) { return who, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// limited trả người mang vai trò dựng sẵn role nhưng chỉ xem nguồn bastion.
func limited(login, role string) auth.Principal {
	return auth.UserPrincipal(auth.User{Login: login}, auth.NewRole(role, nil, []string{"bastion"}, true))
}

// TestExceptions_List: danh sách cho biết cái nào còn chặn; người chỉ xem vài nguồn không đọc được, vì điều kiện có thể
// chép giá trị từ log.
func TestExceptions_List(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	off := at.Add(time.Minute)
	f := &fakeExceptions{list: []detect.Exception{
		{ID: uuid.UUID{15: 1}, RuleID: "do-mat-khau", Condition: "src_endpoint.ip=10.0.0.7", Reason: "máy quét", Author: "truc-1", CreatedAt: at, ExpiresAt: time.Now().Add(time.Hour), Hits: 3, LastHitAt: &at},
		{ID: uuid.UUID{15: 2}, Condition: "user.name=sv", Reason: "tài khoản dịch vụ", Author: "qt-1", CreatedAt: at, ExpiresAt: time.Now().Add(time.Hour), DisabledAt: &off, DisabledBy: "qt-1"},
	}}
	w := ruleRequest(t, exceptionsHandler(t, f, builtin("truc-1", auth.RoleAnalyst), &fakeDenials{}), http.MethodGet, "/v1/exceptions", "")
	var out struct{ Exceptions []map[string]any }
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK || len(out.Exceptions) != 2 {
		t.Fatalf("GET = %d %s", w.Code, w.Body)
	}
	first, second := out.Exceptions[0], out.Exceptions[1]
	if first["active"] != true || first["rule_id"] != "do-mat-khau" || first["hits"] != 3.0 || second["active"] != false ||
		second["disabled_by"] != "qt-1" {
		t.Errorf("danh sách = %v", out.Exceptions)
	}
	if _, has := second["rule_id"]; has {
		t.Errorf("ngoại lệ cho mọi luật vẫn mang rule_id: %v", second)
	}

	f.calls = nil
	denials := &fakeDenials{}
	w = ruleRequest(t, exceptionsHandler(t, f, limited("truc-2", auth.RoleAnalyst), denials), http.MethodGet, "/v1/exceptions", "")
	wantProblem(t, w, http.StatusForbidden, "forbidden")
	if len(f.calls) != 0 || len(denials.got) != 1 {
		t.Errorf("kho %v, từ chối %+v", f.calls, denials.got)
	}
}

// TestExceptions_Create_T56: analyst xem được mọi nguồn tạo được; người chỉ xem vài nguồn và viewer thì không. Thiếu hạn,
// khoá lạ hay mã luật sai dạng là 400 và không tới kho.
func TestExceptions_Create_T56(t *testing.T) {
	t.Parallel()
	const body = `{"rule_id":"do-mat-khau","condition":"src_endpoint.ip=10.0.0.7","reason":"máy quét","expires_at":"2027-01-31T00:00:00Z"}`
	f := &fakeExceptions{}
	h := exceptionsHandler(t, f, builtin("truc-1", auth.RoleAnalyst), &fakeDenials{})
	w := ruleRequest(t, h, http.MethodPost, "/v1/exceptions", body)
	if w.Code != http.StatusCreated || strings.TrimSpace(w.Body.String()) != `{"exception_id":"00000000-0000-0000-0000-000000000009"}` {
		t.Errorf("POST = %d %s", w.Code, w.Body)
	}
	want := `create by truc-1: "do-mat-khau" "src_endpoint.ip=10.0.0.7" "máy quét" 2027-01-31T00:00:00Z`
	if diff := cmp.Diff([]string{want}, f.calls); diff != "" {
		t.Errorf("lời gọi (-muốn +nhận):\n%s", diff)
	}
	f.calls = nil
	for _, bad := range []string{
		``, `{"condition":"a","reason":"abc"}`, `{"condition":"a","reason":"abc","expires_at":"mai"}`,
		`{"condition":"a","reason":"abc","expires_at":"2027-01-31T00:00:00Z","x":1}`,
		`{"rule_id":"KHONG","condition":"a","reason":"abc","expires_at":"2027-01-31T00:00:00Z"}`,
	} {
		wantProblem(t, ruleRequest(t, h, http.MethodPost, "/v1/exceptions", bad), http.StatusBadRequest, "invalid-parameter")
	}
	if len(f.calls) != 0 {
		t.Errorf("thân sai vẫn tới kho: %v", f.calls)
	}
	for _, tc := range []struct {
		err    error
		status int
		kind   string
	}{
		{&detect.ExceptionError{Field: "condition", Msg: "x"}, http.StatusBadRequest, "invalid-parameter"},
		{detect.ErrNoRule, http.StatusBadRequest, "invalid-parameter"},
		{detect.ErrTooManyExceptions, http.StatusConflict, "conflict"},
	} {
		f.err = tc.err
		wantProblem(t, ruleRequest(t, h, http.MethodPost, "/v1/exceptions", body), tc.status, tc.kind)
	}

	for name, who := range map[string]auth.Principal{
		"viewer": builtin("xem-1", auth.RoleViewer), "admin bị giới hạn nguồn": limited("truc-1", auth.RoleAdmin),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, denials := &fakeExceptions{}, &fakeDenials{}
			w := ruleRequest(t, exceptionsHandler(t, f, who, denials), http.MethodPost, "/v1/exceptions", body)
			wantProblem(t, w, http.StatusForbidden, "forbidden")
			if len(f.calls) != 0 || len(denials.got) != 1 || denials.got[0].Action != api.ActionExceptionCreate {
				t.Errorf("kho %v, từ chối %+v", f.calls, denials.got)
			}
		})
	}
}

// TestExceptions_Disable: tắt trả 204 không thân; mã sai dạng hay không có là 404.
func TestExceptions_Disable(t *testing.T) {
	t.Parallel()
	f := &fakeExceptions{}
	h := exceptionsHandler(t, f, builtin("qt-1", auth.RoleAdmin), &fakeDenials{})
	const id = "01900000-0000-7000-8000-000000000001"
	w := ruleRequest(t, h, http.MethodDelete, "/v1/exceptions/"+id, "")
	if w.Code != http.StatusNoContent || w.Body.Len() != 0 {
		t.Errorf("DELETE = %d %s", w.Code, w.Body)
	}
	if diff := cmp.Diff([]string{"disable " + id + " by qt-1"}, f.calls); diff != "" {
		t.Errorf("lời gọi (-muốn +nhận):\n%s", diff)
	}
	for _, bad := range []string{"x", strings.ReplaceAll(id, "-", "")} {
		wantProblem(t, ruleRequest(t, h, http.MethodDelete, "/v1/exceptions/"+bad, ""), http.StatusNotFound, "not-found")
	}
	f.err = detect.ErrNoException
	wantProblem(t, ruleRequest(t, h, http.MethodDelete, "/v1/exceptions/"+id, ""), http.StatusNotFound, "not-found")
}
