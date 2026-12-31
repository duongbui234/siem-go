package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/dashboard"
)

// fakeDashboards giả dịch vụ trang: trả một trang cố định và ghi lại mọi lời gọi.
type fakeDashboards struct {
	calls []dashboard.Request
	err   error
}

// page là trang một biến một ô mà dịch vụ giả có.
func (f *fakeDashboards) page() dashboard.Page {
	p, err := dashboard.Parse([]byte("id: thu\nname: Thử\nvars: [{name: may, label: máy, field: device.hostname}]\npanels:\n" +
		"  - {title: Tổng, viz: number, query: 'device.hostname=$may | stats count()', size: {w: 3, h: 2}}\n"))
	if err != nil {
		panic(err)
	}
	return p
}

// List trả trang đó như một trang đi kèm, hay f.err.
func (f *fakeDashboards) List(context.Context, auth.Principal) ([]dashboard.Listed, error) {
	if f.err != nil {
		return nil, f.err
	}
	p := f.page()
	return []dashboard.Listed{{ID: p.ID, Name: p.Name, Builtin: true, Openable: true, Vars: p.Vars, Panels: len(p.Panels)}}, nil
}

// Source trả tệp của trang giả với mã "thu", ErrNoPage cho mã khác, hay f.err.
func (f *fakeDashboards) Source(_ context.Context, _ auth.Principal, id string) (dashboard.File, error) {
	switch {
	case f.err != nil:
		return dashboard.File{}, f.err
	case id != "thu":
		return dashboard.File{}, dashboard.ErrNoPage
	}
	return dashboard.File{ID: id, Data: []byte(f.page().Source)}, nil
}

// View ghi yêu cầu rồi trả một ô có số và một ô hỏng, hay f.err.
func (f *fakeDashboards) View(_ context.Context, _ auth.Principal, req dashboard.Request, _ dashboard.Origin) (dashboard.Result, error) {
	f.calls = append(f.calls, req)
	if f.err != nil {
		return dashboard.Result{}, f.err
	}
	page := f.page()
	at := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	return dashboard.Result{
		Page: page, Earliest: "-24h", Latest: "now", Vars: map[string]string{"may": req.Vars["may"]},
		Panels: []dashboard.Panel{
			{
				Spec: page.Panels[0], Query: "* | stats count() as count", State: dashboard.StateDone, Columns: []string{"count"},
				Rows: [][]string{{"7"}}, At: at, From: at.Add(-24 * time.Hour), To: at,
			},
			{Spec: page.Panels[0], State: dashboard.StateFailed, ErrorCode: "limit-rows", ErrorText: "Too many events"},
		},
	}, nil
}

// dashboardHandler dựng cổng REST có các trang giả, người gọi là người trực.
func dashboardHandler(t *testing.T, f *fakeDashboards) http.Handler {
	t.Helper()
	who := auth.UserPrincipal(auth.User{Login: "truc-1"}, auth.NewRole(auth.RoleAnalyst, nil, nil, true))
	h, err := api.NewHandler(api.HandlerConfig{
		Alerts: &fakeStore{}, Triage: &fakeStore{}, Dashboards: f, Denials: &fakeDenials{}, Log: slog.New(slog.DiscardHandler),
		Session: func(*http.Request) (auth.Principal, error) { return who, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// getDash gọi một đường GET của h.
func getDash(t *testing.T, h http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, newRequest(t, http.MethodGet, path, nil))
	return w
}

// TestDashboards_Source: GET /v1/dashboards/{id}/source trả đúng tệp kiểu application/yaml; không có trang là 404,
// tham số lạ là 400, và không có đường ghi nào cho trang (ADR-0063).
func TestDashboards_Source(t *testing.T) {
	t.Parallel()
	f := &fakeDashboards{}
	h := dashboardHandler(t, f)
	w := getDash(t, h, "/v1/dashboards/thu/source")
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/yaml" || w.Body.String() != f.page().Source {
		t.Errorf("source = %d %q:\n%s", w.Code, w.Header().Get("Content-Type"), w.Body)
	}
	wantProblem(t, getDash(t, h, "/v1/dashboards/khac/source"), http.StatusNotFound, "not-found")
	wantProblem(t, getDash(t, h, "/v1/dashboards/thu/source?x=1"), http.StatusBadRequest, "invalid-parameter")
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, newRequest(t, method, "/v1/dashboards/thu", strings.NewReader("{}")))
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s /v1/dashboards/thu = %d, muốn 405", method, w.Code)
		}
	}
}

// TestDashboards_REST giữ hình JSON của hai đường và cách đọc tham số.
func TestDashboards_REST(t *testing.T) {
	t.Parallel()
	f := &fakeDashboards{}
	h := dashboardHandler(t, f)

	w := getDash(t, h, "/v1/dashboards")
	want := `{"dashboards":[{"id":"thu","name":"Thử","vars":[{"name":"may","label":"máy","field":"device.hostname"}],"panels":1}]}`
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != want {
		t.Errorf("danh sách = %d %s", w.Code, w.Body)
	}

	w = getDash(t, h, "/v1/dashboards/thu?earliest=-1h&latest=now&var.may=web1")
	if w.Code != http.StatusOK {
		t.Fatalf("trang = %d %s", w.Code, w.Body)
	}
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(got["panels"])
	if err != nil {
		t.Fatal(err)
	}
	wantPanels := `[{"at":"2026-12-30T09:00:00.000Z","columns":["count"],"from":"2026-12-29T09:00:00.000Z","query":"* | stats count() as count",` +
		`"rows":[["7"]],"size":{"h":2,"w":3},"state":"done","title":"Tổng","to":"2026-12-30T09:00:00.000Z","viz":"number"},` +
		`{"error":{"code":"limit-rows","detail":"Too many events"},"size":{"h":2,"w":3},"state":"failed","title":"Tổng","viz":"number"}]`
	if string(out) != wantPanels {
		t.Errorf("các ô =\n%s\nmuốn\n%s", out, wantPanels)
	}
	if len(f.calls) != 1 || f.calls[0].Page != "thu" || f.calls[0].Earliest != "-1h" || f.calls[0].Vars["may"] != "web1" {
		t.Errorf("yêu cầu tới dịch vụ = %+v", f.calls)
	}

	for _, path := range []string{
		"/v1/dashboards?x=1", "/v1/dashboards/thu?color=red", "/v1/dashboards/thu?earliest=-1h&earliest=-2h",
		"/v1/dashboards/thu?var.=x", "/v1/dashboards/thu?var.may=%zz", "/v1/dashboards/thu?a;b",
	} {
		wantProblem(t, getDash(t, h, path), http.StatusBadRequest, "invalid-parameter")
	}
	if len(f.calls) != 1 {
		t.Errorf("tham số sai vẫn tới dịch vụ: %d lời gọi", len(f.calls))
	}
}

// TestDashboards_Errors đổi từng lỗi của dịch vụ thành đúng mã.
func TestDashboards_Errors(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		err    error
		status int
		kind   string
	}{
		{"không có trang", dashboard.ErrNoPage, http.StatusNotFound, "not-found"},
		{"không được tìm", dashboard.ErrForbidden, http.StatusForbidden, "forbidden"},
		{"biến sai", &dashboard.InputError{Param: "var.may", Msg: "is longer than 1 KiB"}, http.StatusBadRequest, "invalid-parameter"},
		{"lỗi không tự hết", errors.New("boom"), http.StatusInternalServerError, "internal"},
		{"PostgreSQL chết", context.DeadlineExceeded, http.StatusServiceUnavailable, "unavailable"},
	} {
		f := &fakeDashboards{err: c.err}
		wantProblem(t, getDash(t, dashboardHandler(t, f), "/v1/dashboards/thu"), c.status, c.kind)
		if !slices.ContainsFunc(f.calls, func(r dashboard.Request) bool { return r.Page == "thu" }) {
			t.Errorf("%s: dịch vụ không được gọi", c.name)
		}
	}
}
