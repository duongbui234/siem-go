package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/coverage"
	"github.com/duongbui234/siem-go/internal/detect"
)

// fakeCoverage là api.Coverage cho bài thử bảng đường: chỉ đếm lời gọi.
type fakeCoverage struct{ calls []string }

// Coverage cài api.Coverage.
func (f *fakeCoverage) Coverage(_ context.Context, by auth.Principal) (api.CoverageView, error) {
	f.calls = append(f.calls, by.Actor)
	return api.CoverageView{}, nil
}

// coverageRule dựng một luật của bảng ở chế độ mode, mang kỹ thuật technique, với bộ lọc filter.
func coverageRule(id, mode, technique, filter string) detect.Stored {
	return detect.Stored{
		ID: id, Version: 1, Mode: mode,
		Source: "id: " + id + "\nversion: 1\nname: Luật " + id + "\nseverity: high\nmode: " + mode + "\nevery: 1m\nwindow: 5m\n" +
			"technique: [" + technique + "]\nentity: [user.name]\nquery: '" + filter + " | stats count() as n by user.name | where n > 3'\n",
	}
}

// coverageDesk dựng bàn đọc trên bốn luật và một số đo tới until: nguồn bastion gửi đăng nhập, nguồn win gửi tạo tiến
// trình. Luật nháp và luật tạm dừng không được tính.
func coverageDesk(t *testing.T, until time.Time, fail error) *api.CoverageDesk {
	t.Helper()
	attack, err := coverage.LoadAttack(content.Attack)
	if err != nil {
		t.Fatal(err)
	}
	rules := &fakeRules{rules: []detect.Stored{
		coverageRule("dang-nhap", "alert", "T1110.001", "class_uid=3002"),
		coverageRule("tien-trinh", "record", "T1059", "class_uid=1007"),
		coverageRule("nhap", "draft", "T1105", "class_uid=1007"),
		coverageRule("tam-dung", "paused", "T1078", "class_uid=3002"),
	}}
	snapshot := func(context.Context) (api.CoverageSnapshot, error) {
		group := func(source string, class uint32) coverage.Group {
			return coverage.Group{SourceID: source, Parser: "p", Class: class, Fields: []string{"user.name"}, LastSeen: until}
		}
		return api.CoverageSnapshot{Until: until, Groups: []coverage.Group{group("bastion", 3002), group("win", 1007)}}, fail
	}
	return api.NewCoverageDesk(rules, snapshot, attack, slog.New(slog.DiscardHandler))
}

// technique trả kỹ thuật id của lượt đọc.
func technique(t *testing.T, v api.CoverageView, id string) api.CoverageTechnique {
	t.Helper()
	for _, x := range v.Grid.Techniques {
		if x.ID == id {
			return x
		}
	}
	t.Fatalf("lưới không có %s", id)
	return api.CoverageTechnique{}
}

// TestCoverageDesk: chỉ nguồn người xem đọc được mới làm một luật có dữ liệu, chỉ người có rules.read thấy tên luật, và
// số đo cũ, chưa có hay đọc hỏng thì là "chưa đo" chứ không phải "không có dữ liệu".
func TestCoverageDesk(t *testing.T) {
	t.Parallel()
	all := builtin("truc-1", auth.RoleAnalyst)
	bastion := auth.UserPrincipal(auth.User{Login: "truc-2"}, auth.NewRole(auth.RoleAnalyst, nil, []string{"bastion"}, true))
	viewer := builtin("xem-1", auth.RoleViewer)
	tests := []struct {
		name           string
		by             auth.Principal
		until          time.Time
		fail           error
		measured       bool
		login, process api.CoverageState
		names          bool
	}{
		{"mọi nguồn", all, time.Now(), nil, true, api.CoverageCovered, api.CoverageCovered, true},
		{"chỉ một nguồn", bastion, time.Now(), nil, true, api.CoverageCovered, api.CoverageNoData, true},
		{"không có rules.read", viewer, time.Now(), nil, true, api.CoverageCovered, api.CoverageCovered, false},
		{"số đo cũ", all, time.Now().Add(-2 * time.Hour), nil, false, api.CoverageUnmeasured, api.CoverageUnmeasured, true},
		{"chưa đo lần nào", all, time.Time{}, nil, false, api.CoverageUnmeasured, api.CoverageUnmeasured, true},
		{"đọc hỏng", all, time.Now(), errors.New("boom"), false, api.CoverageUnmeasured, api.CoverageUnmeasured, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v, err := coverageDesk(t, tt.until, tt.fail).Coverage(t.Context(), tt.by)
			if err != nil {
				t.Fatal(err)
			}
			if v.Measured != tt.measured || v.Rules != 2 {
				t.Errorf("Measured = %v, Rules = %d, muốn %v và 2 luật đang chạy", v.Measured, v.Rules, tt.measured)
			}
			login, process := technique(t, v, "T1110"), technique(t, v, "T1059")
			if login.State != tt.login || process.State != tt.process {
				t.Errorf("T1110 = %q, T1059 = %q, muốn %q và %q", login.State, process.State, tt.login, tt.process)
			}
			if len(login.Rules) != 1 || (login.Rules[0].Name != "") != tt.names || (login.Rules[0].ID != "") != tt.names {
				t.Errorf("luật của T1110 = %+v, muốn một luật, có tên = %v", login.Rules, tt.names)
			}
			// Kỹ thuật không có luật đang chạy thì trống, đo hay chưa.
			for _, id := range []string{"T1105", "T1078"} {
				if got := technique(t, v, id).State; got != api.CoverageNone {
					t.Errorf("%s = %q, muốn %q", id, got, api.CoverageNone)
				}
			}
		})
	}
}

// TestCoverage_REST: GET /v1/coverage trả giờ đo, bản quyền của bảng, trạng thái mỗi kỹ thuật và mã luật cho người có
// rules.read; chưa đo thì giờ đo và trạng thái của kỹ thuật có luật là null.
func TestCoverage_REST(t *testing.T) {
	t.Parallel()
	get := func(t *testing.T, until time.Time, by auth.Principal) map[string]any {
		t.Helper()
		h := newHandler(t, &fakeStore{}, func(c *api.HandlerConfig) {
			c.Coverage = coverageDesk(t, until, nil)
			c.Session = func(*http.Request) (auth.Principal, error) { return by, nil }
		})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, newRequest(t, http.MethodGet, "/v1/coverage", nil))
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusOK {
			t.Fatalf("GET /v1/coverage = %d %s", w.Code, w.Body)
		}
		return body
	}
	// row tìm kỹ thuật id trong phản hồi.
	row := func(t *testing.T, body map[string]any, id string) map[string]any {
		t.Helper()
		list, _ := body["techniques"].([]any)
		i := slices.IndexFunc(list, func(x any) bool { return x.(map[string]any)["id"] == id })
		if i < 0 {
			t.Fatalf("phản hồi không có %s", id)
		}
		return list[i].(map[string]any)
	}

	body := get(t, time.Now(), builtin("truc-1", auth.RoleAnalyst))
	attack, _ := body["attack"].(map[string]any)
	if body["measured_at"] == nil || attack["copyright"] == "" || body["rules"] != float64(2) {
		t.Errorf("measured_at = %v, attack = %v, rules = %v", body["measured_at"], attack, body["rules"])
	}
	if got := row(t, body, "T1110.001"); got["state"] != "covered" || got["rules"] != float64(1) ||
		!slices.Equal(got["rule_ids"].([]any), []any{"dang-nhap"}) {
		t.Errorf("T1110.001 = %v", got)
	}

	body = get(t, time.Time{}, builtin("xem-1", auth.RoleViewer))
	if body["measured_at"] != nil {
		t.Errorf("measured_at = %v, muốn null", body["measured_at"])
	}
	got := row(t, body, "T1110")
	if _, has := got["rule_ids"]; has || got["state"] != nil || got["rules"] != float64(1) {
		t.Errorf("T1110 chưa đo, người xem = %v, muốn state null và không mã luật", got)
	}
}
