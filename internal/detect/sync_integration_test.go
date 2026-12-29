//go:build integration

package detect_test

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/detect"
)

// syncRules chạy Sync bằng tài khoản quản trị, như "siemctl rule sync".
func syncRules(t *testing.T, admin *pgxpool.Pool, opts detect.SyncOptions, files ...string) (plan detect.SyncPlan) {
	t.Helper()
	var rules []detect.Rule
	for _, f := range files {
		rules = append(rules, parsed(t, f))
	}
	if err := inTx(t, admin, func(tx pgx.Tx) (err error) {
		plan, err = detect.Sync(t.Context(), tx, rules, "cli:test", opts)
		return err
	}); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	return plan
}

// recording là tệp của luật id ở chế độ record, chế độ mà sync nhận cho luật mới.
func recording(id string) string {
	return "id: " + id + "\nversion: 1\nname: Dò mật khẩu\nseverity: high\nmode: record\nevery: 1m\nwindow: 5m\n" +
		"entity: [src_endpoint.ip]\nquery: \"class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip | where lan >= 2\"\n"
}

// TestRuleSync_WebSide_T13: luật do Git quản thì hai đường ghi của web và REST từ chối; luật đã gỡ không đọc được, không
// tạo lại được từ web, không được gieo lại; siem_api không tự bỏ được dấu managed.
func TestRuleSync_WebSide_T13(t *testing.T) {
	t.Parallel()
	admin, api := catalog(t)
	syncRules(t, admin, detect.SyncOptions{}, recording("a"), recording("b"))

	edited := "id: a\nversion: 2\n" + recording("a")[len("id: a\nversion: 1\n"):]
	if _, err := save(t, api, "a", edited, "truc-1"); !errors.Is(err, detect.ErrManaged) {
		t.Errorf("Save luật do Git quản = %v, muốn ErrManaged", err)
	}
	err := inTx(t, api, func(tx pgx.Tx) error {
		_, err := detect.SetMode(t.Context(), tx, "a", detect.ModePaused, 0, "truc-1")
		return err
	})
	if !errors.Is(err, detect.ErrManaged) {
		t.Errorf("SetMode luật do Git quản = %v, muốn ErrManaged", err)
	}
	if _, err := api.Exec(t.Context(), "UPDATE siem.rules SET managed = false"); err == nil {
		t.Error("siem_api bỏ được dấu managed")
	}
	got, err := detect.Get(t.Context(), api, "a")
	if err != nil || !got.Managed || got.Version != 1 {
		t.Errorf("Get = %+v, %v", got, err)
	}

	plan := syncRules(t, admin, detect.SyncOptions{Prune: true}, recording("a"))
	if len(plan.Changes) != 1 || plan.Changes[0].Kind != detect.SyncRemove || plan.Changes[0].ID != "b" {
		t.Fatalf("kế hoạch = %+v", plan)
	}
	if _, err := detect.Get(t.Context(), api, "b"); !errors.Is(err, detect.ErrNoRule) {
		t.Errorf("Get luật đã gỡ = %v, muốn ErrNoRule", err)
	}
	rules, err := detect.List(t.Context(), api)
	if err != nil || len(rules) != 1 || rules[0].ID != "a" {
		t.Errorf("List = %+v, %v", rules, err)
	}
	health, err := detect.ReadHealth(t.Context(), api)
	if _, ok := health["b"]; ok || err != nil {
		t.Errorf("ReadHealth còn luật đã gỡ: %v, %v", health, err)
	}
	if _, err := save(t, api, "b", recording("b"), "truc-1"); !errors.Is(err, detect.ErrNoRule) {
		t.Errorf("Save luật đã gỡ = %v, muốn ErrNoRule", err)
	}
	if _, _, err := create(t, api, recording("b")); !errors.Is(err, detect.ErrRuleRemoved) {
		t.Errorf("Create mã đã gỡ = %v, muốn ErrRuleRemoved", err)
	}
	if again := seed(t, admin, recording("b")); len(again.Added) != 0 || len(again.Differing) != 0 {
		t.Errorf("gieo lại luật đã gỡ = %+v, muốn bỏ qua", again)
	}
}
