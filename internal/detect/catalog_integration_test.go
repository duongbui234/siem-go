//go:build integration

package detect_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: các hàm của bộ luật trong PostgreSQL (Seed, Save, List, Revisions, Loader) trên database đã migrate thật.

// ruleYAML là tệp của luật id, cùng câu với bruteForce, ở phiên bản version.
func ruleYAML(id string, version int, extra ...string) string {
	return fmt.Sprintf(`id: %s
version: %d
name: Dò mật khẩu
severity: high
mode: alert
every: 1m
window: 5m
entity: [src_endpoint.ip]
query: "class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip | where lan >= 2"
`, id, version) + strings.Join(extra, "")
}

// parsed đọc data, một tệp luật đúng.
func parsed(t *testing.T, data string) detect.Rule {
	t.Helper()
	r, err := detect.Parse("x.yaml", []byte(data))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return r
}

// inTx chạy do trong một giao dịch của pool, commit khi do không lỗi.
func inTx(t *testing.T, pool *pgxpool.Pool, do func(tx pgx.Tx) error) error {
	t.Helper()
	return pgx.BeginFunc(t.Context(), pool, do)
}

// seed gieo các tệp vào bảng bằng tài khoản quản trị, như siemctl migrate up.
func seed(t *testing.T, admin *pgxpool.Pool, files ...string) detect.Seeded {
	t.Helper()
	var rules []detect.Rule
	for _, f := range files {
		rules = append(rules, parsed(t, f))
	}
	var out detect.Seeded
	if err := inTx(t, admin, func(tx pgx.Tx) (err error) {
		out, err = detect.Seed(t.Context(), tx, rules)
		return err
	}); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	return out
}

// save gọi Save bằng pool trong một giao dịch.
func save(t *testing.T, pool *pgxpool.Pool, id, data, author string) (change detect.Change, err error) {
	t.Helper()
	err = inTx(t, pool, func(tx pgx.Tx) (err error) {
		change, err = detect.Save(t.Context(), tx, id, []byte(data), author)
		return err
	})
	return change, err
}

// catalog dựng database đã migrate, trả pool quản trị và pool của siem_api, tài khoản duy nhất sửa được luật.
func catalog(t *testing.T) (admin, api *pgxpool.Pool) {
	t.Helper()
	dsn := testkit.MigratedPostgres(t)
	return connect(t, dsn), connect(t, testkit.PostgresDSNAs(t, dsn, "siem_api", testkit.PostgresServicePassword))
}

// TestRules_SeedThenEdit_INV05: gieo một lần, sửa, gieo lại không đè. Luật gieo có mode_since 1970 nên nâng cấp không bỏ
// sót cửa sổ nào; phiên bản cũ còn nguyên văn.
func TestRules_SeedThenEdit_INV05(t *testing.T) {
	t.Parallel()
	admin, api := catalog(t)
	v1 := ruleYAML("do-mat-khau", 1)
	got := seed(t, admin, v1)
	if len(got.Added) != 1 || got.Added[0].ID != "do-mat-khau" || len(got.Differing) != 0 {
		t.Fatalf("lần gieo đầu = %+v", got)
	}
	rules, err := detect.List(t.Context(), api)
	if err != nil || len(rules) != 1 {
		t.Fatalf("List = %v, %v", rules, err)
	}
	r := rules[0]
	if r.Version != 1 || r.Mode != "alert" || r.Author != "siemctl" || r.Source != v1 || !r.ModeSince.Equal(time.Unix(0, 0)) || r.ResumedAt != nil {
		t.Errorf("luật gieo = %+v", r)
	}
	if again := seed(t, admin, v1); len(again.Added) != 0 || len(again.Differing) != 0 {
		t.Errorf("gieo lại cùng tệp = %+v, muốn không đổi gì", again)
	}

	v2 := strings.Replace(ruleYAML("do-mat-khau", 2), "lan >= 2", "lan >= 3", 1)
	change, err := save(t, api, "do-mat-khau", v2, "truc-1")
	if err != nil || change != (detect.Change{From: 1, To: 2}) {
		t.Fatalf("Save = %+v, %v", change, err)
	}
	after := seed(t, admin, v1)
	if len(after.Added) != 0 || len(after.Differing) != 1 || after.Differing[0].Version != 2 {
		t.Errorf("gieo lại sau khi sửa = %+v, muốn báo tệp khác bản 2", after)
	}
	versions, err := detect.Revisions(t.Context(), api, "do-mat-khau")
	if err != nil {
		t.Fatalf("Revisions: %v", err)
	}
	var seen []string
	for _, v := range versions {
		seen = append(seen, fmt.Sprintf("%d %s %t", v.Version, v.Author, v.Source == map[int32]string{1: v1, 2: v2}[v.Version]))
	}
	if diff := cmp.Diff([]string{"2 truc-1 true", "1 siemctl true"}, seen); diff != "" {
		t.Errorf("phiên bản (-muốn +nhận):\n%s", diff)
	}
}

// TestRuleSave_Rejected_Nano11: tệp sai (trường lạ, thiếu every, thiếu window) bị từ chối, nêu dòng và khoá; mã trong tệp
// phải là mã đang sửa và chế độ không đổi được bằng cách sửa tệp. Không lần nào đổi bảng.
func TestRuleSave_Rejected_Nano11(t *testing.T) {
	t.Parallel()
	admin, api := catalog(t)
	seed(t, admin, ruleYAML("a", 1))
	v2 := ruleYAML("a", 2)
	for name, tc := range map[string]struct {
		data string
		line int
		key  string
	}{
		"trường lạ":       {v2 + "threshold: 3\n", 10, "threshold"},
		"thiếu every":     {strings.Replace(v2, "every: 1m\n", "", 1), 1, "every"},
		"thiếu window":    {strings.Replace(v2, "window: 5m\n", "", 1), 1, "window"},
		"mã khác":         {ruleYAML("b", 2), 1, "id"},
		"đổi chế độ":      {strings.Replace(v2, "mode: alert", "mode: paused", 1), 5, "mode"},
		"tests không đạt": {v2 + "tests: [{match: {status_id: 1}}]\n", 10, "tests"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := save(t, api, "a", tc.data, "truc-1")
			var invalid *detect.InvalidError
			var field *detect.FieldError
			if !errors.As(err, &invalid) || !errors.As(err, &field) || field.Line != tc.line || field.Key != tc.key {
				t.Errorf("Save = %v, muốn InvalidError ở dòng %d, khoá %s", err, tc.line, tc.key)
			}
		})
	}
	if _, err := save(t, api, "khong-co", ruleYAML("khong-co", 2), "truc-1"); !errors.Is(err, detect.ErrNoRule) {
		t.Errorf("Save luật không có = %v, muốn ErrNoRule", err)
	}
	if rules, _ := detect.List(t.Context(), api); len(rules) != 1 || rules[0].Version != 1 {
		t.Errorf("bảng đã đổi: %+v", rules)
	}
}

// TestRuleSave_SecondWriterConflicts: hai người cùng sửa từ bản 1. Người sau nhận VersionError kèm bản đang chạy, không
// đè lên bản của người trước; kể cả khi hai giao dịch chồng nhau.
func TestRuleSave_SecondWriterConflicts(t *testing.T) {
	t.Parallel()
	admin, api := catalog(t)
	seed(t, admin, ruleYAML("a", 1))
	first, err := api.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Rollback(t.Context()) }()
	if _, err := detect.Save(t.Context(), first, "a", []byte(ruleYAML("a", 2)), "truc-1"); err != nil {
		t.Fatalf("người thứ nhất: %v", err)
	}
	second := make(chan error, 1)
	go func() {
		second <- pgx.BeginFunc(t.Context(), api, func(tx pgx.Tx) error {
			_, err := detect.Save(t.Context(), tx, "a", []byte(ruleYAML("a", 2)), "truc-2")
			return err
		})
	}()
	// Người thứ hai phải đang chờ khoá hàng thì bài mới thử đúng đường chồng nhau.
	eventually(t, "người thứ hai chờ khoá", func() bool {
		var waiting bool
		err := admin.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock')`).Scan(&waiting)
		return err == nil && waiting
	})
	if err := first.Commit(t.Context()); err != nil {
		t.Fatalf("commit: %v", err)
	}
	var conflict *detect.VersionError
	if err := <-second; !errors.As(err, &conflict) || conflict.Current != 2 {
		t.Errorf("người thứ hai = %v, muốn VersionError bản 2", err)
	}
	for _, data := range []string{ruleYAML("a", 2), ruleYAML("a", 4)} {
		if _, err := save(t, api, "a", data, "truc-2"); !errors.As(err, &conflict) || conflict.Current != 2 {
			t.Errorf("Save bản lệch = %v, muốn VersionError bản 2", err)
		}
	}
	versions, err := detect.Revisions(t.Context(), api, "a")
	if err != nil || len(versions) != 2 || versions[0].Author != "truc-1" {
		t.Errorf("phiên bản = %+v, %v", versions, err)
	}
}

// TestLoader_BrokenVersionOnlyBreaksItsRule: câu trong bảng không biên dịch được thì riêng luật đó mang lỗi; luật khác
// đọc được. tests sai không làm luật đang chạy hỏng.
func TestLoader_BrokenVersionOnlyBreaksItsRule(t *testing.T) {
	t.Parallel()
	admin, _ := catalog(t)
	seed(t, admin, ruleYAML("hong", 1), ruleYAML("lanh", 1), ruleYAML("test-sai", 1))
	exec(t, admin, `UPDATE siem.rule_versions SET source = replace(source, 'stats count()', 'stats nope()') WHERE rule_id = 'hong'`)
	exec(t, admin, `UPDATE siem.rule_versions SET source = source || 'tests: [{match: {status_id: 1}}]' || chr(10) WHERE rule_id = 'test-sai'`)
	rules, err := detect.NewLoader(admin).Load(t.Context())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var got []string
	for _, r := range rules {
		got = append(got, fmt.Sprintf("%s v%d broken=%t plan=%t every=%s", r.ID, r.Version, r.Broken != nil, r.Plan != nil, r.Every))
	}
	want := []string{"hong v1 broken=true plan=false every=1m0s", "lanh v1 broken=false plan=true every=1m0s", "test-sai v1 broken=false plan=true every=1m0s"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Load (-muốn +nhận):\n%s", diff)
	}
}

// TestRoles_RulesTable_T57: jobs (siem_app) chỉ đọc bảng luật; api không xoá được luật hay sửa được phiên bản đã lưu.
func TestRoles_RulesTable_T57(t *testing.T) {
	t.Parallel()
	dsn := testkit.MigratedPostgres(t)
	admin := connect(t, dsn)
	seed(t, admin, ruleYAML("a", 1))
	denied := map[string][]string{
		"siem_app": {
			`UPDATE siem.rules SET mode = 'paused'`, `DELETE FROM siem.rules`,
			`INSERT INTO siem.rule_versions (rule_id, version, source, author) VALUES ('a', 2, 'x', 'jobs')`,
		},
		"siem_api": {
			`DELETE FROM siem.rules`, `DELETE FROM siem.rule_versions`, `UPDATE siem.rule_versions SET source = 'x'`,
			`UPDATE siem.rules SET rule_id = 'b'`,
		},
	}
	for role, statements := range denied {
		pool := connect(t, testkit.PostgresDSNAs(t, dsn, role, testkit.PostgresServicePassword))
		for _, sql := range statements {
			if _, err := pool.Exec(t.Context(), sql); err == nil || !strings.Contains(err.Error(), "42501") {
				t.Errorf("%s chạy %q = %v, muốn bị từ chối quyền", role, sql, err)
			}
		}
		if _, err := detect.List(t.Context(), pool); err != nil {
			t.Errorf("%s đọc luật: %v", role, err)
		}
	}
}
