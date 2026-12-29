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
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Seam: detect.Create và detect.SetMode trên database đã migrate thật, bằng tài khoản siem_api; bài cuối chạy target
// jobs trên bảng đó.

// draftYAML là ruleYAML ở chế độ nháp.
func draftYAML(id string) string {
	return strings.Replace(ruleYAML(id, 1), "mode: alert", "mode: draft", 1)
}

// create gọi Create bằng pool trong một giao dịch.
func create(t *testing.T, pool *pgxpool.Pool, data string) (id string, mode detect.Mode, err error) {
	t.Helper()
	err = inTx(t, pool, func(tx pgx.Tx) (err error) {
		id, mode, err = detect.Create(t.Context(), tx, []byte(data), "truc-1")
		return err
	})
	return id, mode, err
}

// setMode gọi SetMode bằng pool trong một giao dịch.
func setMode(t *testing.T, pool *pgxpool.Pool, id string, to detect.Mode) (sw detect.Switch, err error) {
	t.Helper()
	err = inTx(t, pool, func(tx pgx.Tx) (err error) {
		sw, err = detect.SetMode(t.Context(), tx, id, to, 0, "qt-1")
		return err
	})
	return sw, err
}

// ruleRow đọc dòng của luật id.
func ruleRow(t *testing.T, pool *pgxpool.Pool, id string) detect.Stored {
	t.Helper()
	s, err := detect.Get(t.Context(), pool, id)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	return s
}

// TestRules_Create: luật mới vào ở bản 1, chỉ nháp hay chỉ ghi nhận; mã đã có hay bảng đầy thì không tạo được và không
// để lại gì.
func TestRules_Create(t *testing.T) {
	t.Parallel()
	admin, api := catalog(t)
	source := draftYAML("moi")
	id, mode, err := create(t, api, source)
	if err != nil || id != "moi" || mode != detect.ModeDraft {
		t.Fatalf("Create = %q, %q, %v", id, mode, err)
	}
	if got := ruleRow(t, api, "moi"); got.Version != 1 || got.Mode != "draft" || got.Source != source || got.Author != "truc-1" {
		t.Errorf("luật đã tạo = %+v", got)
	}
	for name, tc := range map[string]struct {
		data string
		key  string
	}{
		"bản 2":              {strings.Replace(draftYAML("khac"), "version: 1", "version: 2", 1), "version"},
		"vào thẳng cảnh báo": {ruleYAML("khac", 1), "mode"},
	} {
		var invalid *detect.InvalidError
		var field *detect.FieldError
		if _, _, err := create(t, api, tc.data); !errors.As(err, &invalid) || !errors.As(err, &field) || field.Key != tc.key {
			t.Errorf("%s = %v, muốn InvalidError ở khoá %s", name, err, tc.key)
		}
	}
	// Tệp đang tạm dừng từ trước khi nâng thì gieo vào vẫn tạm dừng.
	seed(t, admin, strings.Replace(ruleYAML("cu", 1), "mode: alert", "mode: paused", 1))
	if got := ruleRow(t, api, "cu"); got.Mode != "paused" {
		t.Errorf("luật gieo từ tệp tạm dừng = %s", got.Mode)
	}
	if _, _, err := create(t, api, source); !errors.Is(err, detect.ErrRuleExists) {
		t.Errorf("tạo trùng mã = %v, muốn ErrRuleExists", err)
	}
	exec(t, admin, `INSERT INTO siem.rules (rule_id, version, mode) SELECT 'day-' || g, 1, 'draft' FROM generate_series(1, 198) g`)
	if _, _, err := create(t, api, draftYAML("thu-201")); !errors.Is(err, detect.ErrTooManyRules) {
		t.Errorf("luật thứ 201 = %v, muốn ErrTooManyRules", err)
	}
	if _, err := detect.Get(t.Context(), api, "thu-201"); !errors.Is(err, detect.ErrNoRule) {
		t.Errorf("luật thứ 201 còn trong bảng: %v", err)
	}
}

// TestRules_RealtimeLimit_INV10: đủ 2.000 luật tức thời đang bật thì bật thêm, tạo thẳng vào ghi nhận hay đổi một luật
// theo lịch sang tức thời đang bật đều bị từ chối và không để lại gì; tạm dừng một luật rồi thì bật được. Luật nháp tức
// thời vẫn tạo được.
func TestRules_RealtimeLimit_INV10(t *testing.T) {
	t.Parallel()
	admin, api := catalog(t)
	exec(t, admin, `INSERT INTO siem.rules (rule_id, version, mode, realtime) SELECT 'day-' || g, 1, 'record', true FROM generate_series(1, 2000) g`)
	live := func(id, mode string) string {
		return strings.Replace(liveYAML(id), "mode: alert", "mode: "+mode, 1)
	}
	if _, _, err := create(t, api, live("moi", "draft")); err != nil {
		t.Fatalf("tạo luật nháp khi đã đủ luật đang bật: %v", err)
	}
	for what, err := range map[string]error{
		"bật luật nháp":          func() error { _, err := setMode(t, api, "moi", detect.ModeRecord); return err }(),
		"tạo thẳng vào ghi nhận": func() error { _, _, err := create(t, api, live("nua", "record")); return err }(),
	} {
		if !errors.Is(err, detect.ErrTooManyRules) || !strings.Contains(err.Error(), "enabled realtime rules") {
			t.Errorf("%s = %v, muốn ErrTooManyRules của luật tức thời đang bật", what, err)
		}
	}
	if got := ruleRow(t, api, "moi"); got.Mode != "draft" || got.Version != 1 {
		t.Errorf("luật bị từ chối vẫn đổi: %s bản %d", got.Mode, got.Version)
	}
	exec(t, admin, "UPDATE siem.rules SET mode = 'paused' WHERE rule_id = 'day-1'")
	if _, err := setMode(t, api, "moi", detect.ModeRecord); err != nil {
		t.Errorf("bật sau khi tạm dừng một luật: %v", err)
	}
}

// TestRules_SetMode_Stale: nút trên một trang cũ không đổi được chế độ của bản người bấm chưa thấy.
func TestRules_SetMode_Stale(t *testing.T) {
	t.Parallel()
	_, api := catalog(t)
	if _, _, err := create(t, api, draftYAML("cu")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	expect := func(version int32) error {
		return inTx(t, api, func(tx pgx.Tx) error {
			_, err := detect.SetMode(t.Context(), tx, "cu", detect.ModeRecord, version, "qt-1")
			return err
		})
	}
	var stale *detect.VersionError
	if err := expect(7); !errors.As(err, &stale) || stale.Current != 1 {
		t.Fatalf("SetMode thấy bản 7 = %v, muốn VersionError ở bản 1", err)
	}
	if got := ruleRow(t, api, "cu"); got.Version != 1 || got.Mode != "draft" {
		t.Errorf("sau lần bị từ chối = bản %d %s, muốn bản 1 draft", got.Version, got.Mode)
	}
	if err := expect(1); err != nil {
		t.Fatalf("SetMode thấy đúng bản = %v", err)
	}
	if got := ruleRow(t, api, "cu"); got.Version != 2 || got.Mode != "record" {
		t.Errorf("sau lần đổi = bản %d %s, muốn bản 2 record", got.Version, got.Mode)
	}
}

// TestRules_SetMode_INV05: mỗi lần đổi chế độ là một phiên bản mới chỉ khác version và mode; đổi sang chế độ đang có
// không thêm gì; resumed_at chỉ dời khi luật từ đứng yên sang chạy.
func TestRules_SetMode_INV05(t *testing.T) {
	t.Parallel()
	_, api := catalog(t)
	source := "# dò mật khẩu\n" + draftYAML("a")
	if _, _, err := create(t, api, source); err != nil {
		t.Fatalf("Create: %v", err)
	}
	var resumed time.Time // resumed_at sau bước trước
	version := int32(1)
	for _, step := range []struct {
		to      detect.Mode
		same    bool // đổi sang chế độ đang có
		refused bool
		resumes bool // resumed_at phải dời
	}{
		{to: detect.ModeDraft, same: true},
		{to: detect.ModeAlert, refused: true},
		{to: detect.ModeRecord, resumes: true},
		{to: detect.ModeAlert},
		{to: detect.ModePaused},
		{to: detect.ModeDraft, refused: true},
		{to: detect.ModeRecord, resumes: true},
		{to: detect.ModeDraft},
	} {
		before := ruleRow(t, api, "a")
		sw, err := setMode(t, api, "a", step.to)
		after := ruleRow(t, api, "a")
		label := fmt.Sprintf("%s sang %s", before.Mode, step.to)
		if step.refused {
			var mode *detect.ModeError
			if !errors.As(err, &mode) || after.Version != before.Version || after.Mode != before.Mode {
				t.Errorf("%s = %v, bảng %d %s; muốn ModeError và không đổi", label, err, after.Version, after.Mode)
			}
			continue
		}
		if err != nil || string(sw.From) != before.Mode {
			t.Fatalf("%s = %+v, %v", label, sw, err)
		}
		if step.same {
			if sw.Change != (detect.Change{From: version, To: version}) || after.Version != version || !after.ModeSince.Equal(before.ModeSince) {
				t.Errorf("%s = %+v, bản %d; muốn không đổi gì", label, sw.Change, after.Version)
			}
			continue
		}
		version++
		if sw.Change != (detect.Change{From: version - 1, To: version}) || after.Version != version || after.Mode != string(step.to) {
			t.Errorf("%s = %+v, bảng %d %s", label, sw.Change, after.Version, after.Mode)
		}
		want := strings.Replace(before.Source, fmt.Sprintf("version: %d\n", version-1), fmt.Sprintf("version: %d\n", version), 1)
		want = strings.Replace(want, "mode: "+before.Mode, "mode: "+string(step.to), 1)
		if diff := cmp.Diff(want, after.Source); diff != "" || after.Author != "qt-1" {
			t.Errorf("%s: nguyên văn bản mới bởi %s (-muốn +nhận):\n%s", label, after.Author, diff)
		}
		if !after.ModeSince.After(before.ModeSince) {
			t.Errorf("%s: mode_since không dời", label)
		}
		moved := after.ResumedAt != nil && !after.ResumedAt.Equal(resumed)
		if moved != step.resumes {
			t.Errorf("%s: resumed_at = %v, muốn dời %t", label, after.ResumedAt, step.resumes)
		}
		if after.ResumedAt != nil {
			resumed = *after.ResumedAt
		}
	}
	versions, err := detect.Revisions(t.Context(), api, "a")
	if err != nil || len(versions) != int(version) || versions[len(versions)-1].Source != source {
		t.Errorf("%d phiên bản, %v; muốn %d và bản 1 còn nguyên", len(versions), err, version)
	}
	// Bộ chạy đọc chế độ và hai mốc từ bảng.
	rules, err := detect.NewLoader(api).Load(t.Context())
	if err != nil || len(rules) != 1 || rules[0].Mode != detect.ModeDraft || rules[0].Broken != nil ||
		!rules[0].ResumedAt.Equal(resumed) || rules[0].ModeSince.IsZero() {
		t.Errorf("Load = %+v, %v", rules, err)
	}
	if _, err := setMode(t, api, "khong-co", detect.ModeRecord); !errors.Is(err, detect.ErrNoRule) {
		t.Errorf("đổi chế độ luật không có = %v, muốn ErrNoRule", err)
	}
}

// TestRuleMode_ResumeAfterDowntime_INV06: tạm dừng rồi bật lại trong lúc jobs không chạy. jobs chưa bao giờ thấy chế
// độ tạm dừng, vậy mà vẫn ghi khoảng hở paused từ mốc cũ tới lúc bật lại, nhờ rules.resumed_at, và không chạy bù.
func TestRuleMode_ResumeAfterDowntime_INV06(t *testing.T) {
	t.Parallel()
	admin, cfg, db := ruleLab(t)
	cfg.Events = reader(t, chtest.Config(db, "siem_reader"))
	// Một bản cài đã chạy rồi đứng 3 giờ: mốc của luật ở 3 giờ trước.
	store := detect.NewPostgresState(connect(t, cfg.PostgresDSN), cfg.Install.ID, nil)
	if _, err := store.Register(t.Context(), detect.RuleRef{ID: "do-mat-khau", Version: 1}); err != nil {
		t.Fatal(err)
	}
	exec(t, admin, `UPDATE siem.rule_state SET covered_until = now() - interval '3 hours'`)
	// Trong đoạn luật tạm dừng có một đợt đăng nhập hỏng: chạy bù thì nó thành cảnh báo.
	old := time.Now().Add(-2 * time.Hour).Truncate(5 * time.Minute).Add(time.Minute)
	insertLogins(t, db,
		login{at: old, src: "10.9.9.9", user: "root", arrived: old},
		login{at: old.Add(time.Second), src: "10.9.9.9", user: "root", arrived: old})
	for _, to := range []detect.Mode{detect.ModePaused, detect.ModeAlert} {
		if _, err := setMode(t, admin, "do-mat-khau", to); err != nil {
			t.Fatalf("sang %s: %v", to, err)
		}
	}
	row := ruleRow(t, admin, "do-mat-khau")
	if row.ResumedAt == nil {
		t.Fatal("bật lại mà không ghi resumed_at")
	}
	resumedAt := *row.ResumedAt

	start(t, cfg, prometheus.NewRegistry())
	var (
		kind, reason string
		from, to     time.Time
	)
	eventually(t, "khoảng hở paused", func() bool {
		err := admin.QueryRow(t.Context(), `SELECT kind, reason, from_time, to_time FROM siem.rule_gaps`).Scan(&kind, &reason, &from, &to)
		return err == nil
	})
	if kind != "event_window" || reason != "paused" || !to.Equal(resumedAt) || resumedAt.Sub(from) < 3*time.Hour-time.Minute {
		t.Errorf("khoảng hở %s %s từ %v tới %v; muốn event_window paused tới %v", kind, reason, from, to, resumedAt)
	}
	var mark time.Time
	if err := admin.QueryRow(t.Context(), `SELECT covered_until FROM siem.rule_state`).Scan(&mark); err != nil || mark.Before(resumedAt) {
		t.Errorf("mốc %v, %v; muốn không trước lúc bật lại %v", mark, err, resumedAt)
	}
	// Đợt đăng nhập mới sau khi bật lại thì kêu; đợt cũ không bao giờ.
	now := time.Now()
	insertLogins(t, db, login{at: now, src: "10.5.5.5", user: "root"}, login{at: now, src: "10.5.5.5", user: "root"})
	waitAlerts(t, admin, map[string]int64{"10.5.5.5": 2})
}
