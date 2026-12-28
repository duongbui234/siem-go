//go:build integration

package detect_test

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Seam: detect.CreateException, DisableException, ListExceptions bằng tài khoản siem_api trên database đã migrate thật,
// và target jobs đọc chúng.

// except gọi CreateException bằng pool trong một giao dịch.
func except(t *testing.T, pool *pgxpool.Pool, in detect.NewException) (id uuid.UUID, err error) {
	t.Helper()
	if in.ExpiresAt.IsZero() {
		in.ExpiresAt = time.Now().Add(time.Hour)
	}
	if in.Reason == "" {
		in.Reason = "máy quét nội bộ"
	}
	err = inTx(t, pool, func(tx pgx.Tx) (err error) {
		id, err = detect.CreateException(t.Context(), tx, in, "truc-1")
		return err
	})
	return id, err
}

// disable gọi DisableException bằng pool trong một giao dịch.
func disable(t *testing.T, pool *pgxpool.Pool, id uuid.UUID) (changed bool, err error) {
	t.Helper()
	err = inTx(t, pool, func(tx pgx.Tx) (err error) {
		changed, err = detect.DisableException(t.Context(), tx, id, "qt-1")
		return err
	})
	return changed, err
}

// TestException_Create: điều kiện được biên dịch trên cột của luật lúc lưu; hạn, lý do và độ dài có trần; tắt giữ lại
// dòng, và tắt hai lần không đổi gì.
func TestException_Create(t *testing.T) {
	t.Parallel()
	admin, api := catalog(t)
	seed(t, admin, ruleYAML("do-mat-khau", 1))
	now := time.Now()
	for name, tc := range map[string]struct {
		in    detect.NewException
		field string
	}{
		"cột luật không trả ra": {detect.NewException{RuleID: "do-mat-khau", Condition: "user.name=root"}, "condition"},
		"mọi luật, tìm chữ":     {detect.NewException{Condition: "root"}, "condition"},
		"điều kiện rỗng":        {detect.NewException{RuleID: "do-mat-khau"}, "condition"},
		"điều kiện quá dài":     {detect.NewException{Condition: "user.name=" + strings.Repeat("a", 4<<10)}, "condition"},
		"lý do ngắn":            {detect.NewException{Condition: "user.name=a", Reason: "ab"}, "reason"},
		"lý do dài":             {detect.NewException{Condition: "user.name=a", Reason: strings.Repeat("ồ", 501)}, "reason"},
		"hạn đã qua":            {detect.NewException{Condition: "user.name=a", ExpiresAt: now.Add(-time.Minute)}, "expires_at"},
		"hạn quá một năm":       {detect.NewException{Condition: "user.name=a", ExpiresAt: now.Add(367 * 24 * time.Hour)}, "expires_at"},
	} {
		var field *detect.ExceptionError
		if _, err := except(t, api, tc.in); !errors.As(err, &field) || field.Field != tc.field {
			t.Errorf("%s = %v, muốn ExceptionError ở %s", name, err, tc.field)
		}
	}
	if _, err := except(t, api, detect.NewException{RuleID: "khong-co", Condition: "user.name=a"}); !errors.Is(err, detect.ErrNoRule) {
		t.Errorf("luật không có = %v", err)
	}
	// Lý do 500 ký tự tiếng Việt là 500, không phải số byte.
	first, err := except(t, api, detect.NewException{
		RuleID: "do-mat-khau", Condition: "src_endpoint.ip=10.0.0.7 lan>1", Reason: strings.Repeat("ồ", 500),
		ExpiresAt: now.Add(365 * 24 * time.Hour),
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	second, err := except(t, api, detect.NewException{Condition: "user.name=sv"})
	if err != nil {
		t.Fatalf("Create cho mọi luật: %v", err)
	}
	for _, want := range []bool{true, false} {
		if changed, err := disable(t, api, first); err != nil || changed != want {
			t.Errorf("Disable = %t, %v; muốn %t", changed, err, want)
		}
	}
	if _, err := disable(t, api, uuid.New()); !errors.Is(err, detect.ErrNoException) {
		t.Errorf("tắt cái không có = %v", err)
	}
	list, err := detect.ListExceptions(t.Context(), api)
	if err != nil || len(list) != 2 {
		t.Fatalf("ListExceptions = %v, %v", list, err)
	}
	// Cái đang bật đứng trước dù tạo sau.
	if list[0].ID != second || list[0].RuleID != "" || list[0].DisabledAt != nil || list[0].Author != "truc-1" ||
		list[1].ID != first || list[1].DisabledAt == nil || list[1].DisabledBy != "qt-1" {
		t.Errorf("danh sách = %+v", list)
	}
	exec(t, admin, `INSERT INTO siem.exceptions (exception_id, condition, reason, author, expires_at)
		SELECT gen_random_uuid(), 'user.name=a', 'đầy bảng', 'x', now() + interval '1 day' FROM generate_series(1, 999)`)
	if _, err := except(t, api, detect.NewException{Condition: "user.name=b"}); !errors.Is(err, detect.ErrTooManyExceptions) {
		t.Errorf("cái thứ 1001 = %v, muốn ErrTooManyExceptions", err)
	}
	// Cái đã tắt không tính vào trần.
	exec(t, admin, `UPDATE siem.exceptions SET disabled_at = now() WHERE reason = 'đầy bảng'`)
	if _, err := except(t, api, detect.NewException{Condition: "user.name=b"}); err != nil {
		t.Errorf("sau khi tắt bớt: %v", err)
	}
}

// TestException_Active: jobs chỉ lấy ngoại lệ còn bật, chưa hết hạn lúc now, của đúng luật hay của mọi luật, cái tạo sớm
// nhất trước. Câu lọc nằm trong SQL nên phải thử trên PostgreSQL thật.
func TestException_Active(t *testing.T) {
	t.Parallel()
	admin, api := catalog(t)
	seed(t, admin, ruleYAML("do-mat-khau", 1), ruleYAML("khac", 1))
	start := time.Now()
	create := func(rule string, life time.Duration) uuid.UUID {
		t.Helper()
		id, err := except(t, api, detect.NewException{RuleID: rule, Condition: "src_endpoint.ip=10.0.0.7", ExpiresAt: start.Add(life)})
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		return id
	}
	short, global, other, off := create("do-mat-khau", time.Hour), create("", 3*time.Hour), create("khac", 3*time.Hour), create("do-mat-khau", 3*time.Hour)
	if _, err := disable(t, api, off); err != nil {
		t.Fatal(err)
	}
	state := detect.NewPostgresState(connect(t, testkit.PostgresDSNAs(t, logging.Secret(admin.Config().ConnString()), "siem_app", testkit.PostgresServicePassword)), testkit.InstallID, nil)
	for name, tc := range map[string]struct {
		rule string
		now  time.Time
		want []uuid.UUID
	}{
		"trong hạn":          {"do-mat-khau", start, []uuid.UUID{short, global}},
		"một cái đã hết hạn": {"do-mat-khau", start.Add(2 * time.Hour), []uuid.UUID{global}},
		"luật khác":          {"khac", start, []uuid.UUID{global, other}},
		"tất cả hết hạn":     {"do-mat-khau", start.Add(4 * time.Hour), nil},
	} {
		got, err := state.Exceptions(t.Context(), tc.rule, tc.now)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var ids []uuid.UUID
		for _, e := range got {
			ids = append(ids, e.ID)
		}
		if diff := cmp.Diff(tc.want, ids); diff != "" {
			t.Errorf("%s (-muốn +nhận):\n%s", name, diff)
		}
	}
}

// TestRoles_Exceptions_T56: jobs (siem_app) chỉ cộng được số lần chặn; nó không tạo, không nới điều kiện, không gia hạn.
// api tạo và tắt, không sửa điều kiện, không xoá.
func TestRoles_Exceptions_T56(t *testing.T) {
	t.Parallel()
	dsn := testkit.MigratedPostgres(t)
	denied := map[string][]string{
		"siem_app": {
			`INSERT INTO siem.exceptions (exception_id, condition, reason, author, expires_at) VALUES (gen_random_uuid(), 'a=1', 'abc', 'jobs', now() + interval '1 day')`,
			`UPDATE siem.exceptions SET condition = 'src_endpoint.ip=*'`, `UPDATE siem.exceptions SET expires_at = now()`,
			`UPDATE siem.exceptions SET disabled_at = NULL`, `DELETE FROM siem.exceptions`,
		},
		"siem_api": {
			`UPDATE siem.exceptions SET condition = 'x'`, `UPDATE siem.exceptions SET expires_at = now() + interval '1 year'`,
			`UPDATE siem.exceptions SET hits = 0`, `DELETE FROM siem.exceptions`,
		},
	}
	for role, statements := range denied {
		pool := connect(t, testkit.PostgresDSNAs(t, dsn, role, testkit.PostgresServicePassword))
		for _, sql := range statements {
			if _, err := pool.Exec(t.Context(), sql); err == nil || !strings.Contains(err.Error(), "42501") {
				t.Errorf("%s chạy %q = %v, muốn bị từ chối quyền", role, sql, err)
			}
		}
	}
}

// TestException_HitsOncePerSignal_INV05: tín hiệu bị chặn được ghi với mã ngoại lệ; số lần chặn tăng một lần cho mỗi
// tín hiệu dù cửa sổ được tính lại nhiều lần; tắt ngoại lệ rồi có log mới thì tín hiệu được ghi lại là không bị chặn và
// cảnh báo ra.
func TestException_HitsOncePerSignal_INV05(t *testing.T) {
	t.Parallel()
	admin, cfg, db := ruleLab(t)
	cfg.Events = reader(t, chtest.Config(db, "siem_reader"))
	signals := cfg.Signals.(*lake)
	id, err := except(t, admin, detect.NewException{RuleID: "do-mat-khau", Condition: "src_endpoint.ip=10.0.0.7"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	// Mọi lần đăng nhập cách nhau vài giây, tức nằm trong cùng hai cửa sổ gối, để lần ghi sau tính lại đúng hai cửa sổ đó.
	// Số lần chặn đếm theo tín hiệu, nên địa chỉ bị chặn cho 2 lần: mỗi cửa sổ một tín hiệu.
	at := time.Now().Add(-10 * time.Minute).Truncate(5 * time.Minute).Add(time.Minute)
	logins := func(src string, n int) []login {
		var out []login
		for i := range n {
			out = append(out, login{at: at.Add(time.Duration(i) * time.Second), src: src, user: "root"})
		}
		return out
	}
	insertLogins(t, db, append(logins("10.0.0.7", 2), logins("45.9.1.2", 2)...)...)
	start(t, cfg, prometheus.NewRegistry())
	waitAlerts(t, admin, map[string]int64{"45.9.1.2": 2})

	// hits đọc số lần chặn của ngoại lệ.
	hits := func() (n int64) {
		t.Helper()
		if err := admin.QueryRow(t.Context(), `SELECT hits FROM siem.exceptions WHERE exception_id = $1`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// states trả "địa-chỉ bản bị-chặn" của mọi tín hiệu đã ghi ra, xếp thứ tự.
	states := func() []string {
		signals.mu.Lock()
		defer signals.mu.Unlock()
		var out []string
		for _, s := range signals.got {
			state := " chặn"
			if s.Exception == uuid.Nil {
				state = " qua"
			} else if s.Exception != id {
				state = " lạ"
			}
			out = append(out, s.Entity[0].Value+" "+strconv.Itoa(int(s.Revision))+state)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	// Thêm một lần đăng nhập: cửa sổ được tính lại, số đếm chưa gấp đôi và trạng thái chặn chưa đổi.
	insertLogins(t, db, logins("10.0.0.7", 3)[2:]...)
	insertLogins(t, db, logins("45.9.1.2", 3)[2:]...)
	waitAlerts(t, admin, map[string]int64{"45.9.1.2": 3})
	if diff := cmp.Diff([]string{"10.0.0.7 1 chặn", "45.9.1.2 1 qua"}, states()); diff != "" || hits() != 2 {
		t.Errorf("hits = %d; tín hiệu (-muốn +nhận):\n%s", hits(), diff)
	}

	// Số đếm gấp đôi: tín hiệu được ghi lại (phiên bản 2), vẫn bị chặn, và không được tính là chặn lần nữa.
	insertLogins(t, db, logins("10.0.0.7", 4)[3:]...)
	insertLogins(t, db, logins("45.9.1.2", 4)[3:]...)
	waitAlerts(t, admin, map[string]int64{"45.9.1.2": 4})
	if diff := cmp.Diff([]string{"10.0.0.7 1 chặn", "10.0.0.7 2 chặn", "45.9.1.2 1 qua", "45.9.1.2 2 qua"}, states()); diff != "" || hits() != 2 {
		t.Errorf("sau khi gấp đôi: hits = %d; tín hiệu (-muốn +nhận):\n%s", hits(), diff)
	}

	if _, err := disable(t, admin, id); err != nil {
		t.Fatal(err)
	}
	// Số đếm 5 chưa gấp đôi 4: tín hiệu được ghi lại chỉ vì trạng thái chặn đổi.
	insertLogins(t, db, logins("10.0.0.7", 5)[4:]...)
	waitAlerts(t, admin, map[string]int64{"10.0.0.7": 5, "45.9.1.2": 4})
	want := []string{"10.0.0.7 1 chặn", "10.0.0.7 2 chặn", "10.0.0.7 3 qua", "45.9.1.2 1 qua", "45.9.1.2 2 qua"}
	if diff := cmp.Diff(want, states()); diff != "" || hits() != 2 {
		t.Errorf("sau khi tắt: hits = %d; tín hiệu (-muốn +nhận):\n%s", hits(), diff)
	}
	var blocked int
	if err := admin.QueryRow(t.Context(), `SELECT count(*) FROM siem.rule_signals WHERE exception_id IS NOT NULL`).Scan(&blocked); err != nil || blocked != 0 {
		t.Errorf("rule_signals còn %d dòng bị chặn, %v", blocked, err)
	}
}
