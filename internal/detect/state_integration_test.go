//go:build integration

package detect_test

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// waitLimit là hạn chờ của mỗi điều kiện; lần chạy đầu ở ngay nhịp đầu, nên dư nhiều.
const waitLimit = 30 * time.Second

// database dựng database đã migrate và ghi danh tính, gieo các luật rules (mã) vào bảng, trả pool quản trị và cấu hình
// jobs đăng nhập bằng siem_app.
func database(t *testing.T, rules ...string) (*pgxpool.Pool, detect.Config) {
	t.Helper()
	admin := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, admin)
	pool := connect(t, admin)
	cfg := detect.Config{
		Install:     identity,
		PostgresDSN: testkit.PostgresDSNAs(t, admin, "siem_app", testkit.PostgresServicePassword),
		// Kho sự kiện rỗng: các bài ở tệp này xét quyền và mốc. Bài có kho thật ở rule_integration_test.
		Events:  &fakeEvents{clock: time.Now},
		Tell:    func(context.Context, pgx.Tx, []alert.Alert) error { return nil },
		Signals: &lake{t: t},
	}
	if len(rules) > 0 {
		files := make([]string, len(rules))
		for i, id := range rules {
			files[i] = ruleYAML(id, 1)
		}
		seed(t, pool, files...)
	}
	return pool, cfg
}

// connect mở pool tới dsn, đóng lúc bài xong.
func connect(t *testing.T, dsn logging.Secret) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(t.Context(), dsn.Reveal())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// exec chạy một câu bằng tài khoản quản trị, để bài dựng tình huống (quyền hết hạn).
func exec(t *testing.T, pool *pgxpool.Pool, sql string) {
	t.Helper()
	if _, err := pool.Exec(t.Context(), sql); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// TestRules_OldVersionColumnUntouched: nâng từ bản đọc luật từ tệp. Dòng trạng thái cũ chỉ có rule_version; đăng ký
// bằng bản của bảng giữ nguyên mốc (nên không cửa sổ nào bị bỏ hay đánh số lại, INV-05) và trạng thái ngắt, ghi số
// bản vào config_version, không đụng rule_version mà jobs bản cũ còn đọc. Sửa luật thì trạng thái ngắt mới được xoá.
func TestRules_OldVersionColumnUntouched(t *testing.T) {
	t.Parallel()
	admin, cfg := database(t)
	seed(t, admin, ruleYAML("r", 3))
	mark := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	if _, err := admin.Exec(t.Context(), `INSERT INTO siem.rule_state (rule_id, rule_version, covered_until, crashes, disabled_at)
		VALUES ('r', 3, $1, 2, now())`, mark); err != nil {
		t.Fatal(err)
	}
	store := detect.NewPostgresState(connect(t, cfg.PostgresDSN), cfg.Install.ID, nil)

	// row là phần của dòng trạng thái mà bài xét.
	type row struct {
		RuleVersion, ConfigVersion, Crashes int
		Disabled, SameMark                  bool
	}
	read := func() (r row) {
		t.Helper()
		var covered time.Time
		if err := admin.QueryRow(t.Context(), `SELECT rule_version, coalesce(config_version, 0), crashes, disabled_at IS NOT NULL,
			covered_until FROM siem.rule_state WHERE rule_id = 'r'`).Scan(&r.RuleVersion, &r.ConfigVersion, &r.Crashes, &r.Disabled, &covered); err != nil {
			t.Fatal(err)
		}
		r.SameMark = covered.Equal(mark)
		return r
	}
	register := func(version, want int32) {
		t.Helper()
		if got, err := store.Register(t.Context(), detect.RuleRef{ID: "r", Version: version}); err != nil || got != want {
			t.Fatalf("Register bản %d = %d, %v; muốn %d", version, got, err, want)
		}
	}

	register(3, 3)
	if diff := cmp.Diff(row{RuleVersion: 3, ConfigVersion: 3, Crashes: 2, Disabled: true, SameMark: true}, read()); diff != "" {
		t.Errorf("sau nâng cấp (-muốn +nhận):\n%s", diff)
	}
	register(4, 4)
	if diff := cmp.Diff(row{RuleVersion: 3, ConfigVersion: 4, SameMark: true}, read()); diff != "" {
		t.Errorf("sau khi sửa luật (-muốn +nhận):\n%s", diff)
	}
}

// TestStateStore_Epoch_INV14: mọi câu của quyền chạy trên PostgreSQL thật. Chủ cũ, có thế hệ cũ,
// không gia hạn, không đánh dấu, không dời được mốc và không nhả được quyền của chủ mới.
func TestStateStore_Epoch_INV14(t *testing.T) {
	t.Parallel()
	admin, cfg := database(t)
	store := detect.NewPostgresState(connect(t, cfg.PostgresDSN), cfg.Install.ID, nil)
	ctx := t.Context()
	v1 := []detect.RuleRef{{ID: "r", Version: 1}}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	stored, err := store.Register(ctx, v1[0])
	must(err)
	if stored != 1 {
		t.Fatalf("Register = %d, muốn 1", stored)
	}
	a, err := store.Acquire(ctx, "a", v1, 4)
	must(err)
	if len(a) != 1 || a[0].Epoch != 1 || a[0].Owner != "a" || a[0].Mark.IsZero() {
		t.Fatalf("Acquire a = %+v, muốn một quyền thế hệ 1", a)
	}
	if b, err := store.Acquire(ctx, "b", v1, 4); err != nil || len(b) != 0 {
		t.Fatalf("Acquire b khi a đang giữ = %v, %v; muốn rỗng", b, err)
	}
	if _, held, err := store.Start(ctx, a[0]); err != nil || !held {
		t.Fatalf("Start a = %v, %v", held, err)
	}
	if held, err := store.Renew(ctx, a[0]); err != nil || !held {
		t.Fatalf("Renew a = %v, %v", held, err)
	}

	// a đứng hình quá hạn. Dấu "đang chạy" còn, nên luật thành luật nghi.
	exec(t, admin, `UPDATE siem.rule_state SET lease_until = now() - interval '1 second'`)
	if b, err := store.Acquire(ctx, "b", v1, 4); err != nil || len(b) != 0 {
		t.Fatalf("Acquire luật lành = %v, %v; muốn rỗng vì còn dấu", b, err)
	}
	due, err := store.SuspectDue(ctx, v1)
	must(err)
	b, ok, err := store.AcquireSuspect(ctx, "b", v1)
	must(err)
	if !due || !ok || b.Epoch != 2 || b.Crashes != 1 || !b.Crashed || !b.Mark.Equal(a[0].Mark) {
		t.Fatalf("AcquireSuspect = due %v, ok %v, %+v; muốn thế hệ 2, một lần dừng giữa chừng", due, ok, b)
	}

	// a tỉnh dậy.
	if held, err := store.Renew(ctx, a[0]); err != nil || held {
		t.Errorf("Renew thế hệ cũ = %v, %v; muốn mất quyền", held, err)
	}
	if _, held, err := store.Start(ctx, a[0]); err != nil || held {
		t.Errorf("Start thế hệ cũ = %v, %v; muốn mất quyền", held, err)
	}
	later := a[0].Mark.Add(time.Minute)
	if _, held, err := store.Commit(ctx, a[0], detect.Result{CoveredUntil: later}, time.Minute); err != nil || held {
		t.Errorf("Commit thế hệ cũ = %v, %v; muốn bị từ chối", held, err)
	}
	if _, err := store.Release(ctx, a[0], detect.Failure{Next: time.Hour, LastError: "error", Timeout: true, Crash: true}); err != nil {
		t.Errorf("Release thế hệ cũ: %v; muốn không làm gì", err)
	}
	var owner string
	var mark time.Time
	must(admin.QueryRow(ctx, `SELECT lease_owner, covered_until FROM siem.rule_state`).Scan(&owner, &mark))
	if owner != "b" || !mark.Equal(a[0].Mark) {
		t.Errorf("sau mọi việc của a: chủ %q, mốc dời %v; muốn b và mốc đứng yên", owner, mark.Sub(a[0].Mark))
	}

	if _, held, err := store.Commit(ctx, b, detect.Result{CoveredUntil: later}, time.Minute); err != nil || !held {
		t.Fatalf("Commit b = %v, %v", held, err)
	}
	// Ghi lại cùng quyền: mốc đã đổi nên không trúng dòng nào.
	if _, held, err := store.Commit(ctx, b, detect.Result{CoveredUntil: later}, time.Minute); err != nil || held {
		t.Errorf("Commit lần hai = %v, %v; muốn bị từ chối", held, err)
	}
	ages, err := store.Marks(ctx, []string{"r", "khong-co"})
	must(err)
	if len(ages) != 1 || ages["r"].Age > 0 || ages["r"].Age < -time.Minute || ages["r"].Disabled {
		t.Errorf("Marks = %v, muốn tuổi của r quanh -1 phút", ages)
	}

	// Bản mới hơn xoá số đếm và chạy được ngay; bản cũ hơn không nhận được.
	exec(t, admin, `UPDATE siem.rule_state SET crashes = 3, disabled_at = now()`)
	v2 := []detect.RuleRef{{ID: "r", Version: 2}}
	if stored, err := store.Register(ctx, v2[0]); err != nil || stored != 2 {
		t.Fatalf("Register v2 = %d, %v", stored, err)
	}
	if stored, err := store.Register(ctx, v1[0]); err != nil || stored != 2 {
		t.Errorf("Register v1 sau v2 = %d, %v; muốn 2", stored, err)
	}
	if old, err := store.Acquire(ctx, "a", v1, 4); err != nil || len(old) != 0 {
		t.Errorf("Acquire bằng bản cũ = %v, %v; muốn rỗng", old, err)
	}
	fresh, err := store.Acquire(ctx, "a", v2, 4)
	must(err)
	if len(fresh) != 1 {
		t.Fatalf("Acquire bản mới = %v, muốn một quyền", fresh)
	}
	// Trả quyền giữ mốc, ghi loại lỗi; lỗi rỗng không xoá lỗi đang ghi.
	_, err = store.Release(ctx, fresh[0], detect.Failure{LastError: "store-unavailable"})
	must(err)
	again, err := store.Acquire(ctx, "a", v2, 4)
	must(err)
	if len(again) != 1 || !again[0].Mark.Equal(fresh[0].Mark) {
		t.Fatalf("nhận lại sau Release = %+v, muốn cùng mốc", again)
	}
	_, err = store.Release(ctx, again[0], detect.Failure{Next: time.Hour})
	must(err)
	var lastError string
	var nextIn float64
	must(admin.QueryRow(ctx, `SELECT last_error, extract(epoch FROM next_run_at - now())::float8 FROM siem.rule_state`).Scan(&lastError, &nextIn))
	if lastError != "store-unavailable" || nextIn < 3500 || nextIn > 3600 {
		t.Errorf("sau Release: lỗi %q, chạy lại sau %.0f giây; muốn store-unavailable, ~3600", lastError, nextIn)
	}
}

// TestStateStore_Failures_T16: đếm, ngắt và ghi last_error trên PostgreSQL thật. Các biểu thức CASE
// trong câu SQL là thứ kho giả không thử được.
func TestStateStore_Failures_T16(t *testing.T) {
	t.Parallel()
	admin, cfg := database(t)
	store := detect.NewPostgresState(connect(t, cfg.PostgresDSN), cfg.Install.ID, nil)
	ctx := t.Context()
	ref := detect.RuleRef{ID: "r", Version: 1}
	if _, err := store.Register(ctx, ref); err != nil {
		t.Fatal(err)
	}
	// take nhận luật lành đang tới hạn.
	take := func(refs ...detect.RuleRef) detect.Lease {
		t.Helper()
		leases, err := store.Acquire(ctx, "a", refs, 1)
		if err != nil || len(leases) != 1 {
			t.Fatalf("Acquire = %v, %v; muốn một quyền", leases, err)
		}
		return leases[0]
	}
	// release trả quyền với lỗi f và kiểm xem lần đó có ngắt luật không.
	release := func(l detect.Lease, f detect.Failure, disabled bool) {
		t.Helper()
		got, err := store.Release(ctx, l, f)
		if err != nil || got != disabled {
			t.Fatalf("Release(%+v) = %v, %v; muốn %v", f, got, err, disabled)
		}
	}
	timeout := detect.Failure{LastError: "timeout", Timeout: true}
	infrastructure := detect.Failure{LastError: "store-unavailable"}

	release(take(ref), timeout, false)
	release(take(ref), infrastructure, false) // không xoá số đếm
	release(take(ref), timeout, false)
	release(take(ref), infrastructure, false)
	release(take(ref), timeout, true)
	if leases, err := store.Acquire(ctx, "a", []detect.RuleRef{ref}, 1); err != nil || len(leases) != 0 {
		t.Errorf("Acquire luật đã ngắt = %v, %v; muốn rỗng", leases, err)
	}
	marks, err := store.Marks(ctx, []string{"r"})
	if err != nil || !marks["r"].Disabled {
		t.Errorf("Marks = %v, %v; muốn đã ngắt", marks, err)
	}

	ref.Version = 2
	if _, err := store.Register(ctx, ref); err != nil {
		t.Fatal(err)
	}
	l := take(ref)

	// Cửa sổ bị bỏ: mốc dời, last_error nói đã bỏ, và lần này không tính là một lần chạy tốt.
	if _, held, err := store.Commit(ctx, l, detect.Result{CoveredUntil: l.Mark.Add(time.Second), Limited: true}, 0); err != nil || !held {
		t.Fatalf("Commit = %v, %v", held, err)
	}
	var lastError string
	var ok bool
	row := func() {
		t.Helper()
		err := admin.QueryRow(ctx, `SELECT coalesce(last_error, ''), last_ok_at IS NOT NULL FROM siem.rule_state`).Scan(&lastError, &ok)
		if err != nil {
			t.Fatal(err)
		}
	}
	row()
	if lastError != "limit-rows" || ok {
		t.Errorf("sau lần bỏ cửa sổ: lỗi %q, có last_ok_at %v; muốn limit-rows, chưa có", lastError, ok)
	}
	l = take(ref)
	if _, held, err := store.Commit(ctx, l, detect.Result{CoveredUntil: l.Mark.Add(time.Second)}, 0); err != nil || !held {
		t.Fatalf("Commit = %v, %v", held, err)
	}
	row()
	if lastError != "" || !ok {
		t.Errorf("sau lần chạy tốt: lỗi %q, có last_ok_at %v; muốn hết lỗi", lastError, ok)
	}

	// Panic đẩy luật sang đường chạy một mình.
	release(take(ref), detect.Failure{LastError: "panic", Crash: true}, false)
	if leases, err := store.Acquire(ctx, "a", []detect.RuleRef{ref}, 1); err != nil || len(leases) != 0 {
		t.Errorf("Acquire luật vừa panic = %v, %v; muốn rỗng", leases, err)
	}
	suspect, found, err := store.AcquireSuspect(ctx, "a", []detect.RuleRef{ref})
	if err != nil || !found || suspect.Crashes != 1 || suspect.Crashed {
		t.Errorf("AcquireSuspect = %+v, %v, %v; muốn 1 lần, không còn dấu", suspect, found, err)
	}
}

// TestStateStore_ExpireOwnLeases: chỉ quyền còn hạn của đúng tên đó bị bỏ, và nhận lại được ngay.
func TestStateStore_ExpireOwnLeases(t *testing.T) {
	t.Parallel()
	_, cfg := database(t)
	store := detect.NewPostgresState(connect(t, cfg.PostgresDSN), cfg.Install.ID, nil)
	ctx := t.Context()
	refs := []detect.RuleRef{{ID: "a", Version: 1}, {ID: "b", Version: 1}}
	for i, owner := range []string{"may-1", "may-2"} {
		if _, err := store.Register(ctx, refs[i]); err != nil {
			t.Fatal(err)
		}
		if leases, err := store.Acquire(ctx, owner, refs[i:i+1], 1); err != nil || len(leases) != 1 {
			t.Fatalf("Acquire %s = %v, %v", owner, leases, err)
		}
	}
	if n, err := store.Expire(ctx, "may-1"); err != nil || n != 1 {
		t.Fatalf("Expire = %d, %v; muốn 1", n, err)
	}
	leases, err := store.Acquire(ctx, "may-1", refs, 4)
	if err != nil || len(leases) != 1 || leases[0].RuleID != "a" || leases[0].Epoch != 2 {
		t.Errorf("Acquire sau Expire = %+v, %v; muốn đúng luật a, thế hệ 2", leases, err)
	}
	if n, err := store.Expire(ctx, "khong-ai"); err != nil || n != 0 {
		t.Errorf("Expire tên không giữ gì = %d, %v; muốn 0", n, err)
	}
}

// TestStateStore_ClockGoesBack: đồng hồ vừa bị chỉnh lùi bảy giờ thì giờ hẹn của mọi luật nằm ở tương lai xa. Luật lành hẹn quá một chu kỳ, và luật từng sập hẹn quá sáu giờ, là tới hạn ngay; giờ hẹn hợp lý thì vẫn phải chờ.
func TestStateStore_ClockGoesBack(t *testing.T) {
	t.Parallel()
	admin, cfg := database(t)
	store := detect.NewPostgresState(connect(t, cfg.PostgresDSN), cfg.Install.ID, nil)
	ctx := t.Context()
	refs := make([]detect.RuleRef, 0, 4)
	for _, id := range []string{"lanh", "lanh-dung-hen", "sap", "sap-dung-hen"} {
		refs = append(refs, detect.RuleRef{ID: id, Version: 1, Every: time.Minute})
		if _, err := store.Register(ctx, refs[len(refs)-1]); err != nil {
			t.Fatal(err)
		}
	}
	exec(t, admin, `UPDATE siem.rule_state SET crashes = CASE WHEN rule_id LIKE 'sap%' THEN 4 ELSE 0 END,
		next_run_at = now() + CASE rule_id WHEN 'lanh-dung-hen' THEN interval '1 minute' WHEN 'sap-dung-hen' THEN interval '6 hours' ELSE interval '7 hours' END`)
	healthy, err := store.Acquire(ctx, "a", refs, 4)
	if err != nil || len(healthy) != 1 || healthy[0].RuleID != "lanh" {
		t.Errorf("Acquire = %+v, %v; muốn đúng luật lành hẹn ở tương lai xa", healthy, err)
	}
	if due, err := store.SuspectDue(ctx, refs); err != nil || !due {
		t.Errorf("SuspectDue = %v, %v", due, err)
	}
	if l, ok, err := store.AcquireSuspect(ctx, "a", refs); err != nil || !ok || l.RuleID != "sap" {
		t.Errorf("AcquireSuspect = %+v, %v, %v; muốn luật sap", l, ok, err)
	}
	if l, ok, err := store.AcquireSuspect(ctx, "a", refs); err != nil || ok {
		t.Errorf("AcquireSuspect lần hai = %+v, %v; luật kia chưa hết sáu giờ lùi", l, err)
	}
}

// TestStateStore_ConcurrentAcquire: nhiều bản hỏi đúng cùng một lúc thì mỗi luật vẫn chỉ vào tay
// một bản. Lặp nhiều vòng, vì tranh chấp chỉ lộ ra khi các câu UPDATE thật sự chồng nhau.
func TestStateStore_ConcurrentAcquire(t *testing.T) {
	t.Parallel()
	admin, cfg := database(t)
	store := detect.NewPostgresState(connect(t, cfg.PostgresDSN), cfg.Install.ID, nil)
	var refs []detect.RuleRef
	for i := range 40 {
		ref := detect.RuleRef{ID: fmt.Sprintf("r%02d", i), Version: 1}
		refs = append(refs, ref)
		if _, err := store.Register(t.Context(), ref); err != nil {
			t.Fatal(err)
		}
	}
	for round := range 20 {
		exec(t, admin, `UPDATE siem.rule_state SET lease_owner = NULL, lease_until = NULL`)
		var (
			mu     sync.Mutex
			owners = map[string]int{} // luật → số lần được cấp trong vòng này
			wg     sync.WaitGroup
		)
		start := make(chan struct{})
		for i := range 8 {
			wg.Go(func() {
				<-start
				leases, err := store.Acquire(t.Context(), fmt.Sprintf("o%d", i), refs, len(refs))
				if err != nil {
					t.Error(err)
				}
				mu.Lock()
				defer mu.Unlock()
				for _, l := range leases {
					owners[l.RuleID]++
				}
			})
		}
		close(start)
		wg.Wait()
		for id, n := range owners {
			if n > 1 {
				t.Fatalf("vòng %d: luật %s được cấp cho %d bản", round, id, n)
			}
		}
		if len(owners) != len(refs) {
			t.Fatalf("vòng %d: %d luật được cấp, muốn %d", round, len(owners), len(refs))
		}
	}
}

// overlap ghi lại lần chạy nào của luật nào chạy trên bản nào, và bắt hai lần chạy chồng nhau.
type overlap struct {
	mu      sync.Mutex
	running map[string]string   // luật → bản đang chạy nó
	runs    map[string][]string // bản → các luật đã chạy
	clashes []string
}

// on trả Evaluator của bản name.
func (o *overlap) on(name string) detect.Evaluator {
	return evalFunc(func(ctx context.Context, r detect.Rule, _, now time.Time) (detect.Result, error) {
		o.mu.Lock()
		if other, busy := o.running[r.ID]; busy {
			o.clashes = append(o.clashes, r.ID+" trên "+other+" và "+name)
		}
		o.running[r.ID] = name
		o.runs[name] = append(o.runs[name], r.ID)
		o.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-time.After(500 * time.Millisecond): // đủ lâu để bản kia hỏi trong lúc này
		}
		o.mu.Lock()
		delete(o.running, r.ID)
		o.mu.Unlock()
		return detect.Result{CoveredUntil: now}, ctx.Err()
	})
}

// count trả số lần chạy đã bắt đầu.
func (o *overlap) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := 0
	for _, r := range o.runs {
		n += len(r)
	}
	return n
}

// TestLease_TwoInstances: hai bản jobs trên cùng PostgreSQL chia nhau tám luật, mỗi luật đúng một
// chủ, và mọi mốc đều tiến.
func TestLease_TwoInstances(t *testing.T) {
	t.Parallel()
	ids := []string{"r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8"}
	admin, cfg := database(t, ids...)
	seen := &overlap{running: map[string]string{}, runs: map[string][]string{}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var wg sync.WaitGroup
	for _, name := range []string{"a", "b"} {
		scheduler := detect.NewScheduler(detect.SchedulerConfig{
			Load: detect.NewLoader(connect(t, cfg.PostgresDSN)).Load, Store: detect.NewPostgresState(connect(t, cfg.PostgresDSN), cfg.Install.ID, nil), Evaluator: seen.on(name),
			Owner: name, Log: slog.New(slog.DiscardHandler),
		})
		wg.Go(func() {
			if err := scheduler.Run(ctx); err != nil {
				t.Errorf("Run %s: %v", name, err)
			}
		})
	}
	eventually(t, "tám mốc đã ghi", func() bool {
		var n int
		err := admin.QueryRow(t.Context(), `SELECT count(*) FROM siem.rule_state WHERE last_ok_at IS NOT NULL AND lease_owner IS NULL`).Scan(&n)
		return err == nil && n == len(ids)
	})
	cancel()
	wg.Wait()

	if len(seen.clashes) > 0 {
		t.Errorf("hai lần chạy chồng nhau: %v", seen.clashes)
	}
	if got := seen.count(); got != len(ids) {
		t.Errorf("số lần chạy = %d, muốn mỗi luật đúng một lần: %v", got, seen.runs)
	}
	var bad int
	if err := admin.QueryRow(t.Context(), `SELECT count(*) FROM siem.rule_state WHERE lease_epoch <> 1 OR started_at IS NOT NULL`).Scan(&bad); err != nil {
		t.Fatal(err)
	}
	if bad != 0 {
		t.Errorf("%d luật được cấp quyền hơn một lần hay còn dấu", bad)
	}
}

// running là một target jobs đang chạy.
type running struct {
	ready  *health.Checker
	cancel context.CancelFunc
	done   chan error
}

// start dựng và chạy target; lúc bài xong thì tắt.
func start(t *testing.T, cfg detect.Config, reg *prometheus.Registry) *running {
	t.Helper()
	return startLogged(t, cfg, reg, slog.New(slog.DiscardHandler))
}

// startLogged là start với logger của người gọi, để bài xét jobs đã log gì.
func startLogged(t *testing.T, cfg detect.Config, reg *prometheus.Registry, log *slog.Logger) *running {
	t.Helper()
	svc, err := detect.New(t.Context(), cfg, log, reg)
	if err != nil {
		t.Fatalf("detect.New: %v", err)
	}
	r := &running{ready: health.NewChecker(nil), done: make(chan error, 1)}
	probe := r.ready.Probe("jobs")
	ctx, cancel := context.WithCancel(t.Context())
	r.cancel = cancel
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		err := svc.Run(ctx, probe)
		if cerr := svc.Close(context.WithoutCancel(ctx)); cerr != nil {
			t.Errorf("Close: %v", cerr)
		}
		r.done <- err
	}()
	t.Cleanup(func() { cancel(); <-stopped })
	return r
}

// eventually hỏi ok mỗi 20 ms tới khi nó đúng; quá waitLimit thì hỏng bài và nói đang chờ gì.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(waitLimit); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("quá %s mà chưa: %s", waitLimit, what)
		}
	}
}

// TestJobs_PostgresDownAtStart: PostgreSQL chưa trả lời lúc khởi động thì jobs không thoát; khi nó
// trở lại, luật được đăng ký, chạy, và metric tuổi mốc xuất hiện.
func TestJobs_PostgresDownAtStart(t *testing.T) {
	t.Parallel()
	admin, cfg := database(t, "r1")
	u, err := url.Parse(cfg.PostgresDSN.Reveal())
	if err != nil {
		t.Fatalf("DSN không phải URL: %v", err)
	}
	proxy := testkit.NewProxy(t, u.Host)
	u.Host = proxy.Addr()
	cfg.PostgresDSN = logging.Secret(u.String())
	proxy.Cut()
	reg := prometheus.NewRegistry()
	r := start(t, cfg, reg)

	select {
	case err := <-r.done:
		t.Fatalf("jobs thoát khi PostgreSQL chết: %v", err)
	case <-time.After(2 * time.Second):
	}
	proxy.Restore()
	eventually(t, "luật chạy sau khi PostgreSQL trở lại", func() bool {
		var n int
		err := admin.QueryRow(t.Context(), `SELECT count(*) FROM siem.rule_state WHERE last_ok_at IS NOT NULL`).Scan(&n)
		return err == nil && n == 1
	})
	eventually(t, "metric tuổi mốc", func() bool {
		families, err := reg.Gather()
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, f := range families {
			names = append(names, f.GetName())
		}
		return slices.Contains(names, "siem_detect_mark_age_seconds")
	})
	r.cancel()
	if err := <-r.done; err != nil {
		t.Errorf("Run khi tắt = %v, muốn nil", err)
	}
}

// TestStartup_RejectsDatabase: database của bản cài khác hay chưa migrate thì Run trả lỗi nói phải
// sửa gì, và không ghi gì vào đó.
func TestStartup_RejectsDatabase(t *testing.T) {
	t.Parallel()
	admin, base := database(t, "r1")
	empty, _ := testkit.PostgresDatabase(t)
	for _, tt := range []struct {
		name string
		edit func(*detect.Config)
		want string
	}{
		{"bản cài khác", func(c *detect.Config) { c.Install.ID = uuid.MustParse("0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516") }, "does not match"},
		{"chưa migrate", func(c *detect.Config) { c.PostgresDSN = empty }, "siemctl migrate up"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := base
			tt.edit(&cfg)
			select {
			case err := <-start(t, cfg, prometheus.NewRegistry()).done:
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Errorf("Run = %v, muốn nêu %q", err, tt.want)
				}
			case <-time.After(waitLimit):
				t.Fatal("jobs không thoát")
			}
		})
	}
	var rows int
	if err := admin.QueryRow(t.Context(), `SELECT count(*) FROM siem.rule_state`).Scan(&rows); err != nil || rows != 0 {
		t.Errorf("database bị từ chối có %d dòng rule_state, %v; muốn 0", rows, err)
	}
}
