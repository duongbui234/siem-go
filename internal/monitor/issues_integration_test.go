//go:build integration

package monitor_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: việc `issues` trong vòng việc nền thật, trên PostgreSQL thật, đăng nhập bằng siem_app. Kết quả của các việc khác được gieo bằng lease.Record, đúng câu SQL mà
// việc thật dùng.

// bench là một PostgreSQL trống cùng việc `issues` canh ba việc archive, reconcile và wal-check.
type bench struct {
	admin, app *pgxpool.Pool
	api        *pgxpool.Pool // siem_api, cho bài cần ghi như target api
	jobs       []string
	onStore    []string // phần của jobs cần ClickHouse
	reg        *prometheus.Registry
	log        strings.Builder // chỉ đọc khi không lượt nào đang chạy
}

// newBench dựng bench; app chạy ở chế độ exec của pgx, chế độ khó tính hơn về kiểu tham số.
func newBench(t *testing.T) *bench {
	t.Helper()
	b := &bench{jobs: []string{"archive", "reconcile", "wal-check"}}
	dsn := testkit.MigratedPostgres(t)
	for pool, from := range map[**pgxpool.Pool]string{
		&b.admin: dsn.Reveal(),
		&b.app:   testkit.PostgresDSNAs(t, dsn, "siem_app", testkit.PostgresServicePassword).Reveal(),
		&b.api:   testkit.PostgresDSNAs(t, dsn, "siem_api", testkit.PostgresServicePassword).Reveal(),
	} {
		cfg, err := pgxpool.ParseConfig(from)
		if err != nil {
			t.Fatalf("DSN: %v", err)
		}
		if pool == &b.app {
			cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeExec
		}
		p, err := pgxpool.NewWithConfig(t.Context(), cfg)
		if err != nil {
			t.Fatalf("pool: %v", err)
		}
		t.Cleanup(p.Close)
		*pool = p
	}
	return b
}

// ran ghi một lượt của việc job: tốt với các sự cố problems, hay hỏng khi err khác nil.
func (b *bench) ran(t *testing.T, job string, err error, problems ...lease.Problem) {
	t.Helper()
	if err := lease.Record(t.Context(), b.app, job, 10*time.Minute, lease.Outcome{Problems: problems}, err); err != nil {
		t.Fatal(err)
	}
}

// exec chạy một câu bằng tài khoản quản trị.
func (b *bench) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := b.admin.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// pass chạy đúng một lượt của việc `issues` trong một vòng việc nền thật, và trả lỗi của lượt đó.
func (b *bench) pass(t *testing.T) error {
	t.Helper()
	b.exec(t, "UPDATE siem.job_state SET next_run_at = now(), started_at = NULL, crashes = 0 WHERE job = 'issues'")
	b.reg = prometheus.NewRegistry()
	m, err := monitor.New(monitor.Config{DB: b.app, Jobs: b.jobs, OnStore: b.onStore, ArchiveEvery: 30 * time.Minute, Tell: app.TellIssues, Log: slog.New(slog.NewTextHandler(&b.log, nil))}, b.reg)
	if err != nil {
		t.Fatal(err)
	}
	return b.once(t, m.Job())
}

// once chạy đúng một lượt của job trong một vòng việc nền thật, rồi trả lỗi của lượt đó. Lượt sau chờ tới khi vòng tắt, nên kết quả của lượt đầu đã nằm trong job_state.
func (b *bench) once(t *testing.T, job lease.Job) error {
	t.Helper()
	done, once := make(chan error, 1), false
	run := job.Run
	job.Run = func(ctx context.Context, h *lease.Held) (lease.Outcome, error) {
		if once {
			<-ctx.Done()
			return lease.Outcome{}, ctx.Err()
		}
		once = true
		out, err := run(ctx, h)
		done <- err
		return out, err
	}
	r, err := lease.NewRunner(lease.RunnerConfig{DB: b.app, Owner: "test", Reclaim: true, Jobs: []lease.Job{job}, Log: slog.New(slog.DiscardHandler)}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- r.Run(ctx) }()
	select {
	case err = <-done:
	case <-ctx.Done():
		t.Fatalf("lượt %s không xong trong 30 giây", job.Name)
	}
	cancel()
	if err := <-stopped; err != nil {
		t.Fatalf("Run: %v", err)
	}
	return err
}

// open chạy một lượt, đòi nó tốt, rồi trả các sự cố đang mở dạng "khoá/việc", thêm "!" khi gấp; gấp đứng trước.
func (b *bench) open(t *testing.T) []string {
	t.Helper()
	if err := b.pass(t); err != nil {
		t.Fatalf("lượt issues: %v", err)
	}
	issues, err := monitor.Open(t.Context(), b.admin)
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, i := range issues {
		s := i.Key + "/" + i.Origin
		if i.Urgent {
			s += "!"
		}
		out = append(out, s)
	}
	return out
}

// want so danh sách sự cố đang mở.
func want(t *testing.T, step string, got []string, list ...string) {
	t.Helper()
	if diff := cmp.Diff(append([]string{}, list...), got); diff != "" {
		t.Errorf("%s (-muốn +được):\n%s", step, diff)
	}
}

// Các sự cố dùng trong bài.
var (
	late   = lease.Problem{Key: "backup-late", Text: "sao lưu trễ 3h"}
	lateUp = lease.Problem{Key: "backup-late", Urgent: true, Text: "sao lưu trễ 25h"}
	full   = lease.Problem{Key: "archive-full", Urgent: true, Text: "bản lưu đã chạm trần"}
	wal    = lease.Problem{Key: "wal-late", Text: "WAL chưa ra khỏi máy"}
)

// errBroken là lỗi của một lượt hỏng.
var errBroken = errors.New("kho đối tượng không trả lời")

// TestIssues_Lifecycle: mở một lần dù thấy lại bao nhiêu lượt, nhẹ thành gấp thì vẫn là sự cố đó, hết thì tự đóng, và lần sau xảy ra lại là một sự cố khác.
func TestIssues_Lifecycle(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	want(t, "chưa việc nào chạy", b.open(t))

	b.ran(t, "archive", nil, late)
	want(t, "mở", b.open(t), "backup-late/archive")
	first, err := monitor.Open(t.Context(), b.admin)
	if err != nil || len(first) != 1 {
		t.Fatalf("Open: %+v, %v", first, err)
	}
	b.ran(t, "archive", nil, late)
	want(t, "thấy lại", b.open(t), "backup-late/archive")

	b.ran(t, "archive", nil, lateUp)
	want(t, "thành gấp", b.open(t), "backup-late/archive!")
	again, err := monitor.Open(t.Context(), b.admin)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 1 || again[0].ID != first[0].ID || !again[0].OpenedAt.Equal(first[0].OpenedAt) || again[0].Summary != lateUp.Text {
		t.Errorf("sau ba lượt: %+v, muốn vẫn là sự cố đầu tiên %+v với câu mới", again, first)
	}
	b.ran(t, "archive", nil, late)
	want(t, "nhẹ lại: đã báo gấp thì giữ gấp tới khi đóng", b.open(t), "backup-late/archive!")

	b.ran(t, "archive", nil)
	want(t, "hết", b.open(t))
	b.ran(t, "archive", nil, late)
	want(t, "xảy ra lại", b.open(t), "backup-late/archive")

	all, err := monitor.Recent(t.Context(), b.admin, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 || !all[0].ClosedAt.IsZero() || all[1].ClosedAt.IsZero() || all[1].ID != first[0].ID {
		t.Errorf("trong một giờ qua: %+v, muốn một đang mở rồi một đã đóng", all)
	}
	b.ran(t, "wal-check", nil, full)
	want(t, "gấp ngay từ lúc mở", b.open(t), "archive-full/wal-check!", "backup-late/archive")
	for line, times := range map[string]int{
		`level=WARN msg="issue opened" issue=backup-late`: 2, `level=ERROR msg="issue became urgent" issue=backup-late`: 1,
		`level=INFO msg="issue closed" issue=backup-late`: 1, `level=ERROR msg="issue opened" issue=archive-full`: 1,
	} {
		if n := strings.Count(b.log.String(), line); n != times {
			t.Errorf("%q có %d dòng log, muốn %d:\n%s", line, n, times, b.log.String())
		}
	}
}

// TestIssues_FailedJobClosesNothing_INV06: việc hỏng, sập hay thôi chạy thì không ai biết sự cố của nó đã hết chưa. Coi là hết thì mọi sự cố tự đóng đúng lúc hệ đang hỏng.
func TestIssues_FailedJobClosesNothing_INV06(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.ran(t, "archive", nil, full)
	b.ran(t, "wal-check", nil, wal)
	want(t, "mở", b.open(t), "archive-full/archive!", "wal-late/wal-check")

	// Lượt sau hỏng: detail vẫn là của lượt tốt cũ. Rồi xoá cả danh sách đó, để chắc là nó không được đọc.
	b.ran(t, "archive", errBroken)
	b.exec(t, "UPDATE siem.job_state SET detail = '{}' WHERE job = 'archive'")
	want(t, "việc hỏng", b.open(t), "archive-full/archive!", "wal-late/wal-check")

	b.exec(t, "UPDATE siem.job_state SET detail = '{}', last_ok_at = now() - interval '31 minutes' WHERE job = 'wal-check'") // chu kỳ là 10 phút
	want(t, "việc thôi chạy", b.open(t), "archive-full/archive!", "wal-late/wal-check")

	b.ran(t, "archive", nil)
	b.ran(t, "wal-check", nil)
	want(t, "chạy lại được, và đã hết", b.open(t))
}

// TestIssues_OriginOwnsItsIssues: lượt xanh của việc này không nói gì về việc khác. Hai việc lỡ dùng chung một khoá thì việc thứ hai không sửa được sự cố của việc đầu.
// Việc đã gỡ khỏi cấu hình thì không còn ai đóng hộ, nên sự cố của nó đóng luôn.
func TestIssues_OriginOwnsItsIssues(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.ran(t, "archive", nil, late)
	b.ran(t, "reconcile", nil)
	want(t, "đối soát xanh", b.open(t), "backup-late/archive")
	b.ran(t, "reconcile", nil, lateUp)
	want(t, "đối soát dùng khoá của bản lưu", b.open(t), "backup-late/archive")
	b.ran(t, "reconcile", nil)
	want(t, "đối soát thôi dùng", b.open(t), "backup-late/archive")

	b.jobs = []string{"reconcile", "wal-check"}
	want(t, "tắt bản lưu trong cấu hình", b.open(t))
}

// TestIssues_BadListHurtsOnlyItself: một việc trả khoá trùng nhau thì gộp, trả khoá sai dạng thì chỉ phần của nó hỏng: sự cố của các việc khác vẫn phải tới nơi.
func TestIssues_BadListHurtsOnlyItself(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.ran(t, "archive", nil, lease.Problem{Key: "Sai Dạng", Text: "x"})
	b.ran(t, "reconcile", nil, late, lateUp)
	b.ran(t, "wal-check", nil, wal)
	if err := b.pass(t); err == nil {
		t.Error("khoá sai dạng mà lượt vẫn báo tốt")
	}
	issues, err := monitor.Open(t.Context(), b.admin)
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 2 || issues[0].Key != "backup-late" || !issues[0].Urgent || issues[0].Summary != "sao lưu trễ 25h; sao lưu trễ 3h" || issues[1].Key != "wal-late" {
		t.Errorf("đang mở %+v, muốn sự cố gộp của reconcile rồi của wal-check", issues)
	}
}

// TestIssues_AppCannotErase: chiếm được jobs cũng không xoá được dấu vết của một sự cố: không xoá dòng, không đổi tên, không đổi giờ mở.
func TestIssues_AppCannotErase(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.ran(t, "archive", nil, full)
	want(t, "mở", b.open(t), "archive-full/archive!")
	for _, sql := range []string{
		"DELETE FROM siem.health_issues", "UPDATE siem.health_issues SET issue_key = 'khac'",
		"UPDATE siem.health_issues SET opened_at = now()", "UPDATE siem.health_issues SET origin = 'khac'",
	} {
		if _, err := b.app.Exec(t.Context(), sql); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%s: %v, muốn bị từ chối", sql, err)
		}
	}
}

// off cho d trôi qua mà siem-go không chạy: mọi giờ đã ghi lùi về quá khứ chừng ấy.
func (b *bench) off(t *testing.T, d time.Duration) {
	t.Helper()
	b.exec(t, "UPDATE siem.run_spans SET started_at = started_at - $1::interval, last_tick_at = last_tick_at - $1::interval", d)
	b.exec(t, "UPDATE siem.job_state SET last_ok_at = last_ok_at - $1::interval, registered_at = registered_at - $1::interval, next_run_at = next_run_at - $1::interval", d)
}

// on bật siem-go và cho nó chạy d mà không việc nào khác chạy được, mỗi phút một nhịp.
func (b *bench) on(t *testing.T, d time.Duration) {
	t.Helper()
	for i := range int(d/time.Minute) + 1 {
		if i > 0 {
			b.off(t, time.Minute)
		}
		if err := lease.Tick(t.Context(), b.app); err != nil {
			t.Fatal(err)
		}
	}
}

// TestAlarms_MachineOff8Hours: tắt máy qua đêm rồi bật lại thì không sự cố nào mở, dù mọi việc nền đều đã lỡ tám giờ. Để máy chạy tiếp mà chúng vẫn không chạy thì có.
func TestAlarms_MachineOff8Hours(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	for _, job := range b.jobs {
		b.ran(t, job, nil)
	}
	want(t, "đang chạy tốt", b.open(t))
	b.off(t, 8*time.Hour)
	want(t, "vừa bật máy", b.open(t))
	b.on(t, 20*time.Minute)
	want(t, "bật được 20 phút, chu kỳ là 10 phút", b.open(t))
	b.ran(t, "archive", nil)
	b.ran(t, "wal-check", nil)
	b.on(t, 11*time.Minute)
	want(t, "một việc vẫn chưa chạy", b.open(t), "job-late:reconcile/issues")
	b.ran(t, "reconcile", nil)
	want(t, "nó chạy được", b.open(t))
}

// TestAlarms_CrashLoopStillFires: jobs cứ năm phút sập một lần, mỗi lần 90 giây mới lên lại, và một việc nền không bao giờ kịp xong. Đếm lại từ 0 sau mỗi lần bật thì không gì được báo.
func TestAlarms_CrashLoopStillFires(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.ran(t, "archive", nil)
	b.ran(t, "wal-check", nil)
	b.ran(t, "reconcile", nil)
	want(t, "đang chạy tốt", b.open(t))
	for range 5 {
		b.on(t, 5*time.Minute)
		b.off(t, 90*time.Second)
	}
	b.ran(t, "archive", nil)
	b.ran(t, "wal-check", nil)
	b.ran(t, "reconcile", errBroken)
	want(t, "sau năm lần sập", b.open(t), "job-late:reconcile/issues")
	b.on(t, 40*time.Minute)
	b.ran(t, "archive", nil)
	b.ran(t, "wal-check", nil)
	want(t, "hơn một giờ thì là gấp", b.open(t), "job-late:reconcile/issues!")
}

// TestJobs_NeverRan_Nano7: việc hỏng từ ngày đầu không có lần tốt nào để đo tuổi. Nó vẫn phải được báo, tính từ lúc đăng ký, và câu báo nói loại lỗi.
func TestJobs_NeverRan_Nano7(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.ran(t, "archive", errBroken)
	want(t, "vừa đăng ký", b.open(t))
	b.on(t, 31*time.Minute)
	want(t, "quá ba chu kỳ", b.open(t), "job-late:archive/issues")
	issues, err := monitor.Open(t.Context(), b.admin)
	if err != nil || len(issues) != 1 || !strings.Contains(issues[0].Summary, "chưa chạy xong lần nào") || !strings.Contains(issues[0].Summary, "lỗi: error") {
		t.Errorf("%+v, %v; muốn câu nói chưa chạy xong lần nào và loại lỗi", issues, err)
	}
}
