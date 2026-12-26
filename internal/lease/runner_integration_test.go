//go:build integration

package lease_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: lease.Runner trên PostgreSQL thật của lab (LLD 05 mục 3.2, 9), đăng nhập bằng siem_app như jobs.

// childDSN là biến đưa DSN cho tiến trình con của TestRunner_KilledMidRun_INV14.
const childDSN = "SIEM_TEST_LEASE_CHILD_DSN"

// TestMain cho phép chính tệp test này chạy lại làm một tiến trình jobs thật, để bài kill -9 giết được nó.
func TestMain(m *testing.M) {
	if dsn := os.Getenv(childDSN); dsn != "" {
		runChild(dsn)
		return
	}
	m.Run() // gói testing tự thoát với đúng mã
}

// runChild nhận việc "slow", báo ra stdout rồi treo tới khi bị giết.
func runChild(dsn string) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		panic(err)
	}
	r, err := lease.NewRunner(lease.RunnerConfig{
		DB: pool, Owner: "child", Log: slog.New(slog.DiscardHandler),
		Jobs: []lease.Job{{Name: "slow", Period: time.Hour, Retry: time.Minute, Run: func(ctx context.Context, _ *lease.Held) (lease.Outcome, error) {
			fmt.Println("running")
			<-ctx.Done()
			return lease.Outcome{}, ctx.Err()
		}}},
	}, prometheus.NewRegistry())
	if err != nil {
		panic(err)
	}
	_ = r.Run(ctx)
}

// logBuffer là bộ đệm log dùng chung giữa Runner và bài thử.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

// Write nối p vào bộ đệm.
func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// String trả mọi thứ đã ghi.
func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// database là một PostgreSQL đã migrate với hai đường vào: admin để bài dựng tình huống và đọc bảng, app
// là tài khoản siem_app mà jobs dùng.
type database struct {
	admin, app *pgxpool.Pool
	dsn        logging.Secret // của siem_app
}

// newDatabase dựng database riêng cho một bài.
func newDatabase(t *testing.T) database {
	t.Helper()
	admin := testkit.MigratedPostgres(t)
	app := testkit.PostgresDSNAs(t, admin, "siem_app", testkit.PostgresServicePassword)
	return database{admin: connect(t, admin), app: connect(t, app), dsn: app}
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

// exec chạy một câu bằng tài khoản quản trị.
func (d database) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := d.admin.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// row là phần của một dòng job_state mà các bài so.
type row struct {
	Epoch     int64
	Crashes   int
	Started   bool
	Held      bool
	OK        bool
	LastError string
	Request   bool
	Due       bool // tới hạn chạy ngay
}

// row đọc dòng của việc job.
func (d database) row(t *testing.T, job string) row {
	t.Helper()
	var r row
	err := d.admin.QueryRow(t.Context(), `SELECT lease_epoch, crashes, started_at IS NOT NULL, lease_owner IS NOT NULL,
		last_ok_at IS NOT NULL, coalesce(last_error, ''), request IS NOT NULL, next_run_at <= now()
		FROM siem.job_state WHERE job = $1`, job).
		Scan(&r.Epoch, &r.Crashes, &r.Started, &r.Held, &r.OK, &r.LastError, &r.Request, &r.Due)
	if err != nil {
		t.Fatalf("đọc job_state của %s: %v", job, err)
	}
	return r
}

// running là một Runner đang chạy trong bài.
type running struct {
	logs *logBuffer
	reg  *prometheus.Registry
	stop func()
}

// start chạy một Runner với nhịp 50 ms. stop tắt nó và đòi Run về không lỗi; bài hỏng giữa chừng thì
// Cleanup tắt.
func (d database) start(t *testing.T, owner string, jobs ...lease.Job) running {
	t.Helper()
	r := running{logs: &logBuffer{}, reg: prometheus.NewRegistry()}
	runner, err := lease.NewRunner(lease.RunnerConfig{
		DB: d.app, Owner: owner, Jobs: jobs, Log: slog.New(slog.NewTextHandler(r.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}, r.reg)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	lease.SetTick(runner, 50*time.Millisecond)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()
	r.stop = sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run = %v, muốn nil", err)
		}
	})
	t.Cleanup(r.stop)
	return r
}

// eventually thăm ok mỗi 20 ms tới khi đúng, tối đa 20 giây.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("chờ quá 20 giây: %s", what)
		}
	}
}

// metric trả các chuỗi của số đo name: khoá là giá trị các nhãn nối bằng "/".
func metric(t *testing.T, reg *prometheus.Registry, name string) map[string]float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, m := range f.GetMetric() {
			var labels []string
			for _, l := range m.GetLabel() {
				labels = append(labels, l.GetValue())
			}
			out[strings.Join(labels, "/")] = m.GetCounter().GetValue() + m.GetGauge().GetValue()
		}
	}
	return out
}

// receive nhận một giá trị trong 20 giây.
func receive[T any](t *testing.T, what string, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(20 * time.Second):
		t.Fatalf("chờ quá 20 giây: %s", what)
		panic("unreachable")
	}
}

// job trả một việc một giờ một lần tên name.
func job(name string, run func(context.Context, *lease.Held) (lease.Outcome, error)) lease.Job {
	return lease.Job{Name: name, Period: time.Hour, Retry: time.Hour, Run: run}
}

// TestRunner_RecordsResults: một lượt tốt nhả quyền, ghi báo cáo cùng sự cố và hẹn sau một chu kỳ; một
// lượt lỗi ghi LOẠI lỗi chứ không ghi thông điệp (T-17), và không đụng tới lần tốt gần nhất. Again thì
// chạy tiếp ngay.
func TestRunner_RecordsResults_T17(t *testing.T) {
	t.Parallel()
	d := newDatabase(t)
	var turns atomic.Int32
	r := d.start(t, "a",
		job("good", func(context.Context, *lease.Held) (lease.Outcome, error) {
			n := turns.Add(1)
			return lease.Outcome{
				Report: map[string]int{"turn": int(n)}, Again: n < 3,
				Problems: []lease.Problem{{Key: "k", Urgent: true, Text: "chỗ lệch"}},
			}, nil
		}),
		job("bad", func(context.Context, *lease.Held) (lease.Outcome, error) {
			return lease.Outcome{}, errors.New("Failed password for root")
		}),
	)
	eventually(t, "hai việc chạy xong", func() bool { return turns.Load() == 3 && d.row(t, "bad").LastError != "" && !d.row(t, "good").Held })
	// Tuổi được đọc ở nhịp của vòng, riêng khỏi lúc việc xong: dừng ngay thì có khi chưa nhịp nào kịp đọc.
	eventually(t, "tuổi của cả hai việc được đọc", func() bool { return len(metric(t, r.reg, "siem_job_last_ok_age_seconds")) == 2 })
	r.stop()

	if diff := cmp.Diff(row{Epoch: 3, OK: true}, d.row(t, "good")); diff != "" {
		t.Errorf("việc tốt (-muốn +được):\n%s", diff)
	}
	if diff := cmp.Diff(row{Epoch: 1, LastError: "error"}, d.row(t, "bad")); diff != "" {
		t.Errorf("việc lỗi (-muốn +được):\n%s", diff)
	}
	got, err := lease.ReadStatus(t.Context(), d.app, "good")
	if err != nil {
		t.Fatalf("ReadStatus: %v", err)
	}
	if time.Since(got.LastOK) > time.Minute || got.Age < 0 || got.Age > time.Minute {
		t.Errorf("LastOK = %s, Age = %s; muốn vừa xong", got.LastOK, got.Age)
	}
	got.LastOK, got.Age = time.Time{}, 0
	want := lease.Status{Period: time.Hour, Problems: []lease.Problem{{Key: "k", Urgent: true, Text: "chỗ lệch"}}, Report: json.RawMessage(`{"turn": 3}`)}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("ReadStatus (-muốn +được):\n%s", diff)
	}
	if diff := cmp.Diff(map[string]float64{"bad/error": 1, "good/ok": 3}, metric(t, r.reg, "siem_job_runs_total")); diff != "" {
		t.Errorf("siem_job_runs_total (-muốn +được):\n%s", diff)
	}
	ages := metric(t, r.reg, "siem_job_last_ok_age_seconds")
	if _, ok := ages["bad"]; !ok || len(ages) != 2 || ages["bad"] < 0 || ages["bad"] > 60 {
		t.Errorf("siem_job_last_ok_age_seconds = %v, muốn có cả việc chưa lần nào tốt, tính từ lúc đăng ký", ages)
	}
	if _, err := lease.ReadStatus(t.Context(), d.app, "chua-co"); !errors.Is(err, lease.ErrUnknownJob) {
		t.Errorf("việc chưa đăng ký: %v, muốn ErrUnknownJob", err)
	}
}

// TestRunner_ExecMode: ở chế độ exec của pgx, chế độ duy nhất dùng được sau một bộ gộp kết nối, kiểu tham số
// suy từ kiểu Go. Kết quả của một lượt, cùng yêu cầu mà nó nhận, vẫn phải ghi được: bị từ chối thì việc nào
// cũng trông như sập giữa chừng và lùi dần tới 6 giờ.
func TestRunner_ExecMode(t *testing.T) {
	t.Parallel()
	d := newDatabase(t)
	d.app = connect(t, d.dsn+"&default_query_exec_mode=exec")
	d.exec(t, `INSERT INTO siem.job_state (job, period, request) VALUES ('good', '1 hour', '{"partition": 3}')`)
	r := d.start(t, "a", job("good", func(_ context.Context, h *lease.Held) (lease.Outcome, error) {
		return lease.Outcome{Report: h.Request}, nil
	}))
	eventually(t, "việc chạy xong", func() bool { return d.row(t, "good").OK })
	r.stop()
	if diff := cmp.Diff(row{Epoch: 1, OK: true}, d.row(t, "good")); diff != "" {
		t.Errorf("dòng của việc (-muốn +được):\n%s", diff)
	}
	s, err := lease.ReadStatus(t.Context(), d.app, "good")
	if err != nil || string(s.Report) != `{"partition": 3}` {
		t.Errorf("báo cáo = %s, %v; muốn đúng yêu cầu đã nhận", s.Report, err)
	}
}

// TestRunner_ClockGoesBack: máy bật lên với đồng hồ đi trước bảy giờ, các việc chạy xong một lượt, rồi đồng hồ được chỉnh lại. Giờ hẹn và dấu sập khi đó nằm ở tương lai; chờ chúng thì bảy giờ liền không việc nào chạy, mà cũng không ai báo. Giờ hẹn còn trong một chu kỳ thì vẫn
// phải được tôn trọng.
func TestRunner_ClockGoesBack(t *testing.T) {
	t.Parallel()
	d := newDatabase(t)
	d.exec(t, `INSERT INTO siem.job_state (job, period, next_run_at, last_ok_at, started_at) VALUES
		('lui', '1 hour', now() + interval '7 hours', now() + interval '6 hours', NULL),
		('sap', '1 hour', now() + interval '7 hours', NULL, now() + interval '6 hours'),
		('dung-hen', '1 hour', now() + interval '59 minutes', now(), NULL)`)
	var early atomic.Bool
	ok := func(context.Context, *lease.Held) (lease.Outcome, error) { return lease.Outcome{}, nil }
	r := d.start(t, "a", job("lui", ok), job("sap", ok), job("dung-hen", func(context.Context, *lease.Held) (lease.Outcome, error) {
		early.Store(true)
		return lease.Outcome{}, nil
	}))
	eventually(t, "hai việc hẹn ở tương lai xa chạy ngay", func() bool { return d.row(t, "lui").Epoch == 1 && d.row(t, "sap").Epoch == 1 })
	r.stop()
	if early.Load() {
		t.Error("việc hẹn sau 59 phút, chu kỳ một giờ, mà đã chạy")
	}
	if s, err := lease.ReadStatus(t.Context(), d.app, "lui"); err != nil || s.Age < 0 {
		t.Errorf("tuổi của lượt tốt = %s, %v; muốn không còn âm", s.Age, err)
	}
}

// TestRunner_KilledMidRun_INV14: tiến trình đang làm dở bị kill -9. Bản khác không nhận được việc khi
// quyền còn hạn; quyền hết hạn thì nhận với thế hệ mới, thấy đó là một lần sập, và chạy lại ngay.
func TestRunner_KilledMidRun_INV14(t *testing.T) {
	t.Parallel()
	d := newDatabase(t)
	child := exec.CommandContext(t.Context(), os.Args[0]) //nolint:gosec // G204, G702: chính tệp test này
	child.Env = append(os.Environ(), childDSN+"="+d.dsn.Reveal())
	child.Stderr = os.Stderr
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(stdout).ReadString('\n'); line != "running\n" {
		t.Fatalf("tiến trình con in %q, %v", line, err)
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = child.Wait()
	if diff := cmp.Diff(row{Epoch: 1, Started: true, Held: true, Due: true}, d.row(t, "slow")); diff != "" {
		t.Fatalf("sau kill -9 (-muốn +được):\n%s", diff)
	}

	ran := make(chan struct{}, 1)
	b := d.start(t, "b", job("slow", func(context.Context, *lease.Held) (lease.Outcome, error) {
		ran <- struct{}{}
		return lease.Outcome{}, nil
	}))
	select {
	case <-ran:
		t.Fatal("b nhận việc khi quyền của tiến trình đã chết còn hạn")
	case <-time.After(500 * time.Millisecond): // mười nhịp của b
	}
	d.exec(t, "UPDATE siem.job_state SET lease_until = now() - interval '1 second'") // thay cho 30 giây chờ
	receive(t, "b nhận việc", ran)
	eventually(t, "b ghi xong", func() bool { return !d.row(t, "slow").Held })
	b.stop()
	if diff := cmp.Diff(row{Epoch: 2, OK: true}, d.row(t, "slow")); diff != "" {
		t.Errorf("sau khi b chạy tốt (-muốn +được):\n%s", diff)
	}
	if !strings.Contains(b.logs.String(), "stopped mid-run last time") || !strings.Contains(b.logs.String(), "crashes=1") {
		t.Errorf("log của b không nói lần trước sập:\n%s", b.logs.String())
	}
}

// TestRunner_CrashBackoff: lần sập đầu chạy lại ngay, các lần sau phải chờ 5 phút, 30 phút, 6 giờ. Dựng
// thẳng trạng thái "đã sập n lần, lần cuối bắt đầu cách đây" rồi xem một nhịp có nhận việc không.
func TestRunner_CrashBackoff(t *testing.T) {
	t.Parallel()
	d := newDatabase(t)
	noop := func(context.Context, *lease.Held) (lease.Outcome, error) {
		return lease.Outcome{}, errors.New("again") // lượt lỗi giữ nguyên số lần sập, để đọc lại được
	}
	type state struct {
		crashes int
		ago     string
		runs    bool
	}
	cases := map[string]state{
		"first":        {0, "1 second", true},
		"second-early": {1, "4 minutes 50 seconds", false},
		"second":       {1, "5 minutes 1 second", true},
		"third-early":  {2, "29 minutes", false},
		"third":        {2, "31 minutes", true},
		"fourth-early": {3, "5 hours 59 minutes", false},
		"fourth":       {3, "6 hours 1 minute", true},
		"tenth-early":  {9, "5 hours 59 minutes", false},
		"tenth":        {9, "6 hours 1 minute", true},
	}
	var jobs []lease.Job
	for name, c := range cases {
		jobs = append(jobs, job(name, noop))
		d.exec(t, `INSERT INTO siem.job_state (job, period, lease_owner, lease_until, lease_epoch, started_at, crashes)
			VALUES ($1, interval '1 hour', 'dead', now() - interval '1 second', 1, now() - $2::text::interval, $3)`, name, c.ago, c.crashes)
	}
	r := d.start(t, "a", jobs...)
	for name, c := range cases {
		if c.runs {
			eventually(t, name+" được chạy", func() bool { return d.row(t, name).LastError == "error" })
		}
	}
	r.stop()
	for name, c := range cases {
		want := row{Epoch: 1, Crashes: c.crashes, Started: true, Held: true, Due: true}
		if c.runs {
			want = row{Epoch: 2, Crashes: c.crashes + 1, LastError: "error"}
		}
		if diff := cmp.Diff(want, d.row(t, name)); diff != "" {
			t.Errorf("%s (-muốn +được):\n%s", name, diff)
		}
	}
}

// TestRunner_PanicCountsAsCrash: việc panic không giết tiến trình, không làm việc khác dừng, và được lùi
// như khi cả tiến trình chết. Log có kiểu của panic, không có giá trị (T-17).
func TestRunner_PanicCountsAsCrash_T17(t *testing.T) {
	t.Parallel()
	d := newDatabase(t)
	var runs, beside atomic.Int32
	r := d.start(t, "a",
		job("broken", func(context.Context, *lease.Held) (lease.Outcome, error) {
			runs.Add(1)
			panic("Failed password for root")
		}),
		job("beside", func(context.Context, *lease.Held) (lease.Outcome, error) {
			return lease.Outcome{Again: beside.Add(1) < 20}, nil
		}),
	)
	eventually(t, "việc bên cạnh chạy 20 lượt", func() bool { return beside.Load() >= 20 })
	eventually(t, "việc hỏng được thử lại một lần", func() bool { return runs.Load() == 2 && !d.row(t, "broken").Held })
	time.Sleep(300 * time.Millisecond) // sáu nhịp nữa: đang lùi 5 phút nên không chạy thêm
	r.stop()
	if n := runs.Load(); n != 2 {
		t.Errorf("việc panic chạy %d lần, muốn 2: lần đầu, một lần lại ngay, rồi lùi", n)
	}
	if diff := cmp.Diff(row{Epoch: 2, Crashes: 1, Started: true, LastError: "panic", Due: true}, d.row(t, "broken")); diff != "" {
		t.Errorf("việc panic (-muốn +được):\n%s", diff)
	}
	if logs := r.logs.String(); !strings.Contains(logs, "panic_type=string") || strings.Contains(logs, "Failed password") {
		t.Errorf("log phải có kiểu của panic mà không có giá trị:\n%s", logs)
	}
}

// TestHeld_StaleEpochWritesNothing_INV14: chủ cũ đứng hình quá hạn, bản khác đã nhận và làm xong. Chủ cũ
// tỉnh dậy: Held.Tx trả ErrLost mà không chạy f, và câu ghi cuối của nó không đổi được gì.
func TestHeld_StaleEpochWritesNothing_INV14(t *testing.T) {
	t.Parallel()
	d := newDatabase(t)
	d.exec(t, "CREATE TABLE siem.probe (who text); GRANT INSERT ON siem.probe TO siem_app")
	write := func(h *lease.Held, who string) error {
		return h.Tx(t.Context(), func(tx pgx.Tx) error {
			_, err := tx.Exec(t.Context(), "INSERT INTO siem.probe VALUES ($1)", who)
			return err
		})
	}
	started, resume, stale := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	a := d.start(t, "a", job("shared", func(_ context.Context, h *lease.Held) (lease.Outcome, error) {
		if err := write(h, "a còn quyền"); err != nil {
			t.Errorf("Tx khi còn quyền: %v", err)
		}
		close(started)
		<-resume // đứng hình: không nhìn ctx
		stale <- write(h, "a mất quyền")
		return lease.Outcome{Report: "của a"}, nil
	}))
	receive(t, "a bắt đầu", started)
	d.exec(t, "UPDATE siem.job_state SET lease_until = now() - interval '1 second'")

	b := d.start(t, "b", job("shared", func(_ context.Context, h *lease.Held) (lease.Outcome, error) {
		return lease.Outcome{Report: "của b"}, write(h, "b")
	}))
	eventually(t, "b làm xong", func() bool { r := d.row(t, "shared"); return r.OK && !r.Held })
	b.stop()
	close(resume)
	if err := receive(t, "a ghi muộn", stale); !errors.Is(err, lease.ErrLost) {
		t.Errorf("Tx của chủ cũ = %v, muốn ErrLost", err)
	}
	a.stop() // chờ câu ghi cuối của a

	if diff := cmp.Diff(row{Epoch: 2, OK: true}, d.row(t, "shared")); diff != "" {
		t.Errorf("dòng việc sau khi a tỉnh dậy (-muốn +được):\n%s", diff)
	}
	s, err := lease.ReadStatus(t.Context(), d.app, "shared")
	if err != nil || string(s.Report) != `"của b"` {
		t.Errorf("báo cáo = %s, %v; muốn của b", s.Report, err)
	}
	var who []string
	if err := d.admin.QueryRow(t.Context(), "SELECT array_agg(who ORDER BY who) FROM siem.probe").Scan(&who); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{"a còn quyền", "b"}, who); diff != "" {
		t.Errorf("dòng đã ghi (-muốn +được):\n%s", diff)
	}
}

// TestAsk_DuringRun: yêu cầu đặt trong lúc việc đang chạy không bị xoá cùng yêu cầu cũ, dù nội dung y hệt;
// nó được chạy ngay sau đó. Lượt lỗi thì giữ yêu cầu cho lần sau.
func TestAsk_DuringRun(t *testing.T) {
	t.Parallel()
	d := newDatabase(t)
	type request struct {
		Full bool `json:"full"`
	}
	ask := func() {
		t.Helper()
		if err := lease.Ask(t.Context(), d.admin, "asked", request{Full: true}); err != nil {
			t.Fatalf("Ask: %v", err)
		}
	}
	if err := lease.Ask(t.Context(), d.admin, "asked", request{}); !errors.Is(err, lease.ErrUnknownJob) {
		t.Fatalf("Ask khi chưa bản jobs nào chạy = %v, muốn ErrUnknownJob", err)
	}
	seen, reply := make(chan json.RawMessage), make(chan error)
	r := d.start(t, "a", job("asked", func(_ context.Context, h *lease.Held) (lease.Outcome, error) {
		seen <- h.Request
		return lease.Outcome{}, <-reply
	}))
	if got := receive(t, "lượt theo lịch", seen); got != nil {
		t.Errorf("lượt theo lịch nhận yêu cầu %s", got)
	}
	ask() // đặt giữa lượt không có yêu cầu nào
	reply <- nil

	first := receive(t, "lượt có yêu cầu", seen)
	ask() // cùng nội dung, đặt giữa lượt đang làm yêu cầu trước
	reply <- nil
	second := receive(t, "lượt của yêu cầu thứ hai", seen)
	for _, got := range []json.RawMessage{first, second} {
		var req request
		if err := json.Unmarshal(got, &req); err != nil || !req.Full {
			t.Errorf("yêu cầu = %s, %v; muốn full = true", got, err)
		}
	}
	if bytes.Equal(first, second) {
		t.Errorf("hai yêu cầu không phân biệt được: %s", first)
	}
	reply <- errors.New("lỗi") // làm hỏng: yêu cầu còn đó cho lần sau
	eventually(t, "lượt lỗi được ghi", func() bool { return d.row(t, "asked").LastError == "error" })
	r.stop()
	if diff := cmp.Diff(row{Epoch: 3, OK: true, LastError: "error", Request: true}, d.row(t, "asked")); diff != "" {
		t.Errorf("sau lượt lỗi (-muốn +được):\n%s", diff)
	}
}

// TestDo: chờ đúng lượt đã thấy yêu cầu. Lượt đang chạy dở lúc đặt mà hỏng thì không phải câu trả lời; lượt
// nhận yêu cầu tốt thì trả báo cáo của nó, hỏng thì trả loại lỗi.
func TestDo(t *testing.T) {
	t.Parallel()
	d := newDatabase(t)
	seen, reply := make(chan json.RawMessage), make(chan error)
	r := d.start(t, "a", job("now", func(_ context.Context, h *lease.Held) (lease.Outcome, error) {
		seen <- h.Request
		return lease.Outcome{Report: string(h.Request)}, <-reply
	}))
	defer r.stop()
	type done struct {
		s   lease.Status
		err error
	}
	do := func(request map[string]int) <-chan done {
		out := make(chan done, 1)
		go func() {
			s, err := lease.Do(t.Context(), d.app, "now", request)
			out <- done{s, err}
		}()
		return out
	}

	receive(t, "lượt theo lịch", seen)
	first := do(map[string]int{"n": 1})
	eventually(t, "yêu cầu được đặt", func() bool { return d.row(t, "now").Request })
	reply <- errors.New("lượt cũ hỏng")
	if got := receive(t, "lượt có yêu cầu", seen); !strings.Contains(string(got), `"n": 1`) {
		t.Errorf("lượt kế nhận %s", got)
	}
	select {
	case early := <-first:
		t.Fatalf("Do trả về khi lượt của nó còn đang chạy: %+v", early)
	default:
	}
	reply <- nil
	if got := receive(t, "Do lần một", first); got.err != nil || !strings.Contains(string(got.s.Report), `\"n\": 1`) {
		t.Errorf("Do = báo cáo %s, %v", got.s.Report, got.err)
	}

	second := do(map[string]int{"n": 2})
	receive(t, "lượt có yêu cầu thứ hai", seen)
	reply <- errors.New("lỗi")
	if got := receive(t, "Do lần hai", second); !errors.Is(got.err, lease.ErrRunFailed) || got.s.LastError != "error" {
		t.Errorf("Do khi lượt hỏng = %v, %q; muốn ErrRunFailed, error", got.err, got.s.LastError)
	}

	// Yêu cầu bị thay trước khi xong: người đặt trước không được nhận báo cáo của lượt nào khác như thể là của mình.
	third := do(map[string]int{"n": 3})
	receive(t, "lượt có yêu cầu thứ ba", seen)
	if err := lease.Ask(t.Context(), d.app, "now", map[string]int{"n": 4}); err != nil {
		t.Fatal(err)
	}
	if got := receive(t, "Do bị thay", third); !errors.Is(got.err, lease.ErrReplaced) {
		t.Errorf("Do khi yêu cầu bị thay = %v, muốn ErrReplaced", got.err)
	}
	reply <- nil
	receive(t, "lượt của yêu cầu thứ tư", seen)
	reply <- nil
}

// TestRunner_ShutdownReleases: tắt giữa một lượt thì quyền được nhả, việc tới hạn ngay cho bản khác, và
// lần đó không bị tính là sập hay lỗi.
func TestRunner_ShutdownReleases(t *testing.T) {
	t.Parallel()
	d := newDatabase(t)
	started := make(chan struct{})
	r := d.start(t, "a", job("long", func(ctx context.Context, _ *lease.Held) (lease.Outcome, error) {
		close(started)
		<-ctx.Done()
		return lease.Outcome{}, ctx.Err()
	}))
	receive(t, "việc bắt đầu", started)
	r.stop()
	if diff := cmp.Diff(row{Epoch: 1, Due: true}, d.row(t, "long")); diff != "" {
		t.Errorf("sau khi tắt (-muốn +được):\n%s", diff)
	}
}

// TestRunner_TwoInstances: hai bản cùng chạy, mỗi lượt của một việc chỉ một bản làm.
func TestRunner_TwoInstances(t *testing.T) {
	t.Parallel()
	d := newDatabase(t)
	var inside, overlaps, turns atomic.Int32
	run := func(context.Context, *lease.Held) (lease.Outcome, error) {
		if inside.Add(1) > 1 {
			overlaps.Add(1)
		}
		time.Sleep(10 * time.Millisecond) // giữ việc đủ lâu để bản kia kịp chen vào nếu chen được
		inside.Add(-1)
		return lease.Outcome{Again: turns.Add(1) < 40}, nil
	}
	a, b := d.start(t, "a", job("shared", run)), d.start(t, "b", job("shared", run))
	eventually(t, "40 lượt", func() bool { return turns.Load() >= 40 })
	a.stop()
	b.stop()
	if n := overlaps.Load(); n != 0 {
		t.Errorf("%d lần hai bản cùng ở trong một việc", n)
	}
	if got := d.row(t, "shared"); got.Epoch != int64(turns.Load()) || got.Crashes != 0 {
		t.Errorf("%d lượt mà dòng việc là %+v", turns.Load(), got)
	}
}

// TestJobState_AppCannotDelete: siem_app không xoá được dòng việc, nên một tiến trình bị chiếm không làm
// mất dấu là việc đó đã thôi chạy.
func TestJobState_AppCannotDelete(t *testing.T) {
	t.Parallel()
	d := newDatabase(t)
	if _, err := d.app.Exec(t.Context(), "DELETE FROM siem.job_state"); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("DELETE bằng siem_app = %v, muốn permission denied", err)
	}
}

// TestNewRunner_BadJobs: việc khai thiếu hay trùng tên bị từ chối lúc khởi động.
func TestNewRunner_BadJobs(t *testing.T) {
	t.Parallel()
	ok := job("ok", func(context.Context, *lease.Held) (lease.Outcome, error) { return lease.Outcome{}, nil })
	noRetry := ok
	noRetry.Retry = 0
	for name, jobs := range map[string][]lease.Job{"trùng tên": {ok, ok}, "thiếu Retry": {noRetry}, "rỗng": {{}}} {
		if _, err := lease.NewRunner(lease.RunnerConfig{Jobs: jobs}, prometheus.NewRegistry()); err == nil {
			t.Errorf("%s: NewRunner không báo lỗi", name)
		}
	}
}
