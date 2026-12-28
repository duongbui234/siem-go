//go:build integration

package reconcile_test

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/reconcile"
)

// copies là kho giả của việc tìm bản trùng: trả hours và until đã đặt, hay err, và nhớ mốc đã được hỏi.
type copies struct {
	hours []time.Time
	until time.Time
	err   error
	asked []time.Time
}

// DuplicateHours cài reconcile.DuplicateStore.
func (c *copies) DuplicateHours(_ context.Context, since time.Time) ([]time.Time, time.Time, error) {
	c.asked = append(c.asked, since.UTC())
	if c.err != nil {
		return nil, time.Time{}, c.err
	}
	return c.hours, c.until, nil
}

// duplicates là việc nền tìm bản trùng cùng database của nó.
type duplicates struct {
	store      *copies
	job        lease.Job
	reg        *prometheus.Registry
	admin, app *pgxpool.Pool
	dsn        logging.Secret // tài khoản quản trị, để test đăng nhập thêm vai khác
}

// newDuplicates dựng database riêng và việc nền đăng nhập bằng siem_app.
func newDuplicates(t *testing.T) *duplicates {
	t.Helper()
	dsn := testkit.MigratedPostgres(t)
	d := &duplicates{store: &copies{}, reg: prometheus.NewRegistry(), dsn: dsn}
	for pool, from := range map[**pgxpool.Pool]string{
		&d.admin: dsn.Reveal(),
		&d.app:   testkit.PostgresDSNAs(t, dsn, "siem_app", testkit.PostgresServicePassword).Reveal(),
	} {
		p, err := pgxpool.New(t.Context(), from)
		if err != nil {
			t.Fatalf("pool: %v", err)
		}
		t.Cleanup(p.Close)
		*pool = p
	}
	var err error
	if d.job, err = reconcile.DuplicateJob(d.store, d.app, d.reg); err != nil {
		t.Fatalf("DuplicateJob: %v", err)
	}
	return d
}

// pass chạy đúng một lượt trong một vòng việc nền thật rồi tắt vòng đó, và trả lỗi của lượt.
func (d *duplicates) pass(t *testing.T) error {
	t.Helper()
	if _, err := d.admin.Exec(t.Context(), "UPDATE siem.job_state SET next_run_at = now()"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	job := d.job
	run := job.Run
	job.Run = func(ctx context.Context, h *lease.Held) (lease.Outcome, error) {
		out, err := run(ctx, h)
		select {
		case done <- err:
		default:
		}
		return out, err
	}
	r, err := lease.NewRunner(lease.RunnerConfig{
		DB: d.app, Owner: "test", Reclaim: true, Jobs: []lease.Job{job}, Log: slog.New(slog.DiscardHandler),
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- r.Run(ctx) }()
	var passErr error
	select {
	case passErr = <-done:
	case <-ctx.Done():
		t.Fatal("lượt xét không xong trong 20 giây")
	}
	cancel()
	if err := <-stopped; err != nil {
		t.Fatalf("Run: %v", err)
	}
	return passErr
}

// state đọc các giờ đã đánh dấu và mốc đã xét; mốc zero khi chưa có.
func (d *duplicates) state(t *testing.T) (hours []time.Time, scanned time.Time) {
	t.Helper()
	rows, err := d.admin.Query(t.Context(), "SELECT hour FROM siem.duplicate_hours ORDER BY hour")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var h time.Time
		if err := rows.Scan(&h); err != nil {
			t.Fatal(err)
		}
		hours = append(hours, h.UTC())
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	var at *time.Time
	if err := d.admin.QueryRow(t.Context(), "SELECT max(scanned_until) FROM siem.duplicate_scan").Scan(&at); err != nil {
		t.Fatal(err)
	}
	if at != nil {
		scanned = at.UTC()
	}
	return hours, scanned
}

// counter đọc siem_duplicate_hours_total.
func (d *duplicates) counter(t *testing.T) float64 {
	t.Helper()
	families, err := d.reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() == "siem_duplicate_hours_total" {
			return f.GetMetric()[0].GetCounter().GetValue()
		}
	}
	t.Fatal("không có siem_duplicate_hours_total")
	return 0
}

// Ba lượt: lượt đầu hỏi từ 1970; lượt sau hỏi lùi một phút so với mốc và không đếm lại giờ đã đánh dấu; kho chết thì mốc
// và các giờ đứng yên.
func TestDuplicateJob_INV11(t *testing.T) {
	t.Parallel()
	d := newDuplicates(t)
	at := func(h int) time.Time { return time.Date(2026, 12, 28, h, 0, 0, 0, time.UTC) }
	epoch := time.Unix(0, 0).UTC()

	d.store.hours, d.store.until = []time.Time{at(1), at(2)}, at(10)
	if err := d.pass(t); err != nil {
		t.Fatalf("lượt 1: %v", err)
	}
	d.store.hours, d.store.until = []time.Time{at(2), at(3)}, at(11)
	if err := d.pass(t); err != nil {
		t.Fatalf("lượt 2: %v", err)
	}
	d.store.err = errors.New("store is down")
	if err := d.pass(t); err == nil {
		t.Fatal("lượt 3: muốn lỗi của kho")
	}

	if diff := cmp.Diff([]time.Time{epoch, at(10).Add(-time.Minute), at(11).Add(-time.Minute)}, d.store.asked); diff != "" {
		t.Errorf("mốc đã hỏi (-muốn +được):\n%s", diff)
	}
	hours, scanned := d.state(t)
	if diff := cmp.Diff([]time.Time{at(1), at(2), at(3)}, hours); diff != "" || !scanned.Equal(at(11)) {
		t.Errorf("mốc %v, muốn %v; giờ (-muốn +được):\n%s", scanned, at(11), diff)
	}
	if got := d.counter(t); got != 3 {
		t.Errorf("siem_duplicate_hours_total = %v, muốn 3", got)
	}
}

// Không có giờ nào trùng thì mốc vẫn tiến: đó là điều cho đường đếm nhanh đếm thẳng.
func TestDuplicateJob_NothingFound(t *testing.T) {
	t.Parallel()
	d := newDuplicates(t)
	d.store.until = time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	if err := d.pass(t); err != nil {
		t.Fatal(err)
	}
	if hours, scanned := d.state(t); hours != nil || !scanned.Equal(d.store.until) {
		t.Errorf("giờ %v, mốc %v; muốn không giờ nào và mốc %v", hours, scanned, d.store.until)
	}
}

// siem_app đánh dấu được nhưng không xoá và không sửa được giờ đã đánh dấu: bỏ một giờ là đếm thừa mà không ai thấy.
func TestRoles_MarkedHoursStay_INV11(t *testing.T) {
	t.Parallel()
	d := newDuplicates(t)
	for _, sql := range []string{"DELETE FROM siem.duplicate_hours", "UPDATE siem.duplicate_hours SET found_at = now()"} {
		if _, err := d.app.Exec(t.Context(), sql); err == nil {
			t.Errorf("siem_app chạy được %q", sql)
		}
	}
}

// Đường tìm đọc mốc bằng siem_api: chưa lượt nào xong thì mốc zero; sau đó đúng các giờ trong khoảng, kể cả khi khoảng
// bắt đầu giữa giờ hay nằm trước 1970 (kho chặn giờ đó về 1970).
func TestMarks_INV11(t *testing.T) {
	t.Parallel()
	d := newDuplicates(t)
	api, err := pgxpool.New(t.Context(), testkit.PostgresDSNAs(t, d.dsn, "siem_api", testkit.PostgresServicePassword).Reveal())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(api.Close)
	marks := reconcile.Marks{DB: api, Log: slog.New(slog.DiscardHandler)}
	at := func(h int) time.Time { return time.Date(2026, 12, 28, h, 0, 0, 0, time.UTC) }
	epoch := time.Unix(0, 0).UTC()

	scanned, hours, err := marks.DuplicateMarks(t.Context(), at(0), at(23))
	if err != nil || !scanned.IsZero() || hours != nil {
		t.Fatalf("chưa lượt nào xong: mốc %v, giờ %v, lỗi %v", scanned, hours, err)
	}
	d.store.hours, d.store.until = []time.Time{epoch, at(1), at(2), at(3), at(4)}, at(11)
	if err := d.pass(t); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		from, to time.Time
		want     []time.Time
	}{
		"giữa giờ":      {from: at(2).Add(30 * time.Minute), to: at(3), want: []time.Time{at(2), at(3)}},
		"không giờ nào": {from: at(5), to: at(9)},
		"trước 1970":    {from: epoch.AddDate(-10, 0, 0), to: epoch.AddDate(-1, 0, 0), want: []time.Time{epoch}},
	} {
		t.Run(name, func(t *testing.T) {
			scanned, hours, err := marks.DuplicateMarks(t.Context(), tc.from, tc.to)
			if err != nil {
				t.Fatal(err)
			}
			if !scanned.Equal(at(11)) {
				t.Errorf("mốc %v, muốn %v", scanned, at(11))
			}
			if diff := cmp.Diff(tc.want, utc(hours), cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("giờ (-muốn +được):\n%s", diff)
			}
		})
	}
}

// utc đổi các giờ đọc từ PostgreSQL về UTC để so được bằng cmp.
func utc(times []time.Time) []time.Time {
	out := make([]time.Time, len(times))
	for i, at := range times {
		out[i] = at.UTC()
	}
	return out
}
