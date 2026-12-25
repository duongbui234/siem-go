//go:build integration

package reconcile_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/offsets"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/reconcile"
)

// Seam: Reconciler trong vòng việc nền thật, trên PostgreSQL thật với tài khoản siem_app. Kafka và kho là
// đồ giả trong bộ nhớ: nhờ vậy dựng được một kho trả số sai, một topic tạo lại hay một nhóm bị đặt lại
// offset bằng một phép gán. Đường đi qua Kafka và ClickHouse thật nằm ở internal/e2e.

var topicID = [16]byte{0x0b, 0x9d, 0x6c, 0x1e, 0x4a, 0x2f, 0x4c, 0x11, 0x9e, 0x55, 0x73, 0x0d, 0x12, 0x8a, 0xbb, 0x01}

// world là hai hệ giả mà Reconciler nhìn thấy.
type world struct {
	topicID    [16]byte
	start      map[int32]int64
	since      map[int32]int64 // vắng thì như start
	end        map[int32]int64 // vắng thì như committed, tức không còn gì chưa đọc
	committed  map[int32]int64
	stored     map[int32]offsets.Set
	kafkaDown  error
	miscount   func(int32, int64) int64 // sửa số mà kho đếm được; nil là đếm thật
	counted    []map[int32][]offsets.Range
	foundNone  bool // MissingOffsets nói không thiếu gì
	sinceAsked time.Time
}

// Bounds cài reconcile.Kafka.
func (w *world) Bounds(_ context.Context, _ string, since time.Time) (kafkax.Bounds, error) {
	w.sinceAsked = since
	b := kafkax.Bounds{TopicID: w.topicID, Start: w.start, Since: map[int32]int64{}, End: map[int32]int64{}}
	for p, start := range w.start {
		b.Since[p] = max(start, w.since[p])
		b.End[p] = max(start, w.committed[p], w.end[p])
	}
	return b, w.kafkaDown
}

// Committed cài reconcile.Kafka.
func (w *world) Committed(context.Context, string, string) (map[int32]int64, error) {
	return w.committed, w.kafkaDown
}

// CountOffsets cài reconcile.Replica trên tập stored, và nhớ đã bị hỏi những dải nào.
func (w *world) CountOffsets(_ context.Context, _ [16]byte, sets map[int32]offsets.Set) (map[int32]int64, error) {
	asked, out := map[int32][]offsets.Range{}, map[int32]int64{}
	for p, want := range sets {
		if want.Len() == 0 {
			continue
		}
		asked[p] = want.Ranges()
		n := want.Len() - want.Minus(w.stored[p]).Len()
		if w.miscount != nil {
			n = w.miscount(p, n)
		}
		if n > 0 {
			out[p] = n
		}
	}
	w.counted = append(w.counted, asked)
	return out, nil
}

// MissingOffsets cài reconcile.Replica.
func (w *world) MissingOffsets(_ context.Context, _ [16]byte, p int32, want offsets.Set) (offsets.Set, error) {
	if w.foundNone {
		return offsets.Set{}, nil
	}
	return want.Minus(w.stored[p]), nil
}

// bench là một Reconciler cùng database của nó.
type bench struct {
	*world
	rec        *reconcile.Reconciler
	reg        *prometheus.Registry
	admin, app *pgxpool.Pool
}

// newBench dựng database riêng và Reconciler nhìn vào w.
func newBench(t *testing.T, w *world) *bench {
	t.Helper()
	dsn := testkit.MigratedPostgres(t)
	b := &bench{world: w, reg: prometheus.NewRegistry()}
	for pool, from := range map[**pgxpool.Pool]string{
		&b.admin: dsn.Reveal(),
		&b.app:   testkit.PostgresDSNAs(t, dsn, "siem_app", testkit.PostgresServicePassword).Reveal(),
	} {
		p, err := pgxpool.New(t.Context(), from)
		if err != nil {
			t.Fatalf("pool: %v", err)
		}
		t.Cleanup(p.Close)
		*pool = p
	}
	var err error
	if b.rec, err = reconcile.New(reconcile.Config{
		Topic: "events.norm", Group: "event-sink", Kafka: w, Replica: w, DB: b.app, Log: slog.New(slog.DiscardHandler),
	}, b.reg); err != nil {
		t.Fatalf("New: %v", err)
	}
	return b
}

// exec chạy một câu bằng tài khoản quản trị.
func (b *bench) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := b.admin.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// pass chạy đúng một lượt trong một vòng việc nền thật rồi tắt vòng đó, và trả thứ mà lượt trả về.
func (b *bench) pass(t *testing.T) (lease.Outcome, error) {
	t.Helper()
	b.exec(t, "UPDATE siem.job_state SET next_run_at = now()")
	b.counted = nil
	type ended struct {
		out lease.Outcome
		err error
	}
	done, once := make(chan ended, 1), false
	job := b.rec.Job()
	run := job.Run
	job.Run = func(ctx context.Context, h *lease.Held) (lease.Outcome, error) {
		if once { // Again: lượt kế là của lần gọi pass sau
			<-ctx.Done()
			return lease.Outcome{}, ctx.Err()
		}
		once = true
		out, err := run(ctx, h)
		done <- ended{out, err}
		return out, err
	}
	r, err := lease.NewRunner(lease.RunnerConfig{
		DB: b.app, Owner: "test", Reclaim: true, Jobs: []lease.Job{job}, Log: slog.New(slog.DiscardHandler),
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- r.Run(ctx) }()
	var e ended
	select {
	case e = <-done:
	case <-ctx.Done():
		t.Fatal("lượt đối soát không xong trong 20 giây")
	}
	cancel()
	if err := <-stopped; err != nil {
		t.Fatalf("Run: %v", err)
	}
	return e.out, e.err
}

// report là pass mà đòi lượt đó tốt, và trả báo cáo.
func (b *bench) report(t *testing.T) reconcile.Report {
	t.Helper()
	out, err := b.pass(t)
	if err != nil {
		t.Fatalf("lượt đối soát: %v", err)
	}
	rep, ok := out.Report.(reconcile.Report)
	if !ok {
		t.Fatalf("Report là %T", out.Report)
	}
	return rep
}

// verified đọc mốc của một partition; -1 khi chưa có dòng nào.
func (b *bench) verified(t *testing.T, p int32) int64 {
	t.Helper()
	var v int64
	err := b.admin.QueryRow(t.Context(), "SELECT verified_to FROM siem.reconcile_state WHERE topic_id = $1 AND partition = $2", b.topicID, p).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return -1
	}
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// r viết gọn một dải, set một tập.
func r(from, to int64) offsets.Range      { return offsets.Range{From: from, To: to} }
func set(rs ...offsets.Range) offsets.Set { return offsets.NewSet(rs...) }

// gauge đọc siem_reconcile_missing_offsets.
func (b *bench) gauge(t *testing.T) float64 {
	t.Helper()
	families, err := b.reg.Gather()
	if err != nil || len(families) != 1 {
		t.Fatalf("Gather = %d họ, %v", len(families), err)
	}
	return families[0].GetMetric()[0].GetGauge().GetValue()
}

// TestReconcile_FindsLoss: đi qua ba lượt. Lượt đầu bắt đầu từ chỗ Kafka còn giữ và bỏ qua partition chưa
// ai đọc, chỉ nêu tên khi nó có gì để đọc. Rồi mất hai chỗ, một dưới mốc và một trên mốc: cả hai được nói ra, mốc đi tới chỗ thiếu đầu
// tiên phía trên và không lùi vì chỗ thiếu phía dưới. Rồi đủ lại: sự cố hết, mốc đi tiếp.
func TestReconcile_FindsLoss(t *testing.T) {
	t.Parallel()
	w := &world{
		topicID: topicID, start: map[int32]int64{0: 100, 1: 0, 2: 50, 3: 0}, end: map[int32]int64{2: 60}, committed: map[int32]int64{0: 1000, 1: 0},
		stored: map[int32]offsets.Set{0: set(r(100, 1000))},
	}
	b := newBench(t, w)
	if got := b.gauge(t); !math.IsNaN(got) {
		t.Errorf("số đo trước lượt đầu = %v, muốn NaN: chưa biết khác với không thiếu", got)
	}

	first := b.report(t)
	want := reconcile.Report{Topic: "events.norm", TopicID: topicID, Partitions: 4, NotRead: []int32{2}, CheckedTo: first.CheckedTo, Checked: 900, Took: first.Took}
	if diff := cmp.Diff(want, first); diff != "" {
		t.Errorf("lượt đầu (-muốn +được):\n%s", diff)
	}
	if age := time.Since(first.CheckedTo); age < 0 || age > time.Minute {
		t.Errorf("CheckedTo cách đây %s, muốn vừa xong", age)
	}
	if ago := first.CheckedTo.Sub(w.sinceAsked); ago != 6*24*time.Hour {
		t.Errorf("hỏi Kafka offset của %s trước, muốn 6 ngày", ago)
	}

	w.committed[0] = 2000
	w.stored[0] = set(r(100, 300), r(310, 1500), r(1501, 2000))
	lost, err := b.pass(t)
	if err != nil {
		t.Fatal(err)
	}
	rep := lost.Report.(reconcile.Report)
	if diff := cmp.Diff([]reconcile.Gap{{Partition: 0, Range: r(300, 310)}, {Partition: 0, Range: r(1500, 1501)}}, rep.Gaps); diff != "" || rep.Missing != 11 {
		t.Errorf("thiếu %d, muốn 11; dải (-muốn +được):\n%s", rep.Missing, diff)
	}
	if !rep.CheckedTo.IsZero() {
		t.Error("còn thiếu mà vẫn nói đã kiểm xong")
	}
	if len(lost.Problems) != 1 || lost.Problems[0].Key != "reconcile-missing" || !lost.Problems[0].Urgent || !strings.Contains(lost.Problems[0].Text, "[300, 310)") {
		t.Errorf("sự cố = %+v, muốn một sự cố gấp nêu chỗ đầu tiên", lost.Problems)
	}
	if got := b.verified(t, 0); got != 1500 {
		t.Errorf("mốc = %d, muốn 1500: dưới đó phần mới đã đủ", got)
	}

	w.stored[0] = set(r(100, 2000))
	healed, err := b.pass(t)
	if err != nil || len(healed.Problems) != 0 || b.verified(t, 0) != 2000 {
		t.Errorf("sau khi đủ lại: %+v, %v, mốc %d; muốn không sự cố, mốc 2000", healed, err, b.verified(t, 0))
	}
}

// TestReconcile_BlindCounter: kho trả số không thể đúng thì cả lượt bị bỏ và mốc đứng yên. Và một bộ đếm
// luôn nói "đủ" thì phép thử ở trên phải thấy: bài này dựng đúng bộ đếm đó rồi đòi kết quả khác hẳn.
func TestReconcile_BlindCounter(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name      string
		miscount  func(int32, int64) int64
		foundNone bool
	}{
		{"đếm ra nhiều hơn số có thể có", func(_ int32, n int64) int64 { return n + 500 }, false},
		{"nói thiếu mà không chỉ ra được chỗ nào", nil, true},
		{"nói thiếu ít hơn chỗ thiếu tìm được", func(_ int32, n int64) int64 { return n + 1 }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := &world{topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 100}, stored: map[int32]offsets.Set{0: set(r(0, 100))}}
			b := newBench(t, w)
			b.report(t)
			w.committed[0], w.stored[0] = 200, set(r(0, 150), r(160, 200))
			w.miscount, w.foundNone = c.miscount, c.foundNone
			if _, err := b.pass(t); !errors.Is(err, reconcile.ErrCountMismatch) {
				t.Errorf("lượt đối soát = %v, muốn ErrCountMismatch", err)
			}
			if got := b.verified(t, 0); got != 100 {
				t.Errorf("mốc = %d, muốn đứng ở 100", got)
			}
		})
	}
	t.Run("luôn nói đủ", func(t *testing.T) {
		t.Parallel()
		w := &world{
			topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 200},
			stored: map[int32]offsets.Set{0: set(r(0, 150), r(160, 200))},
		}
		b := newBench(t, w)
		honest := b.report(t).Missing
		w.miscount = func(int32, int64) int64 { return 200 }
		if blind := b.report(t).Missing; honest != 10 || blind == honest {
			t.Errorf("đếm thật thấy thiếu %d, đếm mù thấy %d: hai số phải khác nhau, nếu không thì bài nào cũng xanh", honest, blind)
		}
	})
}

// TestReconcile_WhatIsChecked: mỗi ca dựng một cảnh và so đúng dải mà kho bị hỏi.
func TestReconcile_WhatIsChecked(t *testing.T) {
	t.Parallel()
	base := func() *world {
		return &world{topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 1000}, stored: map[int32]offsets.Set{0: set(r(0, 5000))}}
	}
	for _, c := range []struct {
		name     string
		change   func(*bench)
		want     []offsets.Range
		verified int64
	}{
		{"đếm lại tới 6 ngày trước", func(b *bench) { b.committed[0], b.since = 1200, map[int32]int64{0: 400} }, []offsets.Range{r(400, 1200)}, 1200},
		{"phần chưa kiểm thì kiểm dù đã quá 6 ngày", func(b *bench) { b.committed[0], b.since = 1200, map[int32]int64{0: 1100} }, []offsets.Range{r(1000, 1200)}, 1200},
		{"Kafka đã xoá phần chưa kiểm: vẫn hỏi kho", func(b *bench) { b.committed[0], b.start[0] = 1200, 1100 }, []offsets.Range{r(1000, 1200)}, 1200},
		{"nhóm bị đặt lại offset: mốc không lùi, phần đã kiểm vẫn được đếm", func(b *bench) { b.committed[0] = 10 }, []offsets.Range{r(0, 1000)}, 1000},
		{"nhóm mất offset đã chốt", func(b *bench) { b.committed = nil }, []offsets.Range{r(0, 1000)}, 1000},
		{"topic tạo lại: bắt đầu lại, không dùng mốc cũ", func(b *bench) { b.topicID[0], b.committed[0] = 0xff, 30 }, []offsets.Range{r(0, 30)}, 30},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			b := newBench(t, base())
			b.report(t)
			c.change(b)
			b.report(t)
			if diff := cmp.Diff([]map[int32][]offsets.Range{{0: c.want}, {}}, b.counted); diff != "" {
				t.Errorf("dải đã hỏi (-muốn +được):\n%s", diff)
			}
			if got := b.verified(t, 0); got != c.verified {
				t.Errorf("mốc = %d, muốn %d", got, c.verified)
			}
		})
	}
}

// TestReconcile_OverBudget: trần 100 offset một lượt. Phần mới dồn 250 thì được kiểm trong ba lượt liền
// nhau (Again), mỗi lượt đi tiếp từ mốc; rồi phần cũ quay vòng, và chỗ dừng được nhớ qua các lượt.
func TestReconcile_OverBudget(t *testing.T) {
	t.Parallel()
	w := &world{topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 250}, stored: map[int32]offsets.Set{0: set(r(0, 250))}}
	b := newBench(t, w)
	b.rec.SetLimits(100, 60, 10)
	var asked [][]offsets.Range
	for range 5 {
		out, err := b.pass(t)
		if err != nil {
			t.Fatal(err)
		}
		again := b.verified(t, 0) < 250
		if out.Again != again || out.Report.(reconcile.Report).CheckedTo.IsZero() != again {
			t.Errorf("mốc %d mà Again = %v, CheckedTo = %v", b.verified(t, 0), out.Again, out.Report.(reconcile.Report).CheckedTo)
		}
		asked = append(asked, append(b.counted[0][0], b.counted[1][0]...))
	}
	want := [][]offsets.Range{
		{r(0, 100)}, {r(100, 200)}, // chỉ phần mới
		{r(150, 250)}, // 50 mới, 50 cũ gần nhất; không còn hạn mức để quay vòng
		{r(190, 250), r(0, 40)}, {r(190, 250), r(40, 80)},
	}
	if diff := cmp.Diff(want, asked); diff != "" {
		t.Errorf("dải đã hỏi qua năm lượt (-muốn +được):\n%s", diff)
	}
}

// TestReconcile_Excused: phần thiếu có lý do được trừ, kể cả khi các dải chồng nhau; quá trần số dải thì
// chỉ phần mới được kiểm, mốc vẫn đi tiếp và có sự cố nói ra.
func TestReconcile_Excused(t *testing.T) {
	t.Parallel()
	w := &world{topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 100}, stored: map[int32]offsets.Set{0: set(r(0, 10), r(14, 1000))}}
	b := newBench(t, w)
	b.rec.SetLimits(10_000, 10_000, 3)
	excuse := func(from, to int64) {
		b.exec(t, "INSERT INTO siem.reconcile_excused (topic_id, partition, from_offset, to_offset, reason) VALUES ($1, 0, $2, $3, 'dead_letter')", topicID, from, to)
	}
	excuse(10, 12)
	excuse(11, 14)
	if rep := b.report(t); rep.Missing != 0 || rep.Excused != 4 || b.verified(t, 0) != 100 {
		t.Errorf("thiếu %d, có lý do %d, mốc %d; muốn 0, 4, 100", rep.Missing, rep.Excused, b.verified(t, 0))
	}

	for n := range int64(4) {
		excuse(20+10*n, 21+10*n) // cả bảng quá 3 dải
	}
	excuse(150, 151)
	w.committed[0] = 200
	out, err := b.pass(t)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]offsets.Range{r(100, 150), r(151, 200)}, b.counted[0][0]); diff != "" {
		t.Errorf("chỉ phần mới được hỏi (-muốn +được):\n%s", diff)
	}
	if len(out.Problems) != 1 || out.Problems[0].Key != "reconcile-excused-0" || b.verified(t, 0) != 200 {
		t.Errorf("sự cố = %+v, mốc %d; muốn reconcile-excused-0 và 200", out.Problems, b.verified(t, 0))
	}

	for n := range int64(5) {
		excuse(210+10*n, 211+10*n) // ngay phần mới cũng quá 3 dải
	}
	w.committed[0] = 300
	if _, err := b.pass(t); err != nil || b.verified(t, 0) != 240 {
		t.Errorf("mốc = %d, %v; muốn 240, chỗ dải thứ tư bắt đầu", b.verified(t, 0), err)
	}
}

// TestReconcile_KafkaDown: Kafka chết thì lượt lỗi, mốc đứng yên, và kho không bị hỏi gì.
func TestReconcile_KafkaDown(t *testing.T) {
	t.Parallel()
	w := &world{topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 100}, stored: map[int32]offsets.Set{0: set(r(0, 100))}}
	b := newBench(t, w)
	b.report(t)
	w.kafkaDown, w.committed[0] = fmt.Errorf("list offsets: %w", context.DeadlineExceeded), 200
	if _, err := b.pass(t); !errors.Is(err, context.DeadlineExceeded) || b.verified(t, 0) != 100 || len(b.counted) != 0 {
		t.Errorf("lượt = %v, mốc %d, hỏi kho %v; muốn lỗi của Kafka, 100, không hỏi", err, b.verified(t, 0), b.counted)
	}
}

// TestReconcile_ObserveStoredReport: số đo đọc từ báo cáo đang lưu, nên bản jobs không giữ quyền, hay vừa
// khởi động lại, cũng xuất đúng số của lượt cuối.
func TestReconcile_ObserveStoredReport(t *testing.T) {
	t.Parallel()
	w := &world{topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 100}, stored: map[int32]offsets.Set{0: set(r(0, 93))}}
	b := newBench(t, w)
	b.report(t)
	fresh := newBench(t, w) // tiến trình khác, chưa chạy lượt nào
	s, err := lease.ReadStatus(t.Context(), b.app, reconcile.JobName)
	if err != nil {
		t.Fatal(err)
	}
	fresh.rec.Job().Observe(s)
	if got := fresh.gauge(t); got != 7 {
		t.Errorf("số đo = %v, muốn 7", got)
	}
}

// TestReconcile_AppCannotRewriteReasons: jobs thêm được lý do nhưng không sửa, không xoá được lý do cũ
// (T-46), và không xoá được mốc.
func TestReconcile_AppCannotRewriteReasons(t *testing.T) {
	t.Parallel()
	b := newBench(t, &world{})
	if _, err := b.app.Exec(t.Context(), "INSERT INTO siem.reconcile_excused (topic_id, partition, from_offset, to_offset, reason) VALUES ($1, 0, 1, 2, 'lost')", topicID); err != nil {
		t.Fatalf("siem_app chèn lý do: %v", err)
	}
	for _, sql := range []string{
		"UPDATE siem.reconcile_excused SET acked_at = now()",
		"DELETE FROM siem.reconcile_excused",
		"DELETE FROM siem.reconcile_state",
		"DELETE FROM siem.reconcile_dlq",
	} {
		if _, err := b.app.Exec(t.Context(), sql); err == nil || !strings.Contains(err.Error(), "42501") {
			t.Errorf("siem_app: %s = %v, muốn bị từ chối quyền", sql, err)
		}
	}
}
