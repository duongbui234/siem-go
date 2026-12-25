//go:build integration

package reconcile_test

import (
	cmp2 "cmp"
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"math"
	"slices"
	"strings"
	"sync"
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

	mu       sync.Mutex // bảo vệ các trường dưới: nhiều partition được đọc bù cùng lúc
	reads    []kafkax.Slice
	refills  []refill
	refuse   offsets.Set // kho nhận lời mà không giữ những offset này, ở mọi partition
	onRefill func() error
}

// refill là một lần Refill mà kho giả nhận.
type refill struct {
	Partition int32
	Number    uint32
	Offsets   []offsets.Range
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

// ReadRange cài reconcile.Kafka: mỗi offset của dải là một bản ghi.
func (w *world) ReadRange(ctx context.Context, s kafkax.Slice) iter.Seq2[*kafkax.Record, error] {
	w.mu.Lock()
	w.reads = append(w.reads, s)
	w.mu.Unlock()
	return func(yield func(*kafkax.Record, error) bool) {
		for o := s.From; o < s.To && ctx.Err() == nil; o++ {
			if !yield(&kafkax.Record{Topic: s.Topic, Partition: s.Partition, Offset: o, Value: make([]byte, 100)}, nil) {
				return
			}
		}
	}
}

// Refill cài reconcile.Refiller.
func (w *world) Refill(_ context.Context, id [16]byte, p int32, number uint32, recs []*kafkax.Record) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if id != w.topicID {
		return fmt.Errorf("ghi bù cho topic %x, muốn %x", id, w.topicID)
	}
	var got []offsets.Range
	for _, r := range recs {
		got = append(got, offsets.Range{From: r.Offset, To: r.Offset + 1})
	}
	in := set(got...)
	w.refills = append(w.refills, refill{p, number, in.Ranges()})
	if w.onRefill != nil {
		if err := w.onRefill(); err != nil {
			return err
		}
	}
	w.stored[p] = set(append(slices.Clone(w.stored[p].Ranges()), in.Minus(w.refuse).Ranges()...)...)
	return nil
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
		Topic: "events.norm", Group: "event-sink", Kafka: w, Replica: w, Refiller: w, DB: b.app, Log: slog.New(slog.DiscardHandler),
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
	b.counted, b.reads, b.refills = nil, nil, nil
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

// metric đọc một số đo của Reconciler.
func (b *bench) metric(t *testing.T, name string) float64 {
	t.Helper()
	families, err := b.reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	for _, f := range families {
		if f.GetName() == name {
			m := f.GetMetric()[0]
			return m.GetGauge().GetValue() + m.GetCounter().GetValue() // cái không phải loại của nó là 0
		}
	}
	t.Fatalf("không có số đo %s", name)
	return 0
}

// gauge đọc siem_reconcile_missing_offsets.
func (b *bench) gauge(t *testing.T) float64 {
	t.Helper()
	return b.metric(t, "siem_reconcile_missing_offsets")
}

// TestReconcile_FindsLoss: đi qua bốn lượt. Lượt đầu bắt đầu từ chỗ Kafka còn giữ và bỏ qua partition chưa
// ai đọc, chỉ nêu tên khi nó có gì để đọc. Rồi mất hai chỗ, một dưới mốc và một trên mốc, mà kho không nhận
// bù: cả hai được nói ra, mốc đi tới chỗ thiếu đầu tiên phía trên và không lùi vì chỗ thiếu phía dưới; tới
// lượt thứ hai không bù được mới là sự cố. Rồi kho nhận: bù đủ, sự cố hết, mốc đi tiếp.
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
	w.refuse = set(r(0, 5000))
	if out, err := b.pass(t); err != nil || len(out.Problems) != 0 || out.Again {
		t.Errorf("lượt đầu không bù được = %+v, %v; muốn chưa phải sự cố, và không chạy lại ngay", out, err)
	}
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
	if len(lost.Problems) != 1 || lost.Problems[0].Key != "reconcile-stuck" || !lost.Problems[0].Urgent || !strings.Contains(lost.Problems[0].Text, "[300, 310)") {
		t.Errorf("sự cố = %+v, muốn một sự cố gấp nêu chỗ đầu tiên", lost.Problems)
	}
	if got := b.verified(t, 0); got != 1500 {
		t.Errorf("mốc = %d, muốn 1500: dưới đó phần mới đã đủ", got)
	}

	w.refuse = offsets.Set{}
	healed, err := b.pass(t)
	if err != nil || len(healed.Problems) != 0 || b.verified(t, 0) != 2000 {
		t.Errorf("sau khi bù được: %+v, %v, mốc %d; muốn không sự cố, mốc 2000", healed, err, b.verified(t, 0))
	}
	if rep := healed.Report.(reconcile.Report); rep.Refilled != 11 || rep.Missing != 0 || rep.CheckedTo.IsZero() {
		t.Errorf("báo cáo sau khi bù: %+v; muốn đã bù 11, thiếu 0, đã kiểm xong", rep)
	}
	if got := b.metric(t, "siem_reconcile_refilled_total"); got != 11 {
		t.Errorf("siem_reconcile_refilled_total = %v, muốn 11", got)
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
		honest := b.report(t).Refilled
		w.stored[0] = set(r(0, 150), r(160, 200))
		w.miscount = func(int32, int64) int64 { return 200 }
		if blind := b.report(t).Refilled; honest != 10 || blind == honest {
			t.Errorf("đếm thật bù %d, đếm mù bù %d: hai số phải khác nhau, nếu không thì bài nào cũng xanh", honest, blind)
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
			if diff := cmp.Diff([]map[int32][]offsets.Range{{0: c.want}}, b.counted); diff != "" {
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
	b.rec.SetLimits(100, 60, 10, 100)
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
		var got []offsets.Range
		for _, c := range b.counted {
			got = append(got, c[0]...)
		}
		asked = append(asked, got)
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
	b.rec.SetLimits(10_000, 10_000, 3, 10_000)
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

// TestReconcile_Refill: đọc bù ghi đúng những offset thiếu, không hơn: phần nằm giữa hai chỗ thiếu gần nhau
// được đọc trong cùng một lần mà không bị ghi lại, chỗ thiếu ở xa thì đọc riêng. Số lần đọc bù của từng
// partition tăng theo từng lượt có bù, và partition không thiếu gì thì không tốn số nào.
func TestReconcile_Refill(t *testing.T) {
	t.Parallel()
	w := &world{
		topicID: topicID, start: map[int32]int64{0: 0, 1: 0, 2: 0}, committed: map[int32]int64{0: 50_000, 1: 100, 2: 100},
		stored: map[int32]offsets.Set{0: set(r(0, 10), r(12, 500), r(501, 50_000)), 1: set(r(0, 90)), 2: set(r(0, 100))},
	}
	b := newBench(t, w)
	if rep := b.report(t); rep.Refilled != 13 || rep.Missing != 0 || b.verified(t, 0) != 50_000 || b.verified(t, 1) != 100 {
		t.Errorf("đã bù %d, còn thiếu %d, mốc %d và %d; muốn 13, 0, 50000, 100", rep.Refilled, rep.Missing, b.verified(t, 0), b.verified(t, 1))
	}
	first := []refill{{0, 1, []offsets.Range{r(10, 12), r(500, 501)}}, {1, 1, []offsets.Range{r(90, 100)}}}
	if diff := cmp.Diff(first, byPartition(w.refills)); diff != "" {
		t.Errorf("lần ghi bù (-muốn +được):\n%s", diff)
	}

	w.stored[0] = set(r(0, 10), r(11, 49_000), r(49_001, 50_000))
	if rep := b.report(t); rep.Refilled != 2 {
		t.Errorf("lượt hai bù %d, muốn 2", rep.Refilled)
	}
	second := []refill{{0, 2, []offsets.Range{r(10, 11)}}, {0, 2, []offsets.Range{r(49_000, 49_001)}}}
	if diff := cmp.Diff(second, byPartition(w.refills)); diff != "" {
		t.Errorf("lần ghi bù lượt hai (-muốn +được):\n%s", diff)
	}
	for _, read := range w.reads {
		if read.TopicID != topicID || read.Topic != "events.norm" || read.Len() != 1 {
			t.Errorf("đọc %+v; muốn hai lần đọc, mỗi lần một offset, vì hai chỗ cách nhau quá xa", read)
		}
	}
	var refills [3]int64
	for p := range refills {
		if err := b.admin.QueryRow(t.Context(), "SELECT refills FROM siem.reconcile_state WHERE topic_id = $1 AND partition = $2", topicID, p).Scan(&refills[p]); err != nil {
			t.Fatal(err)
		}
	}
	if refills != [3]int64{2, 1, 0} {
		t.Errorf("số lần đọc bù = %v, muốn [2 1 0]", refills)
	}
}

// byPartition xếp các lần ghi bù theo partition rồi theo offset: các partition được bù song song nên thứ tự
// giữa chúng là ngẫu nhiên.
func byPartition(rs []refill) []refill {
	out := slices.Clone(rs)
	slices.SortFunc(out, func(a, b refill) int {
		return cmp2.Or(cmp2.Compare(a.Partition, b.Partition), cmp2.Compare(a.Offsets[0].From, b.Offsets[0].From))
	})
	return out
}

// TestReconcile_RefillBudget: trần 10 offset đọc bù một lượt. Mất 25 thì ba lượt liền nhau (Again) lấy lại
// hết. Phần Kafka đã xoá không tiêu hạn mức, không bị đọc, và tới lượt thứ hai là sự cố.
func TestReconcile_RefillBudget(t *testing.T) {
	t.Parallel()
	w := &world{topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 100}, stored: map[int32]offsets.Set{0: set(r(0, 100))}}
	b := newBench(t, w)
	b.rec.SetLimits(1000, 1000, 10, 10)
	b.report(t)
	w.stored[0] = set(r(0, 5), r(8, 60), r(85, 100)) // mất 3 ở đầu, 25 ở sau
	w.start[0] = 20                                  // Kafka chỉ còn từ 20
	w.since = map[int32]int64{0: 0}
	var got []int64
	for n := range 4 {
		b.exec(t, "UPDATE siem.reconcile_state SET verified_to = 0") // để phần đầu vẫn nằm trong dải kiểm
		out, err := b.pass(t)
		if err != nil {
			t.Fatal(err)
		}
		rep := out.Report.(reconcile.Report)
		got = append(got, rep.Refilled)
		if out.Again != (n < 2) {
			t.Errorf("lượt %d: Again = %v", n, out.Again)
		}
		if stuck := len(out.Problems) == 1 && strings.Contains(out.Problems[0].Text, "[5, 8)"); stuck != (n > 0) {
			t.Errorf("lượt %d: sự cố = %+v; muốn sự cố ở [5, 8) từ lượt thứ hai", n, out.Problems)
		}
		for _, read := range w.reads {
			if read.From < 20 {
				t.Errorf("lượt %d đọc %s, phần Kafka không còn giữ", n, read.Range)
			}
		}
	}
	if diff := cmp.Diff([]int64{10, 10, 5, 0}, got); diff != "" {
		t.Errorf("số đã bù qua bốn lượt (-muốn +được):\n%s", diff)
	}
}

// TestReconcile_StoreRefusesRefill: kho chết giữa lúc bù thì lượt lỗi, mốc đứng yên. Lượt sau dùng số kế
// tiếp, vì không ai biết khối dở kia đã được Keeper nhớ hay chưa.
func TestReconcile_StoreRefusesRefill(t *testing.T) {
	t.Parallel()
	w := &world{topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 100}, stored: map[int32]offsets.Set{0: set(r(0, 90))}}
	b := newBench(t, w)
	down := fmt.Errorf("insert: %w", context.DeadlineExceeded)
	w.onRefill = func() error { return down }
	if _, err := b.pass(t); !errors.Is(err, down) || b.verified(t, 0) != 0 {
		t.Errorf("lượt = %v, mốc %d; muốn lỗi của kho, mốc 0", err, b.verified(t, 0))
	}
	w.onRefill = nil
	if rep := b.report(t); rep.Refilled != 10 || w.refills[0].Number != 2 {
		t.Errorf("lượt sau bù %d với số %d, muốn 10 với số 2", rep.Refilled, w.refills[0].Number)
	}
}

// TestReconcile_StaleOwner_INV14: bản khác nhận quyền trước khi chủ cũ lấy số đọc bù thì chủ cũ không ghi
// được dòng nào; nhận quyền giữa lúc ghi thì chủ cũ không dời được mốc.
func TestReconcile_StaleOwner_INV14(t *testing.T) {
	t.Parallel()
	const steal = "UPDATE siem.job_state SET lease_epoch = lease_epoch + 1, lease_owner = 'b', lease_until = now() + interval '1 minute'"
	for _, c := range []struct {
		name    string
		when    func(b *bench, do func())
		refills int
	}{
		{"trước khi lấy số", func(b *bench, do func()) { b.miscount = func(_ int32, n int64) int64 { do(); return n } }, 0},
		{"giữa lúc ghi", func(b *bench, do func()) { b.onRefill = func() error { do(); return nil } }, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := &world{topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 50}, stored: map[int32]offsets.Set{0: set(r(0, 50))}}
			b := newBench(t, w)
			b.report(t)
			w.committed[0], w.stored[0] = 100, set(r(0, 90))
			stolen := false
			c.when(b, func() {
				if !stolen {
					b.exec(t, steal)
					stolen = true
				}
			})
			if _, err := b.pass(t); !errors.Is(err, lease.ErrLost) {
				t.Errorf("lượt của chủ cũ = %v, muốn ErrLost", err)
			}
			if len(w.refills) != c.refills || b.verified(t, 0) != 50 {
				t.Errorf("chủ cũ ghi bù %d lần, mốc %d; muốn %d lần, mốc 50", len(w.refills), b.verified(t, 0), c.refills)
			}
		})
	}
}

// TestReconcile_Asked: dải người vận hành nhờ được kiểm và bù kể cả khi cũ hơn 6 ngày; phần đã đếm trong
// lượt thì không đếm lần hai, phần chưa nhận thì không gọi là thiếu, và yêu cầu hỏng không làm lượt lỗi mãi.
func TestReconcile_Asked(t *testing.T) {
	t.Parallel()
	w := &world{topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 1000}, stored: map[int32]offsets.Set{0: set(r(0, 1000))}}
	b := newBench(t, w)
	b.report(t)
	w.since = map[int32]int64{0: 800}
	w.stored[0] = set(r(0, 300), r(310, 1000))
	for _, c := range []struct {
		name     string
		request  string
		asked    *reconcile.Asked
		checked  int64
		refilled int64
	}{
		{"không nêu dải: phần cũ không được xét", `{}`, nil, 200, 0},
		{"yêu cầu hỏng", `{"partition": "ba"}`, nil, 200, 0},
		{"partition không có", `{"partition": 9, "from": 0, "to": 10}`, &reconcile.Asked{Partition: 9, Range: r(0, 10)}, 200, 0},
		{
			"dải cũ, lấn sang phần đã xét và phần chưa nhận", `{"partition": 0, "from": 250, "to": 5000}`,
			&reconcile.Asked{Partition: 0, Range: r(250, 5000), Checked: 550}, 750, 10,
		},
	} {
		b.exec(t, "UPDATE siem.job_state SET request = $1::text::jsonb", c.request)
		rep := b.report(t)
		if diff := cmp.Diff(c.asked, rep.Asked); diff != "" || rep.Checked != c.checked || rep.Refilled != c.refilled || rep.Missing != 0 {
			t.Errorf("%s: xét %d, bù %d, thiếu %d; muốn %d, %d, 0. Asked (-muốn +được):\n%s",
				c.name, rep.Checked, rep.Refilled, rep.Missing, c.checked, c.refilled, diff)
		}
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
	w := &world{topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 100}, stored: map[int32]offsets.Set{0: set(r(0, 93))}, refuse: set(r(0, 100))}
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
