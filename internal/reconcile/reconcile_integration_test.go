//go:build integration

package reconcile_test

import (
	"bytes"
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
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	dlqv1 "github.com/duongbui234/siem-go/gen/siem/dlq/v1"
	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/offsets"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/reconcile"
)

// Seam: Reconciler trong vòng việc nền thật, trên PostgreSQL thật với tài khoản siem_app. Kafka và kho là
// đồ giả trong bộ nhớ: nhờ vậy dựng được một kho trả số sai, một topic tạo lại hay một nhóm bị đặt lại
// offset bằng một phép gán. Đường đi qua Kafka và ClickHouse thật nằm ở internal/e2e.

var (
	topicID = [16]byte{0x0b, 0x9d, 0x6c, 0x1e, 0x4a, 0x2f, 0x4c, 0x11, 0x9e, 0x55, 0x73, 0x0d, 0x12, 0x8a, 0xbb, 0x01}
	// dlqID là mã của topic lỗi.
	dlqID = [16]byte{0xd1, 0xd1, 0xd1}
)

// dlqTopic là tên topic lỗi trong bài; tên khác là topic chính.
const dlqTopic = "events.norm.dlq"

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

	blank   offsets.Set      // offset mà Kafka không có bản ghi, ở mọi partition
	values  map[int64][]byte // nội dung của vài bản ghi; vắng thì là 100 byte không giải mã được
	trimmed int64            // Kafka xoá tới đây sau khi trả lời Bounds; bản ghi dưới đó không đọc được nữa
	trimAt  int64            // việc xoá đó xảy ra khi người đọc tới offset này

	dlqID      [16]byte // mã của topic lỗi; zero là dlqID của bài
	dlqStart   int64    // topic lỗi, một partition: offset của thư đầu tiên còn giữ
	dlqTrimmed int64    // như trimmed, cho topic lỗi
	onLetter   func()   // gọi trước khi đưa ra mỗi thư

	mu       sync.Mutex // bảo vệ các trường dưới: nhiều partition được đọc bù cùng lúc
	letters  [][]byte   // các thư còn giữ, từ dlqStart
	reads    []kafkax.Slice
	refills  []refill
	refuse   offsets.Set // kho nhận lời mà không giữ những offset này, ở mọi partition
	reject   offsets.Set // kho từ chối những offset này, và để lại thư ở topic lỗi như writer thật
	onRefill func() error
}

// refill là một lần Refill mà kho giả nhận.
type refill struct {
	Partition int32
	Number    uint32
	Offsets   []offsets.Range
}

// Bounds cài reconcile.Kafka.
func (w *world) Bounds(_ context.Context, topic string, since time.Time) (kafkax.Bounds, error) {
	if topic == dlqTopic {
		w.mu.Lock()
		defer w.mu.Unlock()
		return kafkax.Bounds{
			TopicID: cmp2.Or(w.dlqID, dlqID), Start: map[int32]int64{0: w.dlqStart},
			End: map[int32]int64{0: w.dlqStart + int64(len(w.letters))},
		}, w.kafkaDown
	}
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

// ReadRange cài reconcile.Kafka. Ở topic chính, mỗi offset của dải là một bản ghi, trừ những offset trong
// blank; ở topic lỗi là các thư trong letters. Quãng bị xoá thì ra một *Trimmed rồi đọc tiếp, như bản thật.
func (w *world) ReadRange(ctx context.Context, s kafkax.Slice) iter.Seq2[*kafkax.Record, error] {
	w.mu.Lock()
	w.reads = append(w.reads, s)
	letters := w.letters
	w.mu.Unlock()
	return func(yield func(*kafkax.Record, error) bool) {
		trimmed, at := w.trimmed, w.trimAt
		if s.Topic == dlqTopic {
			trimmed, at = w.dlqTrimmed, 0
		}
		for o := s.From; o < s.To && ctx.Err() == nil; o++ {
			if at <= o && o < trimmed {
				if !yield(nil, &kafkax.Trimmed{Topic: s.Topic, Partition: s.Partition, From: o, Start: trimmed}) {
					return
				}
				if o = trimmed; o >= s.To {
					return
				}
			}
			rec := &kafkax.Record{Topic: s.Topic, Partition: s.Partition, Offset: o, Value: w.values[o]}
			switch {
			case s.Topic == dlqTopic:
				if w.onLetter != nil {
					w.onLetter()
				}
				rec.Value = letters[o-w.dlqStart]
			case w.blank.Has(o):
				continue
			case rec.Value == nil:
				rec.Value = make([]byte, 100)
			}
			if !yield(rec, nil) {
				return
			}
		}
	}
}

// letter dựng một thư lỗi như writer của bản cài install, về offset o ở partition p của topic id.
func letter(install, id [16]byte, p int32, o int64) []byte {
	b, err := proto.Marshal(&dlqv1.DeadLetter{
		SourceTopic: "events.norm", SourceTopicId: id[:], SourcePartition: p, SourceOffset: o, InstallId: install[:], Stage: "sink", Error: "event not decodable",
	})
	if err != nil {
		panic(err) // thông điệp do bài dựng: không mã hoá được là lỗi của bài
	}
	return b
}

// dead thêm một thư vào topic lỗi cho mỗi offset của rs ở partition p của topic đang dùng.
func (w *world) dead(p int32, rs ...offsets.Range) {
	for _, r := range set(rs...).Ranges() {
		for o := r.From; o < r.To; o++ {
			w.letters = append(w.letters, letter(testkit.InstallID, w.topicID, p, o))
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
	w.dead(p, in.Minus(in.Minus(w.reject)).Ranges()...)
	w.stored[p] = set(append(slices.Clone(w.stored[p].Ranges()), in.Minus(w.refuse).Minus(w.reject).Ranges()...)...)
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
	log        bytes.Buffer // log của Reconciler; chỉ đọc khi không lượt nào đang chạy
}

// newBench dựng database riêng và Reconciler nhìn vào w. Reconciler chạy ở chế độ exec của pgx, chế độ duy
// nhất dùng được sau một bộ gộp kết nối, và khó tính hơn về kiểu tham số; chế độ mặc định thì các bài ở
// internal/e2e đi qua.
func newBench(t *testing.T, w *world) *bench {
	t.Helper()
	dsn := testkit.MigratedPostgres(t)
	b := &bench{world: w, reg: prometheus.NewRegistry()}
	for pool, from := range map[**pgxpool.Pool]string{
		&b.admin: dsn.Reveal(),
		&b.app:   testkit.PostgresDSNAs(t, dsn, "siem_app", testkit.PostgresServicePassword).Reveal(),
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
	var err error
	if b.rec, err = reconcile.New(reconcile.Config{
		Topic: "events.norm", DLQTopic: dlqTopic, Group: "event-sink", Kafka: w, Replica: w, Refiller: w, DB: b.app,
		Gate: testkit.InstallGate(), Log: slog.New(slog.NewJSONHandler(&b.log, nil)),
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

// r viết gọn một dải.
func r(from, to int64) offsets.Range { return offsets.Range{From: from, To: to} }

// set viết gọn một tập.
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

// keys trả khoá của các sự cố, theo thứ tự.
func keys(problems []lease.Problem) []string {
	var out []string
	for _, p := range problems {
		out = append(out, p.Key)
	}
	return out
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
// hết. Phần Kafka đã xoá không tiêu hạn mức, không bị đọc, và là sự cố ngay từ lượt đầu.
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
		if diff := cmp.Diff([]string{"reconcile-lost"}, keys(out.Problems)); diff != "" || !strings.Contains(out.Problems[0].Text, "[5, 8)") {
			t.Errorf("lượt %d: sự cố = %+v; muốn đúng một sự cố mất hẳn ở [5, 8)", n, out.Problems)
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

// reasons đọc số offset có lý do trong PostgreSQL của topic id, theo lý do. Cộng độ dài các dải, nên dải nào
// bị ghi chồng lên dải khác thì số ở đây lớn hơn số thật.
func (b *bench) reasons(t *testing.T, id [16]byte) map[string]int64 {
	t.Helper()
	rows, err := b.admin.Query(t.Context(), "SELECT reason, sum(to_offset - from_offset)::bigint FROM siem.reconcile_excused WHERE topic_id = $1 GROUP BY reason", id)
	if err != nil {
		t.Fatal(err)
	}
	var (
		why string
		n   int64
		out = map[string]int64{}
	)
	if _, err := pgx.ForEachRow(rows, []any{&why, &n}, func() error {
		out[why] = n
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// excusedTotal đọc siem_reconcile_excused_total theo lý do; lý do có số 0 thì bỏ.
func (b *bench) excusedTotal(t *testing.T) map[string]int64 {
	t.Helper()
	families, err := b.reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	out, seen := map[string]int64{}, 0
	for _, f := range families {
		if f.GetName() != "siem_reconcile_excused_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			seen++
			if n := int64(m.GetCounter().GetValue()); n > 0 {
				out[m.GetLabel()[0].GetValue()] = n
			}
		}
	}
	if seen != len(reconcile.Reasons) {
		t.Errorf("siem_reconcile_excused_total có %d nhãn, muốn đủ %d lý do từ đầu", seen, len(reconcile.Reasons))
	}
	return out
}

// TestReconcile_DLQIsReason: dòng kho từ chối nằm trong topic lỗi. Lượt đầu thấy thiếu, đọc topic lỗi, và
// không đọc bù chúng. Lượt sau không hỏi lại Kafka về dòng nào, kể cả dòng mà lúc đọc thư còn chưa được
// chốt. Thư hỏng, thư của bản cài khác và thư không chỉ tới đâu thì bỏ qua, có đếm.
func TestReconcile_DLQIsReason(t *testing.T) {
	t.Parallel()
	w := &world{topicID: topicID, start: map[int32]int64{0: 0, 1: 0}, committed: map[int32]int64{0: 100, 1: 100}, stored: map[int32]offsets.Set{0: set(r(0, 20), r(25, 500)), 1: set(r(0, 100))}}
	b := newBench(t, w)
	oldTopic, stranger := [16]byte{0x01}, [16]byte{0xee}
	w.stored[0] = set(append(w.stored[0].Ranges(), r(22, 23))...) // từng bị từ chối, nay có trong kho
	w.stored[0] = w.stored[0].Minus(set(r(120, 121)))
	w.dead(0, r(20, 25), r(21, 22), r(120, 121)) // 21 bị từ chối hai lần; 120 chưa được chốt
	w.letters = append(w.letters,
		letter(testkit.InstallID, oldTopic, 0, 7),
		[]byte{0xff, 0xff}, letter(stranger, topicID, 0, 50), letter(testkit.InstallID, topicID, -1, 50), letter(testkit.InstallID, topicID, 0, -1),
		letter(testkit.InstallID, topicID, 0, math.MaxInt64),
	)

	first := b.report(t)
	if first.Missing != 0 || first.Excused != 5 || first.ExcusedBy[reconcile.DeadLetter] != 5 || first.Refilled != 0 || b.verified(t, 0) != 100 {
		t.Errorf("lượt đầu = %+v, mốc %d; muốn thiếu 0, 5 dòng ở topic lỗi, không bù gì, mốc 100", first, b.verified(t, 0))
	}
	if len(w.refills) != 0 || len(w.reads) != 1 || w.reads[0].Topic != dlqTopic {
		t.Errorf("đã đọc %+v, ghi bù %+v; muốn chỉ đọc topic lỗi", w.reads, w.refills)
	}
	if !strings.Contains(b.log.String(), `"msg":"skipped dead letters that name no record of this installation","topic":"events.norm.dlq","count":5`) {
		t.Errorf("log không đếm 5 thư bị bỏ qua:\n%s", b.log.String())
	}
	want := map[string]int64{"dead_letter": 7}
	if diff := cmp.Diff(want, b.excusedTotal(t)); diff != "" { // 5 dòng, dòng 120, và một dòng của topic cũ
		t.Errorf("siem_reconcile_excused_total (-muốn +được):\n%s", diff)
	}

	w.committed[0] = 200
	if second := b.report(t); second.Missing != 0 || second.Excused != 6 || len(w.reads) != 0 || b.verified(t, 0) != 200 {
		t.Errorf("lượt hai: thiếu %d, có lý do %d, đọc Kafka %d lần, mốc %d; muốn 0, 6, 0, 200", second.Missing, second.Excused, len(w.reads), b.verified(t, 0))
	}
}

// TestReconcile_DLQTooLong: topic lỗi dài hơn trần một lượt thì đọc tiếp ở các lượt kế, chạy liền nhau.
// Trong lúc chưa đọc hết thì không đọc bù dòng nào, không gọi gì là mất hẳn, và chưa phải sự cố.
func TestReconcile_DLQTooLong(t *testing.T) {
	t.Parallel()
	w := &world{topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 100}, stored: map[int32]offsets.Set{0: set(r(0, 100))}}
	b := newBench(t, w)
	b.report(t) // có mốc trước, để phần Kafka xoá sau đây không phải là "trước lần chạy đầu"
	w.committed[0], w.stored[0] = 1000, set(r(0, 100), r(350, 1000))
	w.start[0] = 110 // thư của [100, 110) nằm trong topic lỗi, nên phần đó không phải là mất hẳn
	w.dead(0, r(100, 345))
	w.letters = append(w.letters[100:], w.letters[:100]...) // thư của phần đã xoá nằm cuối topic lỗi
	b.rec.SetLetterLimit(100)
	type step struct {
		Missing, Excused, Refilled, Verified int64
		Again                                bool
		Reads                                []string
		Problems                             []string
	}
	var got []step
	for range 4 {
		out, err := b.pass(t)
		if err != nil {
			t.Fatal(err)
		}
		rep := out.Report.(reconcile.Report)
		s := step{rep.Missing, rep.Excused, rep.Refilled, b.verified(t, 0), out.Again, nil, keys(out.Problems)}
		for _, read := range w.reads {
			s.Reads = append(s.Reads, read.Topic+" "+read.String())
		}
		got = append(got, s)
	}
	want := []step{
		{150, 100, 0, 100, true, []string{"events.norm.dlq [0, 100)"}, nil},
		{50, 200, 0, 155, true, []string{"events.norm.dlq [100, 200)"}, nil},
		// Mốc đã qua 110, nên phần dưới đó không còn được đếm lại: 235 chứ không phải 245.
		{0, 235, 5, 1000, false, []string{"events.norm.dlq [200, 245)", "events.norm [345, 350)"}, nil},
		{0, 235, 0, 1000, false, nil, nil},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("bốn lượt (-muốn +được):\n%s", diff)
	}
	if got := b.reasons(t, topicID); got["dead_letter"] != 245 || len(got) != 1 {
		t.Errorf("lý do đã ghi = %v, muốn chỉ 245 dòng ở topic lỗi", got)
	}
}

// TestReconcile_RefusedOnRefill: dòng bù vào mà kho từ chối thì thành thư lỗi, và chính lượt đó đọc lại
// topic lỗi rồi thôi đòi nó. Kho từ chối nhiều hơn trần một lượt thì các thư đó được đọc hết trước khi có
// lần đọc bù nào nữa: không thì mỗi lượt lại sinh từng ấy thư mới.
func TestReconcile_RefusedOnRefill(t *testing.T) {
	t.Parallel()
	w := &world{topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 100}, stored: map[int32]offsets.Set{0: set(r(0, 50))}, reject: set(r(60, 63))}
	b := newBench(t, w)
	if rep := b.report(t); rep.Missing != 0 || rep.Refilled != 47 || rep.ExcusedBy[reconcile.DeadLetter] != 3 {
		t.Errorf("lượt đầu = %+v; muốn thiếu 0, bù 47, 3 dòng ở topic lỗi", rep)
	}

	b.rec.SetLetterLimit(20)
	w.committed[0], w.reject = 200, set(r(100, 200))
	var refilledAt []int
	for n := range 6 {
		out, err := b.pass(t)
		if err != nil {
			t.Fatal(err)
		}
		if len(w.refills) > 0 {
			refilledAt = append(refilledAt, n)
		}
		if len(out.Problems) != 0 || out.Again != (n < 4) {
			t.Errorf("lượt %d: %+v, thiếu %d; muốn không sự cố, chạy tiếp tới khi hết thư", n, out, out.Report.(reconcile.Report).Missing)
		}
	}
	if diff := cmp.Diff([]int{0}, refilledAt); diff != "" || len(w.letters) != 103 {
		t.Errorf("topic lỗi có %d thư, muốn 103; các lượt có đọc bù (-muốn +được):\n%s", len(w.letters), diff)
	}
}

// TestReconcile_DLQRecreated: topic lỗi bị xoá rồi tạo lại thì đọc từ đầu: chỗ dừng của topic cũ không dùng
// được. Thư mà Kafka đã xoá trước khi ai đọc thì bỏ qua, không phải lỗi.
func TestReconcile_DLQRecreated(t *testing.T) {
	t.Parallel()
	w := &world{topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 100}, stored: map[int32]offsets.Set{0: set(r(0, 90))}}
	b := newBench(t, w)
	w.dead(0, r(90, 100))
	b.report(t)
	w.dlqID, w.letters, w.dlqStart = [16]byte{0xd2}, nil, 3
	w.dead(0, r(110, 112))
	w.committed[0], w.stored[0] = 120, set(r(0, 90), r(100, 110), r(112, 120))
	if rep := b.report(t); rep.Missing != 0 || rep.Excused != 12 || len(w.refills) != 0 {
		t.Errorf("sau khi topic lỗi được tạo lại: %+v, ghi bù %v; muốn thiếu 0, có lý do 12, không bù", rep, w.refills)
	}
	if diff := cmp.Diff([]offsets.Range{r(3, 5)}, []offsets.Range{w.reads[0].Range}); diff != "" {
		t.Errorf("dải thư đã đọc (-muốn +được):\n%s", diff)
	}
}

// TestReconcile_DLQTrimmedWhileReading: Kafka xoá vài thư đúng lúc đang đọc topic lỗi thì lượt vẫn chạy. Dòng
// của các thư đã mất được đọc bù như mọi dòng thiếu; kho từ chối nữa thì sinh thư mới.
func TestReconcile_DLQTrimmedWhileReading(t *testing.T) {
	t.Parallel()
	w := &world{topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 100}, stored: map[int32]offsets.Set{0: set(r(0, 90))}, reject: set(r(92, 93))}
	b := newBench(t, w)
	w.dead(0, r(90, 100))
	w.dlqTrimmed = 4 // mất thư của [90, 94)
	if rep := b.report(t); rep.Missing != 0 || rep.Refilled != 3 || rep.ExcusedBy[reconcile.DeadLetter] != 7 || b.verified(t, 0) != 100 {
		t.Errorf("%+v, mốc %d; muốn thiếu 0, bù 3, 7 dòng ở topic lỗi, mốc 100", rep, b.verified(t, 0))
	}
}

// event dựng một sự kiện đã chuẩn hoá hết hạn giữ lúc at; nil là sự kiện không ghi hạn.
func event(t *testing.T, at *timestamppb.Timestamp) []byte {
	t.Helper()
	b, err := proto.Marshal(&eventv1.NormalizedEvent{EventId: []byte("0123456789abcdef"), ExpiresAt: at})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestReconcile_RefillFindsReasons: một chỗ thiếu mà đọc lại thì mỗi phần một chuyện: bản ghi đã hết hạn,
// offset không có bản ghi, và bản ghi còn dùng được. Chỉ phần cuối được ghi; hai phần kia không bị hỏi lại
// ở lượt sau.
func TestReconcile_RefillFindsReasons(t *testing.T) {
	t.Parallel()
	w := &world{
		topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 100}, stored: map[int32]offsets.Set{0: set(r(0, 50), r(80, 100))},
		blank: set(r(50, 51), r(60, 64), r(79, 80)),
		values: map[int64][]byte{
			55: event(t, timestamppb.New(time.Now().Add(-time.Hour))), 56: event(t, timestamppb.New(time.Now().Add(-time.Second))),
			57: event(t, timestamppb.New(time.Now().Add(time.Hour))), // còn hạn
			58: event(t, nil),                                        // không có hạn: người ghi kho quyết, không phải đối soát
		},
	}
	b := newBench(t, w)
	rep := b.report(t)
	if diff := cmp.Diff(map[reconcile.Reason]int64{reconcile.Expired: 2, reconcile.NoRecord: 6}, rep.ExcusedBy); diff != "" || rep.Missing != 0 || rep.Refilled != 22 || rep.Checked != 100 {
		t.Errorf("thiếu %d, bù %d, xét %d; muốn 0, 22, 100. Có lý do (-muốn +được):\n%s", rep.Missing, rep.Refilled, rep.Checked, diff)
	}
	if diff := cmp.Diff([]refill{{0, 1, []offsets.Range{r(51, 55), r(57, 60), r(64, 79)}}}, w.refills); diff != "" {
		t.Errorf("đã ghi bù (-muốn +được):\n%s", diff)
	}
	if again := b.report(t); again.Missing != 0 || again.Excused != 8 || len(w.reads) != 0 {
		t.Errorf("lượt sau: %+v, đọc Kafka %v; muốn thiếu 0, có lý do 8, không hỏi Kafka", again, w.reads)
	}
	if diff := cmp.Diff(map[string]int64{"expired": 2, "no_record": 6}, b.excusedTotal(t)); diff != "" {
		t.Errorf("siem_reconcile_excused_total (-muốn +được):\n%s", diff)
	}
}

// TestReconcile_ExpiredScattered: dòng hết hạn nằm xen kẽ dòng còn hạn, nhiều dải hơn trần của một lượt. Lượt
// đó dừng ở trần, đưa mốc tới đấy và chạy tiếp ngay; lượt kế xong phần còn lại. Không dừng thì câu đếm lại và
// giao dịch ghi lý do dài theo số dải, tới lúc kho từ chối và lượt nào cũng hỏng ở cùng một chỗ.
func TestReconcile_ExpiredScattered(t *testing.T) {
	t.Parallel()
	w := &world{
		topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 30_000}, values: map[int64][]byte{},
		stored: map[int32]offsets.Set{0: set(r(0, 50), r(60, 29_000), r(29_001, 30_000))}, // chỗ thiếu thứ hai ở xa, là một lần đọc riêng
	}
	for o := int64(50); o < 60; o += 2 {
		w.values[o] = event(t, timestamppb.New(time.Now().Add(-time.Hour)))
	}
	b := newBench(t, w)
	b.rec.SetLimits(100_000, 100_000, 3, 100_000)
	type step struct {
		Missing, Refilled, Expired, Verified int64
		Again                                bool
		Problems                             []string
	}
	var got []step
	for range 2 {
		out, err := b.pass(t)
		if err != nil {
			t.Fatal(err)
		}
		rep := out.Report.(reconcile.Report)
		got = append(got, step{rep.Missing, rep.Refilled, rep.ExcusedBy[reconcile.Expired], b.verified(t, 0), out.Again, keys(out.Problems)})
	}
	want := []step{
		{5, 3, 3, 56, true, nil}, // hết hạn: 50, 52, 54; đã bù 51, 53, 55; còn [56, 60) và 29.000
		{0, 3, 5, 30_000, false, nil},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("hai lượt (-muốn +được):\n%s", diff)
	}
}

// TestReconcile_TrimmedMidRead: Kafka xoá tới 70 khi đối soát vừa đọc tới 60. Chỉ [60, 70) là mất hẳn. Hai
// offset 51, 52 nằm dưới 70 nhưng đã được đi qua trước đó và không có bản ghi nào: gọi chúng là mất thì báo
// một sự cố gấp cho thứ chưa từng tồn tại.
func TestReconcile_TrimmedMidRead(t *testing.T) {
	t.Parallel()
	w := &world{
		topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 100}, stored: map[int32]offsets.Set{0: set(r(0, 50))},
		blank: set(r(51, 53), r(98, 99)), trimmed: 70, trimAt: 60,
	}
	b := newBench(t, w)
	rep := b.report(t)
	if diff := cmp.Diff(map[reconcile.Reason]int64{reconcile.Lost: 10, reconcile.NoRecord: 3}, rep.ExcusedBy); diff != "" || rep.Missing != 0 || rep.Refilled != 37 {
		t.Errorf("thiếu %d, bù %d; muốn 0, 37. Có lý do (-muốn +được):\n%s", rep.Missing, rep.Refilled, diff)
	}
	lost, err := reconcile.Unacked(t.Context(), b.admin)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]reconcile.Loss{{TopicID: topicID, Partition: 0, Range: r(60, 70)}}, lost.First); diff != "" {
		t.Errorf("mất hẳn (-muốn +được):\n%s", diff)
	}
}

// TestReconcile_ReasonAndMarkTogether: lý do không ghi được thì chỗ đánh dấu đi kèm nó cũng không được đi
// tiếp. Mốc đã kiểm mà đi qua phần mất hẳn khi phần đó chưa được ghi thì không lượt nào nói ra nó nữa; chỗ đọc
// topic lỗi mà đi qua thư chưa ghi thì dòng của thư đó bị đọc bù lại.
func TestReconcile_ReasonAndMarkTogether(t *testing.T) {
	t.Parallel()
	w := &world{topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 100}, stored: map[int32]offsets.Set{0: set(r(0, 100))}}
	b := newBench(t, w)
	b.report(t)
	fails := func(when string) {
		if _, err := b.pass(t); err == nil || !strings.Contains(err.Error(), "42501") {
			t.Fatalf("%s: lượt = %v, muốn bị từ chối quyền ghi lý do", when, err)
		}
	}

	b.exec(t, "REVOKE INSERT ON siem.reconcile_excused FROM siem_app")
	w.committed[0], w.stored[0] = 200, set(r(0, 100), r(130, 200))
	w.dead(0, r(100, 105))
	fails("đang đọc topic lỗi")
	b.exec(t, "GRANT INSERT ON siem.reconcile_excused TO siem_app")
	w.start[0] = 120 // tới lượt này Kafka đã xoá [105, 120)
	b.exec(t, `CREATE FUNCTION siem.no_loss() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE insufficient_privilege; END $$`)
	b.exec(t, `CREATE TRIGGER no_loss BEFORE INSERT ON siem.reconcile_excused FOR EACH ROW WHEN (NEW.reason = 'lost') EXECUTE FUNCTION siem.no_loss()`)
	fails("đang ghi phần mất hẳn")
	if got := b.verified(t, 0); got != 100 {
		t.Errorf("mốc = %d khi phần mất hẳn chưa ghi được, muốn đứng ở 100", got)
	}
	if got := b.reasons(t, topicID); got["dead_letter"] != 5 {
		t.Errorf("lý do đã ghi = %v, muốn 5 thư đọc lại được", got)
	}

	b.exec(t, "DROP TRIGGER no_loss ON siem.reconcile_excused")
	rep := b.report(t)
	if diff := cmp.Diff(map[reconcile.Reason]int64{reconcile.Lost: 15, reconcile.DeadLetter: 5}, rep.ExcusedBy); diff != "" || rep.Missing != 0 || b.verified(t, 0) != 200 {
		t.Errorf("thiếu %d, mốc %d; muốn 0, 200. Có lý do (-muốn +được):\n%s", rep.Missing, b.verified(t, 0), diff)
	}
}

// TestReconcile_KafkaAlreadyDeleted_INV06: phần kho chưa từng có mà Kafka đã xoá là mất hẳn. Nói ra bằng một
// dòng ERROR và một sự cố gấp đứng yên qua mọi lượt; mốc vẫn đi tiếp, và phần Kafka còn giữ vẫn được bù. Tài
// khoản của jobs không đóng được sự cố; người quản trị thì được. Kafka xoá đúng lúc đang đọc cũng vậy.
func TestReconcile_KafkaAlreadyDeleted_INV06(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		lose func(w *world)
	}{
		{"xoá từ trước", func(w *world) { w.start[0] = 130 }},
		{"xoá đúng lúc đang đọc", func(w *world) { w.trimmed = 130 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := &world{topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 100}, stored: map[int32]offsets.Set{0: set(r(0, 100))}}
			b := newBench(t, w)
			b.report(t)
			w.committed[0], w.stored[0] = 200, set(r(0, 100), r(110, 120))
			c.lose(w)

			for n := range 2 {
				out, err := b.pass(t)
				if err != nil {
					t.Fatal(err)
				}
				if diff := cmp.Diff([]string{"reconcile-lost"}, keys(out.Problems)); diff != "" || !out.Problems[0].Urgent ||
					!strings.Contains(out.Problems[0].Text, "mất hẳn 20 sự kiện") || !strings.Contains(out.Problems[0].Text, "[100, 110)") {
					t.Errorf("lượt %d: sự cố = %+v; muốn một sự cố gấp, 20 sự kiện, chỗ đầu tiên [100, 110)", n, out.Problems)
				}
				if rep := out.Report.(reconcile.Report); rep.Missing != 0 || out.Again || b.verified(t, 0) != 200 {
					t.Errorf("lượt %d: thiếu %d, Again %v, mốc %d; muốn 0, false, 200", n, rep.Missing, out.Again, b.verified(t, 0))
				}
			}
			if diff := cmp.Diff(set(r(0, 100), r(110, 120), r(130, 200)).Ranges(), w.stored[0].Ranges()); diff != "" {
				t.Errorf("kho sau khi bù (-muốn +được):\n%s", diff)
			}
			if got := strings.Count(b.log.String(), `"level":"ERROR","msg":"committed events are gone from both the store and kafka"`); got != 1 {
				t.Errorf("%d dòng ERROR nói mất hẳn, muốn đúng 1 qua hai lượt; log:\n%s", got, b.log.String())
			}
			if diff := cmp.Diff(map[string]int64{"lost": 20}, b.excusedTotal(t)); diff != "" {
				t.Errorf("siem_reconcile_excused_total (-muốn +được):\n%s", diff)
			}

			if _, err := reconcile.Ack(t.Context(), b.app); err == nil || !strings.Contains(err.Error(), "42501") {
				t.Errorf("siem_app xác nhận = %v, muốn bị từ chối quyền", err)
			}
			got, err := reconcile.Ack(t.Context(), b.admin)
			if err != nil {
				t.Fatalf("Ack: %v", err)
			}
			want := reconcile.Losses{Events: 20, Ranges: 2, First: []reconcile.Loss{
				{TopicID: topicID, Partition: 0, Range: r(100, 110)}, {TopicID: topicID, Partition: 0, Range: r(120, 130)},
			}}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("đã xác nhận (-muốn +được):\n%s", diff)
			}
			if again, err := reconcile.Ack(t.Context(), b.admin); err != nil || again.Events != 0 {
				t.Errorf("xác nhận lần hai = %+v, %v; muốn không còn gì", again, err)
			}
			if out, err := b.pass(t); err != nil || len(out.Problems) != 0 {
				t.Errorf("lượt sau khi xác nhận = %+v, %v; muốn hết sự cố", out.Problems, err)
			}
		})
	}
}

// TestReconcile_AskedBelowKafka: người vận hành nhờ kiểm một dải cũ mà Kafka chỉ còn giữ phần cuối. Phần
// không còn thì không kiểm được, và không bị gọi là mất hẳn: kho có thể đã xoá nó đúng hạn. Kafka xoá thêm
// đúng lúc đang đọc cũng vậy.
func TestReconcile_AskedBelowKafka(t *testing.T) {
	t.Parallel()
	w := &world{topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 1000}, stored: map[int32]offsets.Set{0: set(r(0, 1000))}}
	b := newBench(t, w)
	b.report(t)
	w.start[0], w.since, w.trimmed = 300, map[int32]int64{0: 800}, 350
	w.stored[0] = set(r(400, 1000)) // kho đã xoá mọi thứ dưới 400
	b.exec(t, `UPDATE siem.job_state SET request = '{"partition": 0, "from": 200, "to": 500}'`)
	out, err := b.pass(t)
	if err != nil {
		t.Fatal(err)
	}
	rep := out.Report.(reconcile.Report)
	// [200, 300) Kafka đã xoá từ trước, [300, 350) xoá lúc đang đọc, [350, 400) bù được, [400, 500) có sẵn.
	if diff := cmp.Diff(&reconcile.Asked{Partition: 0, Range: r(200, 500), Checked: 150, Gone: 150}, rep.Asked); diff != "" || rep.Missing != 0 || rep.Refilled != 50 {
		t.Errorf("thiếu %d, bù %d; muốn 0, 50. Dải đã nhờ (-muốn +được):\n%s", rep.Missing, rep.Refilled, diff)
	}
	if len(out.Problems) != 0 || len(b.reasons(t, topicID)) != 0 {
		t.Errorf("sự cố %+v, lý do %v; muốn không có gì", out.Problems, b.reasons(t, topicID))
	}
}

// TestReconcile_MarkLost: như bài trên, nhưng người vận hành nói phần không còn ở đâu thì cứ coi là mất: đúng phần đó thành "mất hẳn", có
// sự cố, và phần kho vẫn còn thì không bị đụng tới. Không có cách này thì bản lưu đứng mãi trước một dải như vậy.
func TestReconcile_MarkLost(t *testing.T) {
	t.Parallel()
	w := &world{topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 1000}, stored: map[int32]offsets.Set{0: set(r(0, 1000))}}
	b := newBench(t, w)
	b.report(t)
	w.start[0], w.since, w.trimmed = 300, map[int32]int64{0: 800}, 350
	w.stored[0] = set(r(0, 100), r(250, 260), r(400, 1000))
	b.exec(t, `UPDATE siem.job_state SET request = '{"partition": 0, "from": 50, "to": 500, "mark_lost": true}'`)
	out, err := b.pass(t)
	if err != nil {
		t.Fatal(err)
	}
	rep := out.Report.(reconcile.Report)
	// [100, 250) và [260, 300) Kafka đã xoá từ trước, [300, 350) xoá lúc đang đọc: 240 offset mất. [350, 400) bù được.
	if rep.Missing != 0 || rep.Refilled != 50 || rep.Asked == nil || rep.Asked.Gone != 0 || rep.ExcusedBy[reconcile.Lost] != 240 {
		t.Errorf("báo cáo %+v, dải đã nhờ %+v; muốn thiếu 0, bù 50, mất hẳn 240", rep, rep.Asked)
	}
	if diff := cmp.Diff(map[string]int64{"lost": 240}, b.reasons(t, topicID)); diff != "" {
		t.Errorf("các dòng trong bảng (-muốn +được):\n%s", diff)
	}
	if len(out.Problems) != 1 || out.Problems[0].Key != "reconcile-lost" {
		t.Errorf("sự cố %+v, muốn reconcile-lost", out.Problems)
	}
}

// TestReconcile_ReasonsNeverOverlap: ghi một dải chồng lên phần đã có lý do thì chỉ phần mới được thêm, dòng
// cũ giữ nguyên lý do cũ. siem_app không sửa được dòng nào, và khoá chính là đầu dải, nên chèn thẳng thì
// hoặc lỗi, hoặc mất phần đuôi.
func TestReconcile_ReasonsNeverOverlap(t *testing.T) {
	t.Parallel()
	w := &world{topicID: topicID, start: map[int32]int64{0: 0}, committed: map[int32]int64{0: 100}, stored: map[int32]offsets.Set{0: set(r(0, 10), r(20, 100))}}
	b := newBench(t, w)
	b.exec(t, "INSERT INTO siem.reconcile_excused (topic_id, partition, from_offset, to_offset, reason) VALUES ($1, 0, 10, 11, 'expired'), ($1, 0, 14, 16, 'no_record')", topicID)
	w.dead(0, r(10, 20))
	rep := b.report(t)
	want := map[reconcile.Reason]int64{reconcile.Expired: 1, reconcile.NoRecord: 2, reconcile.DeadLetter: 7}
	if diff := cmp.Diff(want, rep.ExcusedBy); diff != "" || rep.Missing != 0 {
		t.Errorf("thiếu %d, muốn 0; có lý do (-muốn +được):\n%s", rep.Missing, diff)
	}
	if diff := cmp.Diff(map[string]int64{"expired": 1, "no_record": 2, "dead_letter": 7}, b.reasons(t, topicID)); diff != "" {
		t.Errorf("các dòng trong bảng (-muốn +được):\n%s", diff)
	}
	if again := b.report(t); again.Excused != 10 || again.Missing != 0 {
		t.Errorf("lượt sau: có lý do %d, thiếu %d; muốn 10, 0", again.Excused, again.Missing)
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

// TestReconcile_StaleOwner_INV14: bản khác nhận quyền giữa lúc chủ cũ đọc topic lỗi thì chủ cũ không ghi được
// lý do nào; trước khi chủ cũ lấy số đọc bù thì nó không ghi được dòng nào; giữa lúc ghi thì nó không dời
// được mốc.
func TestReconcile_StaleOwner_INV14(t *testing.T) {
	t.Parallel()
	const steal = "UPDATE siem.job_state SET lease_epoch = lease_epoch + 1, lease_owner = 'b', lease_until = now() + interval '1 minute'"
	for _, c := range []struct {
		name    string
		when    func(b *bench, do func())
		refills int
	}{
		{"giữa lúc đọc topic lỗi", func(b *bench, do func()) { b.dead(0, r(90, 95)); b.onLetter = do }, 0},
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
			var notes, marks int
			if err := b.admin.QueryRow(t.Context(), "SELECT (SELECT count(*) FROM siem.reconcile_excused), (SELECT count(*) FROM siem.reconcile_dlq)").Scan(&notes, &marks); err != nil {
				t.Fatal(err)
			}
			if notes != 0 || marks != 0 {
				t.Errorf("chủ cũ ghi được %d lý do và %d chỗ dừng ở topic lỗi, muốn 0 và 0", notes, marks)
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
	if _, err := b.app.Exec(t.Context(), "INSERT INTO siem.reconcile_excused (topic_id, partition, from_offset, to_offset, reason) VALUES ($1, 0, 1, 2, 'lost')", uuid.UUID(topicID)); err != nil {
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

// TestWatermarkCheck_INV12: mốc đối soát đứng quá một giờ là nhẹ, quá một ngày là gấp, chỉ tính lúc siem-go chạy; partition chưa
// đuổi kịp lần nào thì tính từ lúc việc canh thấy nó; mốc của topic đã xoá thì không xét.
func TestWatermarkCheck_INV12(t *testing.T) {
	t.Parallel()
	b := newBench(t, &world{})
	live, gone := uuid.New(), uuid.New()
	// check chạy một lượt canh, so khoá (thêm "!" khi gấp) và các mẩu chữ phải có trong câu báo, rồi trả báo cáo của lượt.
	check := func(what, want string, say ...string) reconcile.WatermarkReport {
		t.Helper()
		out, err := reconcile.WatermarkJob(b.app).Run(t.Context(), nil)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		got, text := "", ""
		for _, p := range out.Problems {
			got, text = got+p.Key, p.Text
			if p.Urgent {
				got += "!"
			}
		}
		if got != want {
			t.Errorf("%s: được %q, muốn %q (%s)", what, got, want, text)
		}
		for _, part := range say {
			if !strings.Contains(text, part) {
				t.Errorf("%s: câu báo thiếu %q: %s", what, part, text)
			}
		}
		rep, _ := out.Report.(reconcile.WatermarkReport)
		return rep
	}
	// mark đặt mốc của một partition: đã kiểm tới verified, lần đuổi kịp cuối cách đây ago.
	mark := func(topic uuid.UUID, partition, verified int, ago string) {
		t.Helper()
		b.exec(t, `INSERT INTO siem.reconcile_state (topic_id, partition, first_offset, verified_to, verified_time)
			VALUES ($1, $2, 0, $3, now() - $4::interval)
			ON CONFLICT (topic_id, partition) DO UPDATE SET verified_time = excluded.verified_time`, topic, partition, verified, ago)
	}
	// upFor cho siem-go đã chạy liền suốt span, tính tới bây giờ.
	upFor := func(span string) {
		t.Helper()
		b.exec(t, "TRUNCATE siem.run_spans")
		// Đuôi ở tương lai: quãng từ mốc tới lúc việc canh hỏi nằm trọn trong khoảng chạy, không hụt mấy mili giây.
		b.exec(t, "INSERT INTO siem.run_spans VALUES (now() - $1::interval, now() + interval '1 minute')", span)
	}

	upFor("30 hours")
	mark(live, 0, 100, "2 hours")
	check("việc đối soát chưa có lượt tốt nào: job-late lo", "")

	if err := lease.Record(t.Context(), b.app, reconcile.JobName, 5*time.Minute, lease.Outcome{Report: reconcile.Report{TopicID: live}}, nil); err != nil {
		t.Fatal(err)
	}
	mark(live, 0, 100, "2 minutes")
	mark(gone, 0, 5, "25 hours")
	check("mọi mốc còn mới, mốc của topic cũ không xét", "")

	mark(live, 1, 4321, "2 hours")
	check("một partition đứng hai giờ", "reconcile-late", "1 partition", "partition 1", "offset 4321", "2h0m")

	upFor("2 minutes")
	check("cùng số đó, nhưng máy vừa bật hai phút", "")

	upFor("30 hours")
	mark(live, 2, 7, "25 hours")
	check("đứng hơn một ngày", "reconcile-late!", "2 partition", "partition 2", "offset 7")

	b.exec(t, "UPDATE siem.reconcile_state SET verified_time = now() WHERE topic_id = $1", live)
	b.exec(t, "INSERT INTO siem.reconcile_state (topic_id, partition, first_offset, verified_to) VALUES ($1, 3, 0, 9)", live)
	seen := check("chưa đuổi kịp lần nào, mới thấy", "")
	if _, ok := seen.FirstSeen[3]; !ok || len(seen.FirstSeen) != 1 {
		t.Fatalf("phải nhớ partition 3 và chỉ nó: %+v", seen.FirstSeen)
	}
	seen.FirstSeen[3] = seen.FirstSeen[3].Add(-2 * time.Hour)
	if err := lease.Record(t.Context(), b.app, reconcile.WatermarkJobName, time.Minute, lease.Outcome{Report: seen}, nil); err != nil {
		t.Fatal(err)
	}
	if again := check("thấy đã hai giờ", "reconcile-late", "partition 3"); !again.FirstSeen[3].Equal(seen.FirstSeen[3]) {
		t.Errorf("giờ thấy đầu tiên bị ghi đè: %v thành %v", seen.FirstSeen[3], again.FirstSeen[3])
	}

	// Topic bị xoá rồi tạo lại: partition 3 mới không được thừa hưởng giờ của partition 3 cũ.
	reborn := uuid.New()
	if err := lease.Record(t.Context(), b.app, reconcile.JobName, 5*time.Minute, lease.Outcome{Report: reconcile.Report{TopicID: reborn}}, nil); err != nil {
		t.Fatal(err)
	}
	b.exec(t, "INSERT INTO siem.reconcile_state (topic_id, partition, first_offset, verified_to) VALUES ($1, 3, 0, 0)", reborn)
	check("topic mới, partition chưa đuổi kịp lần nào", "")
}
