//go:build integration

package match_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	alertv1 "github.com/duongbui234/siem-go/gen/siem/alert/v1"
	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/match"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/sink/row"
)

// Seam: match.Service trên Kafka thật của lab. Phép giải bản ghi là đúng phép của event-sink, như app nối.

// world là phần riêng của một bài: topic nguồn một partition, topic alert, tên nhóm đọc và client để soi kết quả.
type world struct {
	t                    *testing.T
	events, alert, group string
	cl                   *kgo.Client
	adm                  *kadm.Client
	sent                 int64 // số bản ghi đã gửi vào events
}

// newWorld tạo topic và nhóm mới cho một bài; testkit dọn khi bài xong.
func newWorld(t *testing.T) *world {
	t.Helper()
	return &world{
		t: t, events: testkit.Topic(t, 1), alert: testkit.Topic(t, 1), group: testkit.Name(t, "group"),
		cl: testkit.Producer(t), adm: testkit.Admin(t),
	}
}

// event trả bản ghi events.norm số n của nguồn source, người dùng user.
func (w *world) event(n byte, source, user string) []byte {
	w.t.Helper()
	now := time.Now()
	ev := &eventv1.NormalizedEvent{
		SchemaVersion: 1, EventId: bytes.Repeat([]byte{n}, 16), SourceId: source,
		Time: timestamppb.New(now), ReceivedAt: timestamppb.New(now), ExpiresAt: timestamppb.New(now.AddDate(0, 0, 30)),
		ClassUid: 3002, Columns: &eventv1.Columns{UserName: user}, RawData: []byte("Failed password"), OcsfJson: []byte("{}"),
		InstallId: testkit.InstallID[:], SourceAuth: ingestv1.SourceAuth_SOURCE_AUTH_TOKEN,
	}
	v, err := proto.Marshal(ev)
	if err != nil {
		w.t.Fatal(err)
	}
	return v
}

// send ghi các giá trị vào topic nguồn trong một lần, nên chúng nằm cùng một lần fetch.
func (w *world) send(values ...[]byte) {
	w.t.Helper()
	recs := make([]*kgo.Record, len(values))
	for i, v := range values {
		recs[i] = &kgo.Record{Topic: w.events, Value: v}
	}
	if err := w.cl.ProduceSync(w.t.Context(), recs...).FirstErr(); err != nil {
		w.t.Fatalf("produce: %v", err)
	}
	w.sent += int64(len(values))
}

// decode giải bản ghi như app.eventDecoder: phép kiểm của event-sink.
func decode(r *kafkax.Record) (*eventv1.NormalizedEvent, error) {
	d, err := row.Decode(r.Value, row.Position{Partition: r.Partition, Offset: r.Offset}, testkit.InstallGate())
	if err != nil {
		return nil, err
	}
	return d.Event(), nil
}

// fixed là tập luật không đổi, đã sẵn từ đầu.
type fixed struct {
	set    *match.Set
	loaded chan struct{}
}

// fixedRules trả tập cố định gồm rules.
func fixedRules(rules ...match.Rule) fixed {
	loaded := make(chan struct{})
	close(loaded)
	return fixed{set: match.NewSet(rules), loaded: loaded}
}

func (f fixed) Current() *match.Set     { return f.set }
func (f fixed) Loaded() <-chan struct{} { return f.loaded }

// running là một matcher đang chạy trong tiến trình test.
type running struct {
	t      *testing.T
	svc    *match.Service
	reg    *prometheus.Registry
	cancel context.CancelFunc
	done   chan error
	once   sync.Once
	err    error // kết quả của Run, sau stop
}

// start dựng và chạy một matcher khớp rules trên topic của bài.
func (w *world) start(rules fixed, opts ...match.Option) *running {
	w.t.Helper()
	r := &running{t: w.t, reg: prometheus.NewRegistry(), done: make(chan error, 1)}
	svc, err := match.New(match.Config{
		Kafka:   kafkax.Config{Brokers: testkit.KafkaBrokers(), ClientID: "matcher-test"},
		Install: testkit.InstallID, Group: w.group, InputTopic: w.events, AlertTopic: w.alert,
		Rules: rules, Decode: decode,
	}, slog.New(slog.NewTextHandler(testWriter{w.t}, nil)), r.reg, opts...)
	if err != nil {
		w.t.Fatalf("match.New: %v", err)
	}
	r.svc = svc
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	probe := health.NewChecker(nil).Probe("matcher")
	go func() { r.done <- svc.Run(ctx, probe) }()
	w.t.Cleanup(func() { _ = r.stop() }) // test nào cần lỗi dừng thì tự gọi stop trước và đọc nó
	return r
}

// stop bảo matcher dừng, chờ Run về rồi đóng, trả lỗi của Run.
func (r *running) stop() error {
	r.once.Do(func() {
		r.cancel()
		select {
		case r.err = <-r.done:
		case <-time.After(40 * time.Second):
			r.t.Error("Run không trả về sau 40 s kể từ tín hiệu tắt")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = r.svc.Close(ctx)
	})
	return r.err
}

// testWriter đưa log của matcher vào log của test; bỏ dòng tới sau khi test xong.
type testWriter struct{ t *testing.T }

func (w testWriter) Write(b []byte) (int, error) {
	if w.t.Context().Err() == nil {
		w.t.Log(strings.TrimSpace(string(b)))
	}
	return len(b), nil
}

// eventually chờ ok đúng trong 30 giây.
func (w *world) eventually(what string, ok func() bool) {
	w.t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			w.t.Fatalf("sau 30 s vẫn chưa: %s", what)
		}
	}
}

// committed trả offset nhóm đã commit trên topic nguồn, -1 khi chưa commit.
func (w *world) committed() int64 {
	w.t.Helper()
	o, ok := testkit.FetchOffsets(w.t, w.adm, w.group).Lookup(w.events, 0)
	if !ok {
		return -1
	}
	return o.At
}

// alertEnd trả số bản ghi đã nằm trong topic alert.
func (w *world) alertEnd() int64 {
	w.t.Helper()
	ends, err := w.adm.ListEndOffsets(w.t.Context(), w.alert)
	if err != nil {
		w.t.Fatal(err)
	}
	o, ok := ends.Lookup(w.alert, 0)
	if !ok {
		w.t.Fatalf("không có offset cuối của %s", w.alert)
	}
	return o.Offset
}

// signals đọc đúng n bản ghi đầu của topic alert.
func (w *world) signals(n int) []*kgo.Record {
	w.t.Helper()
	cl := testkit.Consumer(w.t, w.alert)
	ctx, cancel := context.WithTimeout(w.t.Context(), 30*time.Second)
	defer cancel()
	var out []*kgo.Record
	for len(out) < n {
		fetches := cl.PollFetches(ctx)
		if err := ctx.Err(); err != nil {
			w.t.Fatalf("mới đọc được %d trên %d bản ghi của alert: %v", len(out), n, err)
		}
		out = append(out, fetches.Records()...)
	}
	return out
}

// metric trả giá trị của số đo name, cộng mọi nhãn.
func (r *running) metric(name string) float64 {
	r.t.Helper()
	families, err := r.reg.Gather()
	if err != nil {
		r.t.Fatal(err)
	}
	var sum float64
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, m := range f.GetMetric() {
			sum += m.GetCounter().GetValue() + m.GetGauge().GetValue()
		}
	}
	return sum
}

// Ghi alert hỏng thì không commit, kể cả khi tiến trình tắt lúc đang thử lại: lô còn nguyên cho lần sau, nên không
// tín hiệu nào mất (INV-02).
func TestMatch_NotDurable_INV02(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.send(w.event(1, "web01", "root"))
	rules := fixedRules(rule(t, "root", "user.name=root"))
	var attempts atomic.Int64
	broken := w.start(rules, match.WithProduce(func(match.ProduceFunc) match.ProduceFunc {
		return func(_ context.Context, recs ...*kafkax.Record) []error {
			attempts.Add(1)
			errs := make([]error, len(recs))
			for i := range errs {
				errs[i] = errors.New("kafka is down")
			}
			return errs
		}
	}))
	w.eventually("ghi alert được thử lại", func() bool { return attempts.Load() >= 3 })
	if at := w.committed(); at != -1 {
		t.Errorf("đã commit tới %d trong lúc alert chưa bền", at)
	}
	if err := broken.stop(); err != nil {
		t.Errorf("Run() = %v lúc tắt", err)
	}
	if at := w.committed(); at != -1 {
		t.Errorf("đã commit tới %d lúc tắt mà alert chưa bền", at)
	}

	w.start(rules)
	w.eventually("commit sau khi ghi được", func() bool { return w.committed() == w.sent })
	if end := w.alertEnd(); end != 1 {
		t.Errorf("alert có %d bản ghi, muốn 1", end)
	}
}

// Chết sau khi alert đã bền mà chưa kịp commit: lô được đọc lại và ghi lại đúng khoá và nội dung cũ, nên jobs nhận
// ra là tín hiệu đã ghi (INV-05).
func TestMatch_KillBeforeCommit_INV05(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	raw := w.event(7, "web01", "root")
	w.send(raw)
	rules := fixedRules(rule(t, "root", "user.name=root"))
	killed := w.start(rules, match.WithCommit(func(match.CommitFunc) match.CommitFunc {
		return func(context.Context, []kafkax.Position) error { return errors.New("process died here") }
	}))
	w.eventually("tín hiệu bền", func() bool { return w.alertEnd() == 1 })
	if err := killed.stop(); err != nil {
		t.Errorf("Run() = %v", err)
	}
	if at := w.committed(); at != -1 {
		t.Fatalf("đã commit tới %d, bài cần cảnh chưa commit", at)
	}

	w.start(rules)
	w.eventually("commit ở lần chạy sau", func() bool { return w.committed() == w.sent })
	recs := w.signals(2)
	want := ids.InstantSignalID(testkit.InstallID, "root", ids.EventID(bytes.Repeat([]byte{7}, 16)))
	for i, r := range recs {
		if !bytes.Equal(r.Key, want[:]) {
			t.Errorf("bản ghi %d: khoá %x, muốn %x", i, r.Key, want)
		}
		if len(r.Headers) != 1 || r.Headers[0].Key != contract.AlertKindHeader ||
			string(r.Headers[0].Value) != contract.AlertKindSignal {
			t.Errorf("bản ghi %d: header %v", i, r.Headers)
		}
		var got alertv1.Signal
		if err := proto.Unmarshal(r.Value, &got); err != nil {
			t.Fatal(err)
		}
		if got.GetRuleId() != "root" || got.GetRuleVersion() != 1 ||
			!bytes.Equal(got.GetInstallId(), testkit.InstallID[:]) || !bytes.Equal(got.GetEvent(), raw) {
			t.Errorf("bản ghi %d: tín hiệu %v", i, &got)
		}
	}
}

// Nguồn findings, nguồn audit với luật không gọi tên nó, và bản ghi mà sink đẩy vào DLQ đều không sinh tín hiệu,
// nhưng vẫn được commit qua.
func TestMatch_SkipsWhatItMustNotRead(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.send(
		w.event(1, query.FindingsSource, "root"),
		[]byte("not a protobuf record"),
		w.event(2, query.AuditSource, "root"),
		w.event(3, "web01", "root"),
	)
	r := w.start(fixedRules(rule(t, "root", "user.name=root")))
	w.eventually("commit hết", func() bool { return w.committed() == w.sent })
	if end := w.alertEnd(); end != 1 {
		t.Errorf("alert có %d bản ghi, muốn 1", end)
	}
	for name, want := range map[string]float64{
		"siem_match_skipped_total": 1, "siem_match_events_total": 3, "siem_match_signals_total": 1, "siem_match_rules": 1,
	} {
		if got := r.metric(name); got != want {
			t.Errorf("%s = %v, muốn %v", name, got, want)
		}
	}
}

// Bản ghi của bản cài khác làm matcher dừng trước khi ghi tín hiệu nào của lô, và không commit (ADR-0036 mục 8).
func TestMatch_ForeignInstall_INV01(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	foreign, err := proto.Marshal(&eventv1.NormalizedEvent{InstallId: bytes.Repeat([]byte{9}, 16)})
	if err != nil {
		t.Fatal(err)
	}
	w.send(w.event(1, "web01", "root"), foreign)
	r := w.start(fixedRules(rule(t, "root", "user.name=root")))
	select {
	case err := <-r.done:
		if _, ok := errors.AsType[*install.MismatchError](err); !ok {
			t.Errorf("Run() = %v, muốn *install.MismatchError", err)
		}
		r.done <- err // cho stop lúc dọn
	case <-time.After(30 * time.Second):
		t.Fatal("matcher không dừng khi gặp bản ghi của bản cài khác")
	}
	if at, end := w.committed(), w.alertEnd(); at != -1 || end != 0 {
		t.Errorf("commit %d, alert %d bản; muốn chưa commit và chưa ghi", at, end)
	}
}

// Nhiều luật khớp một lô thì tín hiệu được ghi đi theo từng đợt có trần thay vì gom hết trong bộ nhớ (INV-10).
func TestMatch_BoundedFlush_INV10(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.send(w.event(1, "web01", "root"))
	rules := make([]match.Rule, 1500)
	for i := range rules {
		rules[i] = rule(t, fmt.Sprintf("r%d", i), "user.name=root")
	}
	var largest atomic.Int64
	w.start(fixedRules(rules...), match.WithProduce(func(next match.ProduceFunc) match.ProduceFunc {
		return func(ctx context.Context, recs ...*kafkax.Record) []error {
			largest.Store(max(largest.Load(), int64(len(recs))))
			return next(ctx, recs...)
		}
	}))
	w.eventually("commit", func() bool { return w.committed() == w.sent })
	if got := largest.Load(); got > 1000 {
		t.Errorf("đợt ghi lớn nhất %d bản, trần 1000", got)
	}
	if end := w.alertEnd(); end != 1500 {
		t.Errorf("alert có %d bản ghi, muốn 1500", end)
	}
}
