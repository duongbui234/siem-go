//go:build integration

package sink_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	dlqv1 "github.com/duongbui234/siem-go/gen/siem/dlq/v1"
	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/sink"
	"github.com/duongbui234/siem-go/internal/sink/batch"
	"github.com/duongbui234/siem-go/internal/sink/row"
	"github.com/duongbui234/siem-go/internal/sink/writer"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Seam: sink.Service trên Kafka và ClickHouse thật của lab.

// poison là user_name mà bảng của test từ chối bằng CHECK, để có lỗi dữ liệu thật của máy chủ.
const poison = "poison"

type world struct {
	t                     *testing.T
	db, topic, dlq, group string
	cl                    *kgo.Client
	adm                   *kadm.Client
	next                  []int64 // offset kế tiếp của từng partition, cũng là số event_id
	search                *chquery.Client
}

// newWorld dựng phần riêng của một bài: database ClickHouse, topic nguồn partitions partition, topic
// DLQ, tên nhóm đọc và các client để soi kết quả. Ràng buộc CHECK no_poison cho bài tạo được lỗi dữ
// liệu thật của máy chủ. Mọi thứ được dọn bằng t.Cleanup.
func newWorld(t *testing.T, partitions int32) *world {
	t.Helper()
	w := &world{
		t: t, db: chtest.Database(t), topic: testkit.Topic(t, partitions), dlq: testkit.Topic(t, 1),
		group: testkit.Name(t, "group"), next: make([]int64, partitions),
	}
	testkit.ClickHouseExec(t, "ALTER TABLE "+w.db+".events ADD CONSTRAINT no_poison CHECK user_name != '"+poison+"'")
	var err error
	w.cl = testkit.Producer(t, kgo.RecordPartitioner(kgo.ManualPartitioner()))
	w.adm = testkit.Admin(t)
	w.search, err = chquery.Open(t.Context(), chtest.Config(w.db, "siem_reader"))
	if err != nil {
		t.Fatalf("chquery.Open: %v", err)
	}
	t.Cleanup(func() { _ = w.search.Close() })
	return w
}

// produce ghi n sự kiện của nguồn web01 vào partition p; user trả user_name theo offset.
func (w *world) produce(p int32, n int, user func(offset int64) string) {
	w.t.Helper()
	recs := make([]*kgo.Record, n)
	for i := range recs {
		off := w.next[p]
		w.next[p]++
		recs[i] = &kgo.Record{Topic: w.topic, Partition: p, Value: w.value(p, off, user(off))}
	}
	if err := w.cl.ProduceSync(w.t.Context(), recs...).FirstErr(); err != nil {
		w.t.Fatalf("produce: %v", err)
	}
}

// value mã hoá sự kiện sẽ nằm ở (partition p, offset off): event_id ghi cả hai, nên mỗi dòng tự nói
// nó đến từ đâu, và không hai vị trí nào trùng mã.
func (w *world) value(p int32, off int64, user string) []byte {
	w.t.Helper()
	now := time.Now()
	id := make([]byte, 16)
	binary.BigEndian.PutUint32(id, uint32(p))       //nolint:gosec // G115: số partition nhỏ
	binary.BigEndian.PutUint64(id[8:], uint64(off)) //nolint:gosec // G115: offset không âm
	v, err := proto.Marshal(&eventv1.NormalizedEvent{
		SchemaVersion: 1, EventId: id, SourceId: "web01",
		Time: timestamppb.New(now), ReceivedAt: timestamppb.New(now),
		ExpiresAt:    timestamppb.New(now.AddDate(0, 0, 30)),
		StorageClass: uint32(off % 2), //nolint:gosec // G115: 0 hoặc 1, để mỗi lô nằm ở hai phân vùng
		Columns:      &eventv1.Columns{UserName: user},
		RawData:      []byte("Failed password"), OcsfJson: []byte("{}"),
		InstallId: testkit.InstallID[:], SourceAuth: ingestv1.SourceAuth_SOURCE_AUTH_MTLS,
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return v
}

func root(int64) string { return "root" }

func poisonAt(offsets ...int64) func(int64) string {
	return func(o int64) string {
		if slices.Contains(offsets, o) {
			return poison
		}
		return "root"
	}
}

// config trả cấu hình sink trỏ vào topic, nhóm và database của bài. Trả bản mới mỗi lần, bài cần
// khác đi (cỡ lô, địa chỉ kho) thì sửa bản nhận được.
func (w *world) config() sink.Config {
	return sink.Config{
		Kafka:      kafkax.Config{Brokers: testkit.KafkaBrokers(), ClientID: "sink-test"},
		ClickHouse: chtest.Config(w.db, "siem_writer"),
		Gate:       testkit.InstallGate(),
		Group:      w.group, Topic: w.topic, DLQTopic: w.dlq,
		// Ngắn hơn mặc định để test nhanh; ngữ nghĩa không đổi.
		Limits: batch.Limits{Rows: 50_000, Bytes: 64 << 20, Age: 200 * time.Millisecond, TotalBytes: 256 << 20},
	}
}

// running là một sink đang chạy trong tiến trình test.
type running struct {
	t       *testing.T
	checker *health.Checker
	cancel  context.CancelFunc
	done    chan error
	once    sync.Once
	svc     *sink.Service
	reg     *prometheus.Registry
}

func (w *world) start(cfg sink.Config, opts ...sink.Option) *running {
	w.t.Helper()
	r := &running{t: w.t, checker: health.NewChecker(nil), done: make(chan error, 1), reg: prometheus.NewRegistry()}
	svc, err := sink.New(cfg, slog.New(slog.NewTextHandler(testWriter{w.t}, nil)), r.reg, opts...)
	if err != nil {
		w.t.Fatalf("sink.New: %v", err)
	}
	r.svc = svc
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	probe := r.checker.Probe("event-sink")
	go func() {
		err := svc.Run(ctx, probe)
		// Run tự trả về trước khi bị bảo dừng là thứ bài nào cũng cần thấy: không in ra thì bài chỉ
		// đỏ ở "commit chưa tới cuối topic", không nói vì sao.
		if err != nil && ctx.Err() == nil {
			w.t.Logf("sink.Run returned early: %v", err)
		}
		r.done <- err
	}()
	w.t.Cleanup(func() { _ = r.stop() })
	return r
}

// stop gửi tín hiệu tắt, chờ Run trả về rồi đóng như internal/app làm.
func (r *running) stop() (err error) {
	r.once.Do(func() {
		r.cancel()
		select {
		case err = <-r.done:
		case <-time.After(40 * time.Second):
			r.t.Error("Run không trả về sau 40 s kể từ tín hiệu tắt")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = r.svc.Close(ctx)
	})
	return err
}

// testWriter đưa log của sink vào log của test; bỏ dòng tới sau khi test xong.
type testWriter struct{ t *testing.T }

func (w testWriter) Write(b []byte) (int, error) {
	if w.t.Context().Err() == nil {
		w.t.Log(strings.TrimSpace(string(b)))
	}
	return len(b), nil
}

func (w *world) eventually(what string, limit time.Duration, ok func() bool) {
	w.t.Helper()
	deadline := time.Now().Add(limit)
	for !ok() {
		if time.Now().After(deadline) {
			w.t.Fatalf("sau %v vẫn chưa: %s", limit, what)
		}
		select {
		case <-w.t.Context().Done():
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// committed trả offset đã commit và metadata của partition p; -1 khi chưa commit.
func (w *world) committed(p int32) (int64, string) {
	w.t.Helper()
	resp := testkit.FetchOffsets(w.t, w.adm, w.group)
	o, ok := resp.Lookup(w.topic, p)
	if !ok {
		return -1, ""
	}
	return o.At, o.Metadata
}

// drained chờ nhóm commit tới cuối mọi partition.
func (w *world) drained(limit time.Duration) {
	w.t.Helper()
	w.eventually("commit tới cuối topic", limit, func() bool {
		for p, end := range w.next {
			if at, _ := w.committed(int32(p)); at != end && end > 0 { //nolint:gosec // G115: số partition nhỏ
				return false
			}
		}
		return true
	})
}

// recreate xoá topic nguồn rồi tạo lại cùng tên, như người vận hành dựng lại topic: mã topic mới,
// offset đếm lại từ 0. Chờ nhóm đọc mất offset cũ (Kafka xoá nó cùng topic) để sink sau thật sự đọc
// từ đầu, và tạo client ghi mới vì client cũ còn nhớ mã cũ. Chỉ gọi khi không sink nào đang chạy.
func (w *world) recreate() {
	w.t.Helper()
	testkit.DeleteTopic(w.t, w.topic)
	w.eventually("nhóm mất offset của topic đã xoá", 30*time.Second, func() bool {
		o, ok := testkit.FetchOffsets(w.t, w.adm, w.group).Lookup(w.topic, 0)
		return !ok || o.At < 0
	})
	testkit.CreateTopic(w.t, w.topic, int32(len(w.next))) //nolint:gosec // G115: số partition nhỏ
	clear(w.next)
	w.cl = testkit.Producer(w.t, kgo.RecordPartitioner(kgo.ManualPartitioner()))
}

// stored trả số dòng và số event_id khác nhau trong kho.
func (w *world) stored() (rows, unique uint64) {
	w.t.Helper()
	res, err := w.search.Query(w.t.Context(), "SELECT count(), uniqExact(event_id) FROM events", nil)
	if err != nil {
		w.t.Fatalf("Query: %v", err)
	}
	defer func() { _ = res.Close() }()
	if !res.Next() {
		w.t.Fatalf("không có kết quả: %v", res.Err())
	}
	if err := res.Scan(&rows, &unique); err != nil {
		w.t.Fatalf("Scan: %v", err)
	}
	return rows, unique
}

// exactlyOnce kiểm mọi sự kiện đã produce, trừ missing bản hỏng, nằm trong kho đúng một lần.
func (w *world) exactlyOnce(missing int) {
	w.t.Helper()
	var want uint64
	for _, n := range w.next {
		want += uint64(n) //nolint:gosec // G115: không âm
	}
	want -= uint64(missing) //nolint:gosec // G115: không âm
	rows, unique := w.stored()
	if rows != want || unique != want {
		w.t.Errorf("kho có %d dòng, %d event_id khác nhau; muốn cả hai là %d", rows, unique, want)
	}
}

// end trả offset cuối của một topic một partition.
func (w *world) end(topic string) int64 {
	w.t.Helper()
	ends, err := w.adm.ListEndOffsets(w.t.Context(), topic)
	if err != nil {
		w.t.Fatalf("ListEndOffsets: %v", err)
	}
	o, _ := ends.Lookup(topic, 0)
	return o.Offset
}

// read trả mọi bản ghi hiện có của một topic một partition.
func (w *world) read(topic string) []*kgo.Record {
	w.t.Helper()
	end := w.end(topic)
	cl := testkit.Consumer(w.t, topic)
	ctx, cancel := context.WithTimeout(w.t.Context(), 20*time.Second)
	defer cancel()
	var out []*kgo.Record
	for int64(len(out)) < end {
		f := cl.PollFetches(ctx)
		if err := ctx.Err(); err != nil {
			w.t.Fatalf("đọc %s được %d/%d bản ghi: %v", topic, len(out), end, err)
		}
		out = append(out, f.Records()...)
	}
	return out
}

func (w *world) deadLetters() []*dlqv1.DeadLetter {
	w.t.Helper()
	var out []*dlqv1.DeadLetter
	for _, r := range w.read(w.dlq) {
		var d dlqv1.DeadLetter
		if err := proto.Unmarshal(r.Value, &d); err != nil {
			w.t.Fatalf("giải mã DeadLetter: %v", err)
		}
		out = append(out, &d)
	}
	return out
}

// around bọc Inserter thật: before chạy trước, after chạy sau mỗi INSERT thành công, n đếm từ 1.
type around struct {
	next   writer.Store
	n      atomic.Int32
	before func(n int)
	after  func(n int)
}

func (a *around) Insert(ctx context.Context, table, token string, cols []chquery.Column) error {
	n := int(a.n.Add(1))
	if a.before != nil {
		a.before(n)
	}
	err := a.next.Insert(ctx, table, token, cols)
	if err == nil && a.after != nil {
		a.after(n)
	}
	return err
}

func wrap(before, after func(n int)) sink.Option {
	return sink.WithStore(func(s writer.Store) writer.Store { return &around{next: s, before: before, after: after} })
}

// holdFirst giữ INSERT đầu tiên ở cửa: nó báo qua inserting rồi chờ release đóng.
func holdFirst() (opt sink.Option, inserting, release chan struct{}) {
	inserting, release = make(chan struct{}), make(chan struct{})
	return wrap(func(n int) {
		if n == 1 {
			close(inserting)
			<-release
		}
	}, nil), inserting, release
}

func waitFor(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(60 * time.Second):
		t.Fatalf("sau 60 s vẫn chưa: %s", what)
	}
}

// KT-03: lô 1 tốt, lô 2 có một dòng mà ClickHouse từ chối, lô 3 tốt. Offset commit ở
// cuối lô 3, đúng một bản DLQ có toạ độ, mọi dòng khác nằm trong events.
func TestSink_BadBatchBetweenGoodOnes_KT03(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 1)
	w.produce(0, 30, poisonAt(14))
	cfg := w.config()
	cfg.Limits.Rows = 10 // ba lô [0..9], [10..19], [20..29]
	r := w.start(cfg)
	w.drained(60 * time.Second)
	if err := r.stop(); err != nil {
		t.Errorf("Run = %v, muốn nil", err)
	}

	if at, meta := w.committed(0); at != 30 || meta != "" {
		t.Errorf("offset commit = %d, metadata %q; muốn 30 và rỗng", at, meta)
	}
	w.exactlyOnce(1)
	dead := w.deadLetters()
	if len(dead) != 1 {
		t.Fatalf("%d bản trong DLQ, muốn đúng 1", len(dead))
	}
	d := dead[0]
	if d.GetSourceTopic() != w.topic || d.GetSourcePartition() != 0 || d.GetSourceOffset() != 14 ||
		d.GetStage() != "sink" || d.GetError() != "clickhouse rejected row: VIOLATED_CONSTRAINT (469)" {
		t.Errorf("DeadLetter = %v, muốn toạ độ offset 14, stage sink, lý do 469", d)
	}
	var ev eventv1.NormalizedEvent
	if err := proto.Unmarshal(d.GetValue(), &ev); err != nil || ev.GetColumns().GetUserName() != poison {
		t.Errorf("DLQ không giữ nguyên bản gốc: %v, %v", &ev, err)
	}
	if got := metric(t, r.reg, "siem_dlq_records_total"); got != 1 {
		t.Errorf("siem_dlq_records_total = %v, muốn 1", got)
	}
	if got := metric(t, r.reg, "siem_sink_rows_total"); got != 29 {
		t.Errorf("siem_sink_rows_total = %v, muốn 29", got)
	}
}

func metric(t *testing.T, reg *prometheus.Registry, name string) float64 {
	t.Helper()
	fams, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	var sum float64
	for _, f := range fams {
		if f.GetName() == name {
			for _, m := range f.GetMetric() {
				sum += m.GetCounter().GetValue() + m.GetGauge().GetValue()
			}
			return sum
		}
	}
	t.Fatalf("không có metric %s", name)
	return 0
}

// Mỗi dòng chỉ ngược được về đúng một bản ghi trong Kafka: mã topic (của chính topic nguồn, theo
// metadata của broker), partition và offset. Thư lỗi mang cùng ba giá trị. produce mã hoá
// (partition, offset) vào event_id, nên mỗi dòng tự nói nó phải nằm ở đâu.
func TestSink_RowCarriesKafkaPosition(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 3)
	w.produce(0, 20, root)
	w.produce(1, 20, poisonAt(7)) // một dòng kho từ chối, để soi cả thư lỗi
	w.produce(2, 20, root)
	topics, err := w.adm.ListTopics(t.Context(), w.topic)
	if err != nil {
		t.Fatalf("ListTopics: %v", err)
	}
	topicID := uuid.UUID(topics[w.topic].ID)
	if topicID == (uuid.UUID{}) {
		t.Fatal("broker không trả mã topic")
	}

	r := w.start(w.config())
	w.drained(60 * time.Second)
	if err := r.stop(); err != nil {
		t.Errorf("Run = %v, muốn nil", err)
	}

	res, err := w.search.Query(t.Context(), "SELECT toString(topic_id), hex(event_id), partition, offset FROM events", nil)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	defer func() { _ = res.Close() }()
	rows := 0
	for res.Next() {
		var (
			id, event string
			partition uint16
			offset    uint64
		)
		if err := res.Scan(&id, &event, &partition, &offset); err != nil {
			t.Fatalf("Scan: %v", err)
		}
		rows++
		if want := fmt.Sprintf("%08X00000000%016X", partition, offset); id != topicID.String() || event != want {
			t.Errorf("dòng event_id %s nằm ở (%s, %d, %d); muốn topic %s và event_id %s", event, id, partition, offset, topicID, want)
		}
	}
	if err := res.Err(); err != nil || rows != 59 {
		t.Fatalf("đọc được %d dòng, %v; muốn 59", rows, err)
	}

	dead := w.deadLetters()
	if len(dead) != 1 || !bytes.Equal(dead[0].GetSourceTopicId(), topicID[:]) ||
		dead[0].GetSourcePartition() != 1 || dead[0].GetSourceOffset() != 7 {
		t.Errorf("DLQ = %v, muốn một thư ở (%s, 1, 7)", dead, topicID)
	}
}

// Topic bị xoá rồi tạo lại đếm offset lại từ 0: lô đầu của đời mới có cùng tên topic, partition và
// dải offset với lô đầu của đời cũ. Token khối ghi theo tên topic thì ClickHouse coi là gửi lại và
// bỏ im lặng; token theo mã topic thì nhận.
func TestSink_TopicRecreated_INV11(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 1)
	cfg := w.config()
	cfg.Limits.Rows = 100 // một lô đúng [0..99] ở cả hai đời, không tuỳ nhịp fetch
	for life := range 2 {
		if life == 1 {
			w.recreate()
		}
		w.produce(0, 100, root)
		r := w.start(cfg)
		w.drained(60 * time.Second)
		if err := r.stop(); err != nil {
			t.Fatalf("Run = %v, muốn nil", err)
		}
	}
	res, err := w.search.Query(t.Context(), "SELECT count(), uniqExact(topic_id) FROM events", nil)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	defer func() { _ = res.Close() }()
	var rows, topics uint64
	for res.Next() {
		if err := res.Scan(&rows, &topics); err != nil {
			t.Fatalf("Scan: %v", err)
		}
	}
	if err := res.Err(); err != nil || rows != 200 || topics != 2 {
		t.Errorf("kho có %d dòng của %d đời topic, %v; muốn 200 dòng của 2 đời", rows, topics, err)
	}
}

// Đọc bù (việc 2.1) phải ghi lại được một khối mà Keeper còn nhớ token nhưng bản sao đang thiếu dữ
// liệu. Cùng khối, cùng dải: token đường thường thì kho bỏ, token có số lần đọc bù 1 thì kho nhận.
func TestSink_RefillTokenAccepted(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 1)
	store, err := chquery.OpenInserter(chtest.Config(w.db, "siem_writer"))
	if err != nil {
		t.Fatalf("OpenInserter: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	at := row.Position{TopicID: [16]byte{0x18}}
	r, err := row.Decode(w.value(0, 0, "root"), at, testkit.InstallGate())
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	cols := row.Columns([]row.Row{r})
	steps := []struct {
		name   string
		refill uint32
		rows   uint64 // số dòng trong kho sau bước này
	}{
		{name: "ghi lần đầu", refill: 0, rows: 1},
		{name: "gửi lại như sau khi sập", refill: 0, rows: 1},
		{name: "đọc bù lần 1", refill: 1, rows: 2},
	}
	for _, s := range steps {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		err := store.Insert(ctx, row.Table, ids.BlockToken(at.TopicID, 0, 0, 0, 0, s.refill), cols)
		cancel()
		if err != nil {
			t.Fatalf("%s: Insert = %v", s.name, err)
		}
		if rows, _ := w.stored(); rows != s.rows {
			t.Errorf("%s: kho có %d dòng, muốn %d", s.name, rows, s.rows)
		}
	}
}

const crashEnv = "SINK_TEST_CRASH_AFTER"

// TestCrashHelper không phải test: nó là tiến trình con của TestSink_KilledAfterInsert, tự SIGKILL
// ngay sau lần INSERT thành công thứ n, trước mọi commit.
func TestCrashHelper(t *testing.T) {
	n, err := strconv.Atoi(os.Getenv(crashEnv))
	if err != nil {
		t.Skip("chỉ chạy như tiến trình con")
	}
	w := &world{t: t, db: os.Getenv("SINK_TEST_DB"), topic: os.Getenv("SINK_TEST_TOPIC"), dlq: os.Getenv("SINK_TEST_DLQ"), group: os.Getenv("SINK_TEST_GROUP")}
	var ok atomic.Int32
	w.start(w.config(), wrap(nil, func(int) {
		if int(ok.Add(1)) == n {
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
			select {} // không cho mã nào sau INSERT chạy trước khi nhân giết tiến trình
		}
	}))
	<-time.After(time.Minute)
	t.Fatal("tiến trình con không bị giết")
}

// killAfterInsert chạy một sink ở tiến trình con và để nó tự SIGKILL ngay sau lần INSERT thành công
// thứ n, trước commit; trả đầu ra của tiến trình con để in khi bài hỏng.
func (w *world) killAfterInsert(n int) []byte {
	w.t.Helper()
	ctx, cancel := context.WithTimeout(w.t.Context(), time.Minute)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCrashHelper$", "-test.v") //nolint:gosec // G204: chính binary test này
	child.Env = append(os.Environ(), crashEnv+"="+strconv.Itoa(n),
		"SINK_TEST_DB="+w.db, "SINK_TEST_TOPIC="+w.topic, "SINK_TEST_DLQ="+w.dlq, "SINK_TEST_GROUP="+w.group)
	out, err := child.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		w.t.Fatalf("tiến trình con kết thúc với %v, muốn SIGKILL:\n%s", err, out)
	}
	return out
}

// Sink đang tắt, còn khai báo dải [0..39] chưa commit, thì topic bị xoá rồi tạo lại và nhận log mới.
// Kafka xoá offset và khai báo cùng topic, nên sink sau đọc topic mới từ đầu và ghi đủ: 40 dòng của
// đời cũ đã vào kho, cộng 20 dòng của đời mới.
func TestSink_TopicRecreatedWhileStopped_INV11(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 1)
	w.produce(0, 40, root)
	out := w.killAfterInsert(1)
	if at, meta := w.committed(0); at != 0 || meta != "siem-sink-batch/1|0|39" {
		t.Fatalf("lúc chết offset commit = %d, metadata %q; muốn 0 và khai báo [0..39]\n%s", at, meta, out)
	}
	w.recreate()
	w.produce(0, 20, root)
	r := w.start(w.config())
	w.drained(90 * time.Second)
	if err := r.stop(); err != nil {
		t.Errorf("Run = %v, muốn nil", err)
	}
	if rows, _ := w.stored(); rows != 60 {
		t.Errorf("kho có %d dòng, muốn 40 của đời cũ + 20 của đời mới", rows)
	}
}

// Tiến trình bị SIGKILL sau INSERT, trước commit, rồi có thêm log trước khi
// sink sống lại. Lô ghi lại phải đúng dải cũ để ClickHouse bỏ trùng; gom lô mới từ offset cũ thì
// dải khác, token khác và 40 sự kiện nằm trong kho hai lần.
func TestSink_KilledAfterInsert(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		after  int // chết sau lần INSERT thành công thứ mấy
		user   func(int64) string
		stored uint64 // số dòng đã vào kho lúc chết
		bad    int
	}{
		{"cả lô đã ghi", 1, root, 40, 0},
		// Lô [0..39] bị từ chối, chia đôi: [0..19] ghi được rồi chết, nửa sau có dòng hỏng 25.
		{"giữa lúc chia đôi", 1, poisonAt(25), 20, 1},
		// Các lần ghi được: [0..19], [20..24], rồi [26] sau khi 25 đã vào DLQ.
		{"sau khi bản hỏng đã vào DLQ", 3, poisonAt(25), 26, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, 1)
			w.produce(0, 40, tt.user)

			out := w.killAfterInsert(tt.after)
			if rows, _ := w.stored(); rows != tt.stored {
				t.Fatalf("lúc chết kho có %d dòng, muốn %d: kịch bản không đúng thời điểm\n%s", rows, tt.stored, out)
			}
			if at, meta := w.committed(0); at != 0 || meta != "siem-sink-batch/1|0|39" {
				t.Fatalf("lúc chết offset commit = %d, metadata %q; muốn 0 và khai báo [0..39]", at, meta)
			}

			w.produce(0, 60, root) // log tới trong lúc sink chết
			r := w.start(w.config())
			w.drained(90 * time.Second)
			if err := r.stop(); err != nil {
				t.Errorf("Run = %v, muốn nil", err)
			}
			w.exactlyOnce(tt.bad)
			// DLQ là ít nhất một lần khi sập sau lúc ghi nó: bỏ trùng theo toạ độ thì đúng tt.bad.
			coords := map[int64]bool{}
			for _, d := range w.deadLetters() {
				coords[d.GetSourceOffset()] = true
			}
			if len(coords) != tt.bad || (tt.bad == 1 && !coords[25]) {
				t.Errorf("DLQ có các offset %v, muốn %d bản hỏng", coords, tt.bad)
			}
		})
	}
}

// Sink thứ hai vào nhóm rồi sink thứ nhất rời đi trong lúc log vẫn tới: partition đổi chủ hai lần,
// mỗi sự kiện vẫn nằm trong kho đúng một lần.
func TestSink_TwoInstancesRebalance(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 4)
	// Log tới đều 100 ms một đợt, để lô cắt ở nhiều chỗ khác nhau quanh lúc đổi chủ.
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	feedUntil := func(r *running, rows float64) {
		for deadline := time.Now().Add(60 * time.Second); metric(t, r.reg, "siem_sink_rows_total") < rows; <-tick.C {
			if time.Now().After(deadline) {
				t.Fatalf("sau 60 s sink chưa ghi được %v dòng", rows)
			}
			for p := range int32(4) {
				w.produce(p, 25, root)
			}
		}
	}
	first := w.start(w.config())
	feedUntil(first, 1000)
	second := w.start(w.config())
	feedUntil(second, 1000) // chỉ có dòng khi partition đã đổi chủ
	if err := first.stop(); err != nil {
		t.Errorf("Run của sink thứ nhất = %v, muốn nil", err)
	}
	feedUntil(second, 3000)
	w.drained(90 * time.Second)
	if err := second.stop(); err != nil {
		t.Errorf("Run của sink thứ hai = %v, muốn nil", err)
	}
	w.exactlyOnce(0)
}

// Bị nhóm loại trong lúc INSERT đang chạy (giữ quá rebalance timeout, hay mất heartbeat): commit bị từ chối, sink bỏ bộ đệm, vào
// nhóm lại và ghi lại đúng dải đã khai báo.
func TestSink_FencedWhileInserting(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 1)
	w.produce(0, 40, root)
	opt, inserting, release := holdFirst()
	r := w.start(w.config(), opt)
	waitFor(t, inserting, "INSERT bắt đầu")
	w.evict()
	w.produce(0, 60, root) // có log mới, nên lô gom lại sẽ khác nếu không có khai báo
	close(release)
	w.drained(90 * time.Second)
	if err := r.stop(); err != nil {
		t.Errorf("Run = %v, muốn nil: bị loại không phải lỗi dừng", err)
	}
	w.exactlyOnce(0)
}

// Nhóm từ chối một commit vì đang chia lại partition (REBALANCE_IN_PROGRESS), nhưng thành viên này
// vẫn giữ partition: client không tự quay lại offset đã commit. Sink phải đọc lại phần vừa bỏ, nếu
// không commit kế tiếp nhảy qua 40 sự kiện. Broker thật chỉ trả mã này trong khoảnh khắc giữa join và
// sync, nên lần từ chối được chen vào; mọi thứ khác là Kafka và ClickHouse thật.
func TestSink_CommitRefusedWhilePartitionKept(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		nth  int32 // commit thứ mấy bị từ chối
	}{
		{"lúc khai báo, trước INSERT", 1},
		{"lúc chốt, sau INSERT", 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, 1)
			w.produce(0, 40, root)
			var n atomic.Int32
			refused := make(chan struct{})
			more := make(chan struct{})
			r := w.start(w.config(), sink.WithCommit(func(next sink.CommitFunc) sink.CommitFunc {
				return func(ctx context.Context, ps []kafkax.Position) error {
					if n.Add(1) == tt.nth {
						close(refused)
						<-more
						return errors.Join(kafkax.ErrFenced, kerr.RebalanceInProgress)
					}
					return next(ctx, ps)
				}
			}))
			waitFor(t, refused, "commit thứ "+strconv.Itoa(int(tt.nth)))
			w.produce(0, 60, root)
			close(more)
			w.drained(60 * time.Second)
			if err := r.stop(); err != nil {
				t.Errorf("Run = %v, muốn nil", err)
			}
			w.exactlyOnce(0)
		})
	}
}

// evict xoá mọi thành viên khỏi nhóm từ bên ngoài, giống broker làm khi hết hạn.
func (w *world) evict() {
	described, err := w.adm.DescribeGroups(w.t.Context(), w.group)
	if err != nil {
		w.t.Errorf("DescribeGroups: %v", err)
		return
	}
	req := kmsg.NewPtrLeaveGroupRequest()
	req.Group = w.group
	for _, m := range described[w.group].Members {
		member := kmsg.NewLeaveGroupRequestMember()
		member.MemberID = m.MemberID
		req.Members = append(req.Members, member)
	}
	resp, err := req.RequestWith(w.t.Context(), w.cl)
	if err == nil {
		err = kerr.ErrorForCode(resp.ErrorCode)
	}
	if err != nil || len(req.Members) == 0 {
		w.t.Errorf("loại %d thành viên: %v", len(req.Members), err)
	}
}

// Kho mất trong lúc log vẫn tới: sink báo chưa sẵn sàng, không commit, lag tăng;
// kho sống lại thì ghi hết, không mất, không trùng.
func TestSink_StoreOutage(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 2)
	p := testkit.NewProxy(t, testkit.ClickHouseAddr()[0])
	cfg := w.config()
	cfg.ClickHouse.Addr = []string{p.Addr()}
	r := w.start(cfg)
	w.produce(0, 50, root)
	w.drained(60 * time.Second)

	p.Cut()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for range 20 { // log vẫn tới đều trong 2 s đầu của sự cố
		w.produce(0, 10, root)
		w.produce(1, 10, root)
		<-tick.C
	}
	w.eventually("readyz 200, clickhouse down", 20*time.Second, func() bool { return dependencyState(r, "clickhouse", "down") })
	if at, _ := w.committed(0); at != 50 {
		t.Errorf("offset commit = %d khi kho chết, muốn đứng ở 50", at)
	}
	if got := metric(t, r.reg, "siem_kafka_consumer_lag_records"); got != 400 {
		t.Errorf("siem_kafka_consumer_lag_records = %v khi kho chết, muốn 400", got)
	}

	p.Restore()
	w.drained(90 * time.Second)
	w.eventually("clickhouse up trở lại", 10*time.Second, func() bool { return dependencyState(r, "clickhouse", "up") })
	if err := r.stop(); err != nil {
		t.Errorf("Run = %v, muốn nil", err)
	}
	w.exactlyOnce(0)
}

// dependencyState báo /readyz của sink vẫn 200 và thân nói hệ dep đang ở trạng thái state ("up",
// "down"). Đòi 200 ở cả hai: kho chết không được làm sink thôi sẵn sàng (LLD 02 mục 3.12).
func dependencyState(r *running, dep, state string) bool {
	rec := httptest.NewRecorder()
	r.checker.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(r.t.Context(), http.MethodGet, "/readyz", nil))
	var body struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		r.t.Fatalf("thân /readyz %q: %v", rec.Body, err)
	}
	return rec.Code == http.StatusOK && body.Dependencies[dep] == state
}

// Tắt lúc INSERT đang chạy: INSERT chạy nốt, commit, rồi mới thoát. Tắt êm không được bỏ dở một lô
// mà kho đang ghi.
func TestSink_GracefulStop(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 1)
	opt, inserting, release := holdFirst()
	r := w.start(w.config(), opt)
	w.produce(0, 40, root)
	waitFor(t, inserting, "INSERT bắt đầu")
	r.cancel()
	// Giữ INSERT thêm 2 s: Run mà không chờ nó thì đã trả về trong khoảng này.
	select {
	case err := <-r.done:
		t.Fatalf("Run trả về %v trong lúc INSERT còn chạy", err)
	case <-time.After(2 * time.Second):
	}
	if at, meta := w.committed(0); at != 0 || meta != "siem-sink-batch/1|0|39" {
		t.Errorf("trong lúc INSERT chạy offset commit = %d, metadata %q; muốn 0 và khai báo [0..39]", at, meta)
	}
	close(release)
	if err := r.stop(); err != nil {
		t.Errorf("Run = %v, muốn nil", err)
	}
	if at, meta := w.committed(0); at != 40 || meta != "" {
		t.Errorf("sau khi tắt offset commit = %d, metadata %q; muốn 40 và rỗng", at, meta)
	}
	w.exactlyOnce(0)
}

// otherInstall là mã của một bản cài khác, ví dụ khi hai bản cài lỡ trỏ chung Kafka.
var otherInstall = uuid.MustParse("0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516")

// produceForeign ghi vào partition p một sự kiện của bản cài khác.
func (w *world) produceForeign(p int32) {
	w.t.Helper()
	w.produce(p, 1, root)
	recs := w.read(w.topic)
	ev := &eventv1.NormalizedEvent{}
	if err := proto.Unmarshal(recs[len(recs)-1].Value, ev); err != nil {
		w.t.Fatal(err)
	}
	// Offset đó đã có bản của mình nên ghi thêm một bản nữa mang mã lạ, event_id khác.
	ev.InstallId = otherInstall[:]
	ev.EventId[1] = 0xff
	v, err := proto.Marshal(ev)
	if err != nil {
		w.t.Fatal(err)
	}
	w.next[p]++
	if err := w.cl.ProduceSync(w.t.Context(), &kgo.Record{Topic: w.topic, Partition: p, Value: v}).FirstErr(); err != nil {
		w.t.Fatalf("produce: %v", err)
	}
}

// exited chờ Run tự kết thúc và trả lỗi của nó; stop sau đó vẫn chạy được.
func (r *running) exited() error {
	r.t.Helper()
	select {
	case err := <-r.done:
		r.done <- err
		return err
	case <-time.After(60 * time.Second):
		r.t.Fatal("Run không tự dừng sau 60 s")
		return nil
	}
}

// tally đếm số bản ghi được cho qua; vòng xử lý của sink gọi Inc từ goroutine khác với bài.
type tally struct{ n atomic.Int64 }

// Inc cộng một, thoả install.Counter.
func (c *tally) Inc() { c.n.Add(1) }

// Bản ghi của bản cài khác: sink dừng, không ghi dòng nào, không đẩy gì vào DLQ và không nhích
// offset, dù khởi động lại năm lần. Khai accept_ids rồi chạy lại thì kho đủ, không dòng trùng.
func TestSink_InstallMismatchStops_INV01(t *testing.T) {
	w := newWorld(t, 1)
	w.produce(0, 3, root)
	w.produceForeign(0)
	w.produce(0, 2, root)

	for i := range 5 {
		r := w.start(w.config())
		err := r.exited()
		var mismatch *install.MismatchError
		if !errors.As(err, &mismatch) || mismatch.Got != otherInstall {
			t.Fatalf("lần %d: Run = %v, muốn *MismatchError", i+1, err)
		}
		for _, want := range []string{otherInstall.String(), testkit.InstallID.String(), "offset 4"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("lỗi %q không nêu %s", err, want)
			}
		}
		if err := r.stop(); err == nil {
			t.Error("stop mất lỗi của Run")
		}
	}
	if rows, _ := w.stored(); rows != 0 {
		t.Errorf("kho có %d dòng, muốn 0: cả lô phải được kiểm trước khi ghi", rows)
	}
	if at, _ := w.committed(0); at > 0 {
		t.Errorf("offset đã commit = %d, muốn chưa nhích", at)
	}
	if n := w.end(w.dlq); n != 0 {
		t.Errorf("DLQ có %d bản, muốn 0", n)
	}

	cfg := w.config()
	accepted := &tally{}
	cfg.Gate = install.NewGate(testkit.InstallID, []uuid.UUID{otherInstall}, accepted)
	r := w.start(cfg)
	w.drained(30 * time.Second)
	if err := r.stop(); err != nil {
		t.Errorf("Run = %v, muốn nil", err)
	}
	w.exactlyOnce(0)
	if got := accepted.n.Load(); got < 1 {
		t.Errorf("accepted = %d, muốn đếm bản ghi được cho qua", got)
	}
}
