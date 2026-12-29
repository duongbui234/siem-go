//go:build integration

package normalize_test

import (
	"context"
	"encoding/hex"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"

	dlqv1 "github.com/duongbui234/siem-go/gen/siem/dlq/v1"
	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Một lô đi qua normalizer: partition được giữ, bản hỏng và bản quá to vào topic lỗi mà không kéo
// theo bản khác (LLD 02 mục 3.8). Seam như service_integration_test.go.

// rig là một normalizer đang chạy trên bộ topic riêng.
type rig struct {
	in, out, dlq, group string
}

// put ghi giá trị vào đúng partition của ingest.raw và trả toạ độ đã ghi, theo thứ tự đưa vào.
func (r rig) put(t *testing.T, partition int32, values ...[]byte) []*kgo.Record {
	t.Helper()
	// Client trần để tự chọn partition và để ghi được bản ghi sát trần 1 MiB.
	cl := testkit.Producer(t, kgo.RecordPartitioner(kgo.ManualPartitioner()), kgo.ProducerBatchMaxBytes(kafkax.MaxRecordBytes))
	recs := make([]*kgo.Record, len(values))
	for i, v := range values {
		recs[i] = &kgo.Record{Topic: r.in, Partition: partition, Value: v}
		if err := cl.ProduceSync(t.Context(), recs[i]).FirstErr(); err != nil {
			t.Fatalf("ghi ingest.raw: %v", err)
		}
	}
	return recs
}

// startRig tạo ingest.raw và events.norm cùng partitions partition, topic lỗi dlqPartitions, rồi
// chạy normalizer trên chúng tới khi test xong.
func startRig(t *testing.T, partitions, dlqPartitions int32) rig {
	t.Helper()
	return startRigLogged(t, partitions, dlqPartitions, slog.New(slog.DiscardHandler))
}

// startRigLogged như startRig, và đưa log của normalizer cho bài đọc.
func startRigLogged(t *testing.T, partitions, dlqPartitions int32, log *slog.Logger) rig {
	t.Helper()
	r := rig{
		in: testkit.Topic(t, partitions), out: testkit.Topic(t, partitions), dlq: testkit.Topic(t, dlqPartitions),
		group: testkit.Name(t, "normalizer"),
	}
	svc, err := normalize.New(normalize.Config{
		Kafka:   kafkax.Config{Brokers: testkit.KafkaBrokers()},
		Gate:    testkit.InstallGate(),
		Table:   newFakeTable(t),
		Parsers: newFakeParsers(),
		Fill:    queueFill(t, r.out),
		Group:   r.group, InputTopic: r.in, OutputTopic: r.out, DLQTopic: r.dlq,
	}, log, nil)
	if err != nil {
		t.Fatalf("normalize.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- svc.Run(ctx, health.NewChecker(nil).Probe("normalizer")) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run khi tắt = %v", err)
		}
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer closeCancel()
		_ = svc.Close(closeCtx)
	})
	return r
}

// waitCommitted chờ offset đã commit của partition đạt want, tối đa 30 s.
func (r rig) waitCommitted(t *testing.T, partition int32, want int64) {
	t.Helper()
	adm := testkit.Admin(t)
	var got int64
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		o, _ := testkit.FetchOffsets(t, adm, r.group).Lookup(r.in, partition)
		if got = o.At; got == want {
			return
		}
	}
	t.Fatalf("offset đã commit của partition %d = %d, muốn %d", partition, got, want)
}

// written trả số bản ghi đã từng ghi vào topic.
func written(t *testing.T, topic string) int64 {
	t.Helper()
	ends, err := testkit.Admin(t).ListEndOffsets(t.Context(), topic)
	if err == nil {
		err = ends.Error()
	}
	if err != nil {
		t.Fatalf("đọc offset cuối của %s: %v", topic, err)
	}
	var n int64
	for _, o := range ends[topic] {
		n += o.Offset
	}
	return n
}

// logLine trả envelope đã mã hoá của một dòng sshd thứ i từ web01, cùng event_id dạng hex.
func logLine(t *testing.T, i uint64, payload string) (value []byte, id string) {
	t.Helper()
	env := envelope(t, "web01", i, []byte(payload))
	b, err := proto.Marshal(env)
	if err != nil {
		t.Fatalf("proto.Marshal: %v", err)
	}
	return b, hex.EncodeToString(env.GetEventId())
}

// decodeEvent giải mã một bản ghi events.norm, trả event_id dạng hex.
func decodeEvent(t *testing.T, r *kgo.Record) string {
	t.Helper()
	var ev eventv1.NormalizedEvent
	if err := proto.Unmarshal(r.Value, &ev); err != nil {
		t.Fatalf("events.norm không phải NormalizedEvent: %v", err)
	}
	return hex.EncodeToString(ev.GetEventId())
}

// decodeDead giải mã một thư lỗi.
func decodeDead(t *testing.T, r *kgo.Record) *dlqv1.DeadLetter {
	t.Helper()
	var d dlqv1.DeadLetter
	if err := proto.Unmarshal(r.Value, &d); err != nil {
		t.Fatalf("topic lỗi không phải DeadLetter: %v", err)
	}
	return &d
}

const shortLine = "<86>Nov 25 09:15:12 web01 sshd[2211]: Accepted publickey for deploy from 10.0.1.5 port 51514 ssh2"

// Sự kiện vào đúng số partition của bản ghi vào. Nhờ vậy events.norm chia tải như ingest.raw, và
// một khối của event-sink chỉ gồm bản ghi của một nguồn partition.
func TestNormalizer_KeepsPartition(t *testing.T) {
	t.Parallel()
	const partitions = 12
	r := startRig(t, partitions, 3)
	want := map[string]int32{}
	for p := range int32(partitions) {
		first, firstID := logLine(t, uint64(2*p), shortLine)
		second, secondID := logLine(t, uint64(2*p+1), shortLine)
		want[firstID], want[secondID] = p, p
		r.put(t, p, first, second)
	}
	got := map[string]int32{}
	for _, rec := range readN(t, testkit.Name(t, "reader"), r.out, 2*partitions) {
		got[decodeEvent(t, rec)] = rec.Partition
	}
	for id, p := range want {
		if got[id] != p {
			t.Errorf("sự kiện %s ở partition %d, muốn %d", id, got[id], p)
		}
	}
}

// Bản ghi hỏng ở partition 11: topic lỗi chỉ có 3 partition, nên thư lỗi không được mang số 11 theo.
// Nó vẫn vào topic lỗi, hai bản lành đi đúng partition 11, và offset đi qua cả ba.
func TestNormalizer_BadRecordFromLastPartition(t *testing.T) {
	t.Parallel()
	r := startRig(t, 12, 3)
	good1, _ := logLine(t, 1, shortLine)
	good2, _ := logLine(t, 3, shortLine)
	r.put(t, 11, good1, []byte{0xff, 0xff}, good2)

	for _, rec := range readN(t, testkit.Name(t, "reader"), r.out, 2) {
		if rec.Partition != 11 {
			t.Errorf("sự kiện ở partition %d, muốn 11", rec.Partition)
		}
	}
	d := decodeDead(t, readN(t, testkit.Name(t, "reader"), r.dlq, 1)[0])
	if d.GetSourcePartition() != 11 || d.GetSourceOffset() != 1 {
		t.Errorf("thư lỗi chỉ partition %d offset %d, muốn 11 và 1", d.GetSourcePartition(), d.GetSourceOffset())
	}
	r.waitCommitted(t, 11, 3)
}

// Một dòng log chuẩn hoá xong thì quá 1 MiB: vào topic lỗi chỉ với lý do và vị trí, không nội dung
// (topic lỗi cùng trần, T-17), hai bản cùng lô vẫn tới events.norm đúng một lần, và partition đi tiếp.
func TestNormalizer_RecordTooLarge(t *testing.T) {
	t.Parallel()
	r := startRig(t, 1, 1)
	good1, id1 := logLine(t, 1, shortLine)
	huge, _ := logLine(t, 2, "<86>Nov 25 09:15:12 web01 sshd[2211]: "+strings.Repeat("A", kafkax.MaxRecordBytes-500))
	good2, id2 := logLine(t, 3, shortLine)
	r.put(t, 0, good1, huge, good2)

	d := decodeDead(t, readN(t, testkit.Name(t, "reader"), r.dlq, 1)[0])
	if d.GetError() != "too_large" || d.GetStage() != normalize.StageNormalize || d.GetSourceTopic() != r.in || d.GetSourceOffset() != 1 {
		t.Errorf("thư lỗi: lý do %q, giai đoạn %q, topic %q, offset %d; muốn too_large, normalize, %q, 1",
			d.GetError(), d.GetStage(), d.GetSourceTopic(), d.GetSourceOffset(), r.in)
	}
	if len(d.GetValue()) != 0 || len(d.GetKey()) != 0 {
		t.Errorf("thư lỗi mang %d byte giá trị, %d byte khoá; muốn không có nội dung", len(d.GetValue()), len(d.GetKey()))
	}
	r.waitCommitted(t, 0, 3)
	events := readN(t, testkit.Name(t, "reader"), r.out, 2)
	if got := [2]string{decodeEvent(t, events[0]), decodeEvent(t, events[1])}; got != [2]string{id1, id2} {
		t.Errorf("events.norm có %v, muốn %v", got, [2]string{id1, id2})
	}
	if n := written(t, r.out); n != 2 {
		t.Errorf("events.norm có %d bản ghi, muốn 2: bản đã bền không được gửi lại", n)
	}
}

// TestNormalizer_OversizedEventKeepsPartitionGoing_INV04: một dòng làm sự kiện phình quá trần Kafka đi
// thẳng vào events.norm cùng hai dòng quanh nó, đúng thứ tự; topic lỗi không nhận gì và offset của cả
// lô được commit, tức partition không đứng lại ở nó.
func TestNormalizer_OversizedEventKeepsPartitionGoing_INV04(t *testing.T) {
	t.Parallel()
	r := startRig(t, 1, 1)
	good1, id1 := logLine(t, 1, shortLine)
	huge, id2 := logLine(t, 2, "<86>Nov 25 09:15:12 web01 sshd[2211]: Failed password for "+
		strings.Repeat("\x01", 255<<10)+" from 45.9.1.2 port 4022 ssh2")
	good3, id3 := logLine(t, 3, shortLine)
	r.put(t, 0, good1, huge, good3)

	events := readN(t, testkit.Name(t, "reader"), r.out, 3)
	got := [3]string{decodeEvent(t, events[0]), decodeEvent(t, events[1]), decodeEvent(t, events[2])}
	if got != [3]string{id1, id2, id3} {
		t.Errorf("events.norm có %v, muốn %v", got, [3]string{id1, id2, id3})
	}
	r.waitCommitted(t, 0, 3)
	if n := written(t, r.dlq); n != 0 {
		t.Errorf("topic lỗi có %d bản ghi, muốn 0", n)
	}
}
