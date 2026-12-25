//go:build integration

package normalize_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// syncLog là bộ đệm log ghi từ goroutine của normalizer và đọc từ bài.
type syncLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

// Write thoả io.Writer.
func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

// has báo log đã có sub chưa.
func (l *syncLog) has(sub string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Contains(l.buf.String(), sub)
}

// TestQueue_WaitingDoesNotBlockRebalance: events.norm gần đầy thì normalizer thôi đọc. Trong lúc nó chờ, một
// bản thứ hai vào nhóm phải được chia partition ngay: vừa chờ vừa giữ rebalance thì cả nhóm đứng theo, có
// khi nhiều giờ, và cuối cùng chính nó bị loại khỏi nhóm.
func TestQueue_WaitingDoesNotBlockRebalance(t *testing.T) {
	t.Parallel()
	logs := &syncLog{}
	r := startRigLogged(t, 2, 1, slog.New(slog.NewTextHandler(logs, nil)))
	retention, segment := "4000000", "1048576"
	for _, c := range []kadm.AlterConfig{{Name: "retention.bytes", Value: &retention}, {Name: "segment.bytes", Value: &segment}} {
		if _, err := testkit.Admin(t).AlterTopicConfigs(t.Context(), []kadm.AlterConfig{c}, r.out); err != nil {
			t.Fatalf("đặt %s: %v", c.Name, err)
		}
	}
	// Một bản ghi đi hết đường trước: normalizer đã vào nhóm và đã qua ít nhất một lần Poll.
	first, _ := logLine(t, 1, "Failed password for root from 10.0.0.1 port 22 ssh2")
	r.put(t, 0, first)
	r.waitCommitted(t, 0, 1)

	// Người khác làm đầy events.norm: 4 MB ngẫu nhiên ở mỗi partition mà chưa ai đọc.
	cl := testkit.Producer(t, kgo.RecordPartitioner(kgo.ManualPartitioner()))
	for i := range 16 {
		v := make([]byte, 500_000)
		_, _ = rand.Read(v)                                                                                                          // crypto/rand.Read không bao giờ trả lỗi
		if err := cl.ProduceSync(t.Context(), &kgo.Record{Topic: r.out, Partition: int32(i % 2), Value: v}).FirstErr(); err != nil { //nolint:gosec // G115: 0 hay 1
			t.Fatalf("làm đầy events.norm: %v", err)
		}
	}
	// Nó đang nằm trong Poll, nên lô kế tiếp vẫn được xử lý; sau lô đó, hay sau lần đo kế, nó dừng. Đẩy từng
	// bản ghi cho tới khi thấy nó dừng.
	sent := int64(1)
	for deadline := time.Now().Add(30 * time.Second); !logs.has("stopped reading ingest.raw"); time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			t.Fatal("events.norm đầy mà normalizer không dừng")
		}
		v, _ := logLine(t, uint64(100+sent), "Failed password for root from 10.0.0.1 port 22 ssh2") //nolint:gosec // G115: nhỏ, không âm
		r.put(t, 0, v)
		sent++
	}
	held := written(t, r.out)
	for i := range int32(2) {
		v, _ := logLine(t, uint64(200+i), "Failed password for root from 10.0.0.1 port 22 ssh2") //nolint:gosec // G115: 0 hay 1
		r.put(t, i, v)
	}

	second, err := kafkax.NewConsumer(kafkax.Config{Brokers: testkit.KafkaBrokers()}, r.group, r.in)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close(context.WithoutCancel(t.Context()))
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	start := time.Now()
	recs, err := second.Poll(ctx)
	if err != nil || len(recs) == 0 {
		t.Fatalf("bản thứ hai chờ %s mà không được chia partition nào: %d bản ghi, %v", time.Since(start).Round(time.Second), len(recs), err)
	}
	second.AllowRebalance()
	if now := written(t, r.out); now != held {
		t.Errorf("đang chờ mà events.norm vẫn có thêm %d bản ghi", now-held)
	}
}
