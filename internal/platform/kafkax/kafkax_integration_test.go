//go:build integration

package kafkax_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/duongbui234/mini-siem/internal/platform/kafkax"
	"github.com/duongbui234/mini-siem/internal/platform/testkit"
)

// Seam: kafkax trên Kafka thật của lab (LLD 06-12 mục 8.1).

func records(topic string, n int) []*kgo.Record {
	recs := make([]*kgo.Record, n)
	for i := range n {
		recs[i] = &kgo.Record{Topic: topic, Key: []byte("acme|web01"), Value: fmt.Appendf(nil, "rec-%d", i)}
	}
	return recs
}

func values(recs []*kgo.Record) []string {
	out := make([]string, len(recs))
	for i, r := range recs {
		out[i] = string(r.Value)
	}
	return out
}

// pollN đọc tới khi đủ n bản ghi hoặc hết hạn.
func pollN(t *testing.T, c *kafkax.Consumer, n int) []*kgo.Record {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var got []*kgo.Record
	for len(got) < n {
		recs, err := c.Poll(ctx)
		if err != nil {
			t.Fatalf("Poll sau %d/%d bản ghi: %v", len(got), n, err)
		}
		got = append(got, recs...)
	}
	return got
}

func newConsumer(t *testing.T, group, topic string) *kafkax.Consumer {
	t.Helper()
	c, err := kafkax.NewConsumer(kafkax.Config{Brokers: testkit.KafkaBrokers(), ClientID: "kafkax-test"}, group, topic)
	if err != nil {
		t.Fatalf("NewConsumer: %v", err)
	}
	return c
}

// ProduceSync chỉ trả nil khi mọi bản ghi đã được xác nhận, nên consumer đọc thấy đủ, đúng thứ tự.
func TestProduceSyncThenConsume(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	p, err := kafkax.NewProducer(kafkax.Config{Brokers: testkit.KafkaBrokers(), ClientID: "kafkax-test"})
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	defer p.Close()
	if err := p.ProduceSync(t.Context(), records(topic, 3)...); err != nil {
		t.Fatalf("ProduceSync: %v", err)
	}

	c := newConsumer(t, testkit.Name(t, "group"), topic)
	defer c.Close(context.Background())
	got := values(pollN(t, c, 3))
	if diff := cmp.Diff([]string{"rec-0", "rec-1", "rec-2"}, got); diff != "" {
		t.Errorf("bản ghi đọc được (-muốn +nhận):\n%s", diff)
	}
}

// Consumer không tự commit: sau khi khởi động lại, nhóm đọc tiếp ngay sau bản ghi cuối đã
// Commit, không đọc lại bản đã commit và không bỏ qua bản chưa commit (F-04).
func TestConsumerResumesAfterCommittedOffset(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	group := testkit.Name(t, "group")
	p, err := kafkax.NewProducer(kafkax.Config{Brokers: testkit.KafkaBrokers()})
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	defer p.Close()
	if err := p.ProduceSync(t.Context(), records(topic, 4)...); err != nil {
		t.Fatalf("ProduceSync: %v", err)
	}

	first := newConsumer(t, group, topic)
	got := pollN(t, first, 4)
	if err := first.Commit(t.Context(), got[1]); err != nil { // đã xử lý xong rec-0, rec-1
		t.Fatalf("Commit: %v", err)
	}
	first.Close(t.Context())

	second := newConsumer(t, group, topic)
	defer second.Close(context.Background())
	if diff := cmp.Diff([]string{"rec-2", "rec-3"}, values(pollN(t, second, 2))); diff != "" {
		t.Errorf("sau khi khởi động lại (-muốn +nhận):\n%s", diff)
	}
}

// Broker không tới được: ProduceSync trả lỗi khi ctx hết hạn, không treo.
func TestProduceSyncUnreachableReturnsError(t *testing.T) {
	t.Parallel()
	p, err := kafkax.NewProducer(kafkax.Config{Brokers: []string{"127.0.0.1:1"}})
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	defer p.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := p.ProduceSync(ctx, records("nowhere", 1)...); err == nil {
		t.Errorf("ProduceSync tới broker không tồn tại = nil, muốn lỗi")
	}
}

// Close sau một Poll chưa Commit (rebalance đang bị chặn) trả về trong hạn của ctx, không treo:
// tắt êm của target phụ thuộc vào điều này (LLD 06-12 mục 2.2).
func TestCloseAfterUncommittedPollIsBounded(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	p, err := kafkax.NewProducer(kafkax.Config{Brokers: testkit.KafkaBrokers()})
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	defer p.Close()
	if err := p.ProduceSync(t.Context(), records(topic, 1)...); err != nil {
		t.Fatalf("ProduceSync: %v", err)
	}
	c := newConsumer(t, testkit.Name(t, "group"), topic)
	pollN(t, c, 1)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start := time.Now()
	c.Close(ctx)
	if elapsed := time.Since(start); elapsed > 6*time.Second {
		t.Errorf("Close mất %v, muốn trong hạn 5s của ctx", elapsed)
	}
}

func TestNewWithoutBrokers(t *testing.T) {
	t.Parallel()
	if _, err := kafkax.NewProducer(kafkax.Config{}); !errors.Is(err, kafkax.ErrNoBrokers) {
		t.Errorf("NewProducer(không broker) = %v, muốn ErrNoBrokers", err)
	}
	if _, err := kafkax.NewConsumer(kafkax.Config{}, "g", "t"); !errors.Is(err, kafkax.ErrNoBrokers) {
		t.Errorf("NewConsumer(không broker) = %v, muốn ErrNoBrokers", err)
	}
}
