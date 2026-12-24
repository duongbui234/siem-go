//go:build integration

package kafkax_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// dialedProducer tạo producer của sản phẩm trên đường mạng giả d, đóng khi test xong, rồi ghi một bản
// làm ấm để client biết topic trước khi bài làm hỏng đường mạng.
func dialedProducer(t *testing.T, d *testkit.Dialer, topic string) *kafkax.Producer {
	t.Helper()
	p, err := kafkax.NewProducer(kafkax.Config{Brokers: testkit.KafkaBrokers(), Dial: d.Dial})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	if err := p.ProduceSync(t.Context(), &kgo.Record{Topic: topic, Value: []byte("warm")}); err != nil {
		t.Fatalf("ghi làm ấm: %v", err)
	}
	return p
}

// Kafka nghẽn thì Produce chặn người gọi ở trần 64 MiB, thay vì nhận tiếp vào bộ nhớ (INV-10).
// Kafka thông thì mọi bản đã nhận đều được ghi.
func TestProducer_BufferIsBounded_INV10(t *testing.T) {
	t.Parallel()
	const (
		size  = 900 << 10 // một bản ghi 900 KiB
		total = 90        // 90 bản là khoảng 79 MiB, quá trần
		fits  = 64 << 20 / size
	)
	topic := testkit.Topic(t, 1)
	d := testkit.NewDialer(t)
	p := dialedProducer(t, d, topic)
	d.Stall()

	var accepted, acked, failed atomic.Int64
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		for range total {
			p.Produce(context.WithoutCancel(t.Context()), &kgo.Record{Topic: topic, Value: make([]byte, size)},
				func(_ *kgo.Record, err error) {
					if err != nil {
						failed.Add(1)
						return
					}
					acked.Add(1)
				})
			accepted.Add(1)
		}
	}()

	select {
	case <-sent:
		t.Errorf("cả %d bản được nhận khi Kafka nghẽn, muốn Produce chặn ở khoảng %d bản", total, fits)
	case <-time.After(3 * time.Second):
		if n := accepted.Load(); n > fits {
			t.Errorf("%d bản nằm trong bộ đệm, muốn nhiều nhất %d (64 MiB)", n, fits)
		}
	}
	d.Restore()
	select {
	case <-sent:
	case <-time.After(60 * time.Second):
		t.Fatalf("Produce vẫn chặn sau khi Kafka thông, đã nhận %d/%d", accepted.Load(), total)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	if err := p.Flush(ctx); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if a, f := acked.Load(), failed.Load(); a != total || f != 0 {
		t.Errorf("đã ghi %d, hỏng %d; muốn %d và 0", a, f, total)
	}
}

// Người gọi thử lại bằng cách đưa lại đúng Record đã hỏng, với ctx mới. ctx của lần trước không
// được bám theo bản ghi: nếu bám, mọi lần thử lại đều hỏng ngay và partition kẹt mãi.
func TestProducer_ResendSameRecord(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	p := dialedProducer(t, testkit.NewDialer(t), topic)
	rec := &kgo.Record{Topic: topic, Value: []byte("x")}

	dead, cancel := context.WithCancel(t.Context())
	cancel()
	if err := p.ProduceSync(dead, rec); err == nil {
		t.Fatal("ProduceSync với ctx đã huỷ = nil, muốn lỗi")
	}
	ctx, done := context.WithTimeout(t.Context(), 30*time.Second)
	defer done()
	if err := p.ProduceSync(ctx, rec); err != nil {
		t.Fatalf("gửi lại đúng bản ghi đó với ctx mới: %v", err)
	}
}

// TryProduce không đứng chờ chỗ: bộ đệm đầy thì done nhận ErrBufferFull dù Kafka đang treo. Cửa HTTP gửi bằng
// hàm này, vì một handler đứng chờ producer thì giữ kết nối quá hạn trả lời mà không ai cắt được.
func TestProducer_TryProduceNeverBlocks(t *testing.T) {
	t.Parallel()
	const size = 900 << 10
	topic := testkit.Topic(t, 1)
	d := testkit.NewDialer(t)
	p, err := kafkax.NewProducer(kafkax.Config{Brokers: testkit.KafkaBrokers(), Dial: d.Dial},
		kafkax.BufferLimit(4<<20, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	if err := p.ProduceSync(t.Context(), &kgo.Record{Topic: topic, Value: []byte("warm")}); err != nil {
		t.Fatalf("ghi làm ấm: %v", err)
	}
	d.Stall()

	const total = 8 // 8 × 900 KiB là khoảng 7 MiB, quá trần 4 MiB
	results := make(chan error, total)
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		for range total {
			p.TryProduce(&kgo.Record{Topic: topic, Value: make([]byte, size)},
				func(_ *kgo.Record, err error) { results <- err })
		}
	}()
	select {
	case <-returned:
	case <-time.After(3 * time.Second):
		t.Fatal("TryProduce đứng chờ khi bộ đệm đầy")
	}
	// 4 bản vừa trần, 4 bản còn lại bị từ chối ngay; 4 bản đầu chưa có kết quả vì Kafka đang treo.
	for i := range 4 {
		select {
		case err := <-results:
			if !errors.Is(err, kafkax.ErrBufferFull) {
				t.Errorf("kết quả %d = %v, muốn ErrBufferFull", i, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("mới có %d bản bị từ chối, muốn 4", i)
		}
	}
	d.Restore()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	if err := p.Flush(ctx); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	for i := range 4 {
		if err := <-results; err != nil {
			t.Errorf("bản đã vào bộ đệm %d: %v", i, err)
		}
	}
}
