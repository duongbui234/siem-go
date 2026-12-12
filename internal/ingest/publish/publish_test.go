package publish_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/types/known/timestamppb"

	ingestv1 "github.com/duongbui234/mini-siem/gen/siem/ingest/v1"
	"github.com/duongbui234/mini-siem/internal/ingest/publish"
)

// fakeKafka giữ các bản ghi đã gửi, chưa xác nhận tới khi test gọi ack hoặc fail.
type fakeKafka struct {
	mu      sync.Mutex
	pending []func(*kgo.Record, error)
	keys    []string
}

func (f *fakeKafka) Produce(_ context.Context, rec *kgo.Record, done func(*kgo.Record, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pending = append(f.pending, func(r *kgo.Record, err error) { done(r, err) })
	f.keys = append(f.keys, string(rec.Key))
}

// finish trả kết quả err cho bản ghi đang chờ cũ nhất.
func (f *fakeKafka) finish(t *testing.T, err error) {
	t.Helper()
	f.mu.Lock()
	if len(f.pending) == 0 {
		f.mu.Unlock()
		t.Fatal("không có bản ghi nào đang chờ")
	}
	done := f.pending[0]
	f.pending = f.pending[1:]
	f.mu.Unlock()
	done(nil, err)
}

var hour = time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)

func rec(tenant string, payload int) *ingestv1.RawRecord {
	return &ingestv1.RawRecord{
		TenantId:   tenant,
		SourceId:   "web01",
		Channel:    ingestv1.Channel_CHANNEL_SYSLOG_TLS,
		ReceivedAt: timestamppb.New(hour.Add(17 * time.Minute)),
		Payload:    make([]byte, payload),
	}
}

func newPublisher(t *testing.T, k *fakeKafka, limit int64) *publish.Publisher {
	t.Helper()
	p, err := publish.New(k, "ingest.raw", limit, prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("publish.New: %v", err)
	}
	return p
}

// Bộ đếm chỉ tăng sau khi Kafka xác nhận; bản ghi thất bại không được đếm (F-04).
func TestPublish_CountsOnlyAcked_F04(t *testing.T) {
	t.Parallel()
	k := &fakeKafka{}
	p := newPublisher(t, k, 1<<20)
	ctx := context.Background()
	var results []error
	for range 3 {
		if err := p.Publish(ctx, rec("acme", 100), func(err error) { results = append(results, err) }); err != nil {
			t.Fatalf("Publish: %v", err)
		}
	}
	if got := p.Counter().Snapshot(); len(got) != 0 {
		t.Fatalf("trước xác nhận Snapshot = %v, muốn rỗng", got)
	}
	boom := errors.New("message too large")
	k.finish(t, nil)
	k.finish(t, boom)
	k.finish(t, nil)

	want := map[publish.HourKey]uint64{{Tenant: "acme", Hour: hour}: 2}
	if diff := cmp.Diff(want, p.Counter().Snapshot()); diff != "" {
		t.Errorf("Snapshot (-muốn +nhận):\n%s", diff)
	}
	if diff := cmp.Diff([]error{nil, boom, nil}, results, cmp.Comparer(errors.Is)); diff != "" {
		t.Errorf("done (-muốn +nhận):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"acme|web01", "acme|web01", "acme|web01"}, k.keys); diff != "" {
		t.Errorf("khoá Kafka (-muốn +nhận):\n%s", diff)
	}
}

// Hàng đợi đầy thì Publish trả ErrBackpressure, không đệm thêm; hàng đợi tách theo tenant.
func TestPublish_BackpressurePerTenant(t *testing.T) {
	t.Parallel()
	k := &fakeKafka{}
	p := newPublisher(t, k, 300)
	ctx := context.Background()
	if err := p.Publish(ctx, rec("acme", 200), nil); err != nil {
		t.Fatalf("Publish 1: %v", err)
	}
	if err := p.Publish(ctx, rec("acme", 200), nil); !errors.Is(err, publish.ErrBackpressure) {
		t.Fatalf("Publish khi đầy lỗi = %v, muốn ErrBackpressure", err)
	}
	if err := p.Publish(ctx, rec("globex", 200), nil); err != nil {
		t.Errorf("Publish của tenant khác khi acme đầy: %v", err)
	}
	k.finish(t, nil) // giải phóng bản của acme
	if err := p.Publish(ctx, rec("acme", 200), nil); err != nil {
		t.Errorf("Publish sau khi có chỗ: %v", err)
	}
}

// Bản ghi lớn hơn cả giới hạn vẫn vào được khi hàng đợi rỗng, nếu không kết nối treo mãi.
func TestPublish_OversizeWhenEmpty(t *testing.T) {
	t.Parallel()
	p := newPublisher(t, &fakeKafka{}, 10)
	if err := p.Publish(context.Background(), rec("acme", 100), nil); err != nil {
		t.Errorf("Publish bản ghi lớn khi rỗng: %v", err)
	}
}

// PublishWait chặn khi đầy (kết nối ngừng đọc socket) và đi tiếp ngay khi Kafka xác nhận.
func TestPublishWait_BlocksUntilAck(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		k := &fakeKafka{}
		p := newPublisher(t, k, 300)
		ctx := context.Background()
		if err := p.PublishWait(ctx, rec("acme", 200), nil); err != nil {
			t.Fatalf("PublishWait 1: %v", err)
		}
		returned := make(chan error)
		go func() { returned <- p.PublishWait(ctx, rec("acme", 200), nil) }()
		synctest.Wait()
		select {
		case err := <-returned:
			t.Fatalf("PublishWait trả về (%v) khi hàng đợi còn đầy", err)
		default:
		}
		k.finish(t, nil)
		if err := <-returned; err != nil {
			t.Errorf("PublishWait sau xác nhận: %v", err)
		}
	})
}

func TestPublishWait_ContextCancelled(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		k := &fakeKafka{}
		p := newPublisher(t, k, 300)
		if err := p.PublishWait(context.Background(), rec("acme", 200), nil); err != nil {
			t.Fatalf("PublishWait 1: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := p.PublishWait(ctx, rec("acme", 200), nil); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("PublishWait khi ctx hết hạn lỗi = %v, muốn DeadlineExceeded", err)
		}
	})
}

// Stalled: có bản ghi chờ mà Kafka im lặng quá ngưỡng; thời gian rảnh không tính (06-4 mục 6).
func TestStalled(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		k := &fakeKafka{}
		p := newPublisher(t, k, 1<<20)
		time.Sleep(time.Minute) // rảnh một phút: không phải treo
		if p.Stalled(time.Now(), 30*time.Second) {
			t.Fatal("Stalled = true khi không có bản ghi nào chờ")
		}
		if err := p.Publish(context.Background(), rec("acme", 10), nil); err != nil {
			t.Fatalf("Publish: %v", err)
		}
		time.Sleep(20 * time.Second)
		if p.Stalled(time.Now(), 30*time.Second) {
			t.Error("Stalled = true sau 20 s, muốn false")
		}
		time.Sleep(11 * time.Second)
		if !p.Stalled(time.Now(), 30*time.Second) {
			t.Error("Stalled = false sau 31 s chờ, muốn true")
		}
		k.finish(t, nil)
		if p.Stalled(time.Now(), 30*time.Second) {
			t.Error("Stalled = true sau khi Kafka xác nhận, muốn false")
		}
	})
}
