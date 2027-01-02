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
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ingest/publish"
)

// fakeKafka đứng thay producer: giữ các bản ghi đã gửi ở trạng thái "chưa xác nhận" tới khi bài
// thử gọi finish, để bài tự quyết lúc nào hàng đợi được trả chỗ. Dùng chung giữa các goroutine
// được, vì PublishWait của bài chạy ở goroutine khác.
type fakeKafka struct {
	mu      sync.Mutex
	pending []pending
	// full khác nil thì TryProduce từ chối ngay mọi bản ghi với lỗi này, như khi bộ đệm đầy.
	full error
}

// pending là một bản ghi đã Produce mà chưa có kết quả.
type pending struct {
	rec  *kgo.Record
	done func(*kgo.Record, error)
}

// Produce thoả publish.Sender: chỉ ghi lại bản ghi và callback, không gọi gì.
func (f *fakeKafka) Produce(_ context.Context, rec *kgo.Record, done func(*kgo.Record, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pending = append(f.pending, pending{rec: rec, done: done})
}

// TryProduce thoả publish.Sender: như Produce, hoặc gọi done với f.full ngay khi bài đã đặt nó.
func (f *fakeKafka) TryProduce(rec *kgo.Record, done func(*kgo.Record, error)) {
	f.mu.Lock()
	full := f.full
	f.mu.Unlock()
	if full != nil {
		done(rec, full)
		return
	}
	f.Produce(context.Background(), rec, done)
}

// finish trả kết quả err cho bản ghi đang chờ cũ nhất của nguồn source, như Kafka xác nhận (nil)
// hay từ chối. Callback chạy ngoài khoá của fakeKafka vì nó có thể Produce tiếp.
func (f *fakeKafka) finish(t *testing.T, source string, err error) {
	t.Helper()
	f.mu.Lock()
	for i, p := range f.pending {
		if sourceOf(t, p.rec) != source {
			continue
		}
		f.pending = append(f.pending[:i], f.pending[i+1:]...)
		f.mu.Unlock()
		p.done(p.rec, err)
		return
	}
	f.mu.Unlock()
	t.Fatalf("không có bản ghi nào của %s đang chờ", source)
}

// sent trả bản sao danh sách bản ghi đang chờ.
func (f *fakeKafka) sent() []*kgo.Record {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*kgo.Record
	for _, p := range f.pending {
		out = append(out, p.rec)
	}
	return out
}

// sourceOf đọc source_id của một bản ghi đã gửi: bản ghi không còn khoá Kafka nên phải giải mã.
func sourceOf(t *testing.T, r *kgo.Record) string {
	t.Helper()
	var rec ingestv1.RawRecord
	if err := proto.Unmarshal(r.Value, &rec); err != nil {
		t.Fatalf("giải mã bản ghi đã gửi: %v", err)
	}
	return rec.GetSourceId()
}

var hour = time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)

// rec dựng bản ghi của nguồn source với payload byte.
func rec(source string, payload int) *ingestv1.RawRecord {
	return &ingestv1.RawRecord{
		SourceId:   source,
		Channel:    ingestv1.Channel_CHANNEL_SYSLOG_TLS,
		ReceivedAt: timestamppb.New(hour.Add(17 * time.Minute)),
		Payload:    make([]byte, payload),
	}
}

// size là số byte mà một bản ghi của cửa syslog chiếm trong hàng đợi: giá trị Kafka cộng
// LineOverhead.
func size(r *ingestv1.RawRecord) int64 { return int64(proto.Size(r)) + publish.LineOverhead }

// newPublisher tạo Publisher trên fakeKafka k với hai trần limits và registry riêng.
func newPublisher(t *testing.T, k *fakeKafka, limits publish.Limits) *publish.Publisher {
	t.Helper()
	p, err := publish.New(k, "ingest.raw", limits, prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("publish.New: %v", err)
	}
	return p
}

// blocked gọi PublishWait ở goroutine riêng và trả kênh nhận kết quả, sau khi đã chắc goroutine
// đó đang chờ (synctest.Wait). Chỉ dùng trong synctest.Test.
func blocked(ctx context.Context, t *testing.T, p *publish.Publisher, r *ingestv1.RawRecord) <-chan error {
	t.Helper()
	returned := make(chan error, 1)
	go func() { returned <- p.PublishWait(ctx, r, nil) }()
	stillBlocked(t, returned)
	return returned
}

// stillBlocked kiểm lời gọi PublishWait sau returned chưa trả về, khi mọi goroutine đã đứng.
func stillBlocked(t *testing.T, returned <-chan error) {
	t.Helper()
	synctest.Wait()
	select {
	case err := <-returned:
		t.Fatalf("PublishWait trả về (%v) khi hàng đợi còn đầy", err)
	default:
	}
}

// Bộ đếm chỉ tăng sau khi Kafka xác nhận; bản ghi thất bại không được đếm (F-04). Bản ghi ghi
// vào Kafka không có khoá, để một kết nối lớn trải ra mọi partition.
func TestPublish_CountsOnlyAcked_F04(t *testing.T) {
	t.Parallel()
	k := &fakeKafka{}
	p := newPublisher(t, k, publish.Limits{})
	ctx := context.Background()
	var results []error
	for range 3 {
		if err := p.Publish(ctx, rec("web-01", 100), func(err error) { results = append(results, err) }); err != nil {
			t.Fatalf("Publish: %v", err)
		}
	}
	for _, r := range k.sent() {
		if r.Key != nil || r.Topic != "ingest.raw" {
			t.Errorf("bản ghi Kafka: topic %q khoá %q, muốn ingest.raw không khoá", r.Topic, r.Key)
		}
	}
	if got := p.Counter().Snapshot(); len(got) != 0 {
		t.Fatalf("trước xác nhận Snapshot = %v, muốn rỗng", got)
	}
	boom := errors.New("message too large")
	k.finish(t, "web-01", nil)
	k.finish(t, "web-01", boom)
	k.finish(t, "web-01", nil)

	want := map[publish.HourKey]uint64{{Source: "web-01", Hour: hour}: 2}
	if diff := cmp.Diff(want, p.Counter().Snapshot()); diff != "" {
		t.Errorf("Snapshot (-muốn +nhận):\n%s", diff)
	}
	if diff := cmp.Diff([]error{nil, boom, nil}, results, cmp.Comparer(errors.Is)); diff != "" {
		t.Errorf("done (-muốn +nhận):\n%s", diff)
	}
}

// Hai trần: trần của nguồn chỉ chặn chính nguồn đó, trần chung chặn mọi nguồn (INV-10).
func TestPublish_Limits_INV10(t *testing.T) {
	t.Parallel()
	one := size(rec("web-01", 200))
	// Mỗi nguồn giữ được một bản ghi 200 byte, cả tiến trình giữ được hai.
	limits := publish.Limits{PerSource: one, Total: 2 * one}
	k := &fakeKafka{}
	p := newPublisher(t, k, limits)
	ctx := context.Background()
	steps := []struct {
		name    string
		publish string // nguồn gửi một bản ghi; rỗng: bước xác nhận
		ack     string // nguồn được Kafka xác nhận một bản ghi
		wantErr error
	}{
		{name: "web-01 vào", publish: "web-01"},
		{name: "web-01 đầy trần của nó", publish: "web-01", wantErr: publish.ErrBackpressure},
		{name: "db-01 vẫn vào", publish: "db-01"},
		{name: "fw-01 bị trần chung chặn", publish: "fw-01", wantErr: publish.ErrBackpressure},
		{name: "Kafka xác nhận db-01", ack: "db-01"},
		{name: "fw-01 vào được", publish: "fw-01"},
		{name: "web-01 vẫn đầy", publish: "web-01", wantErr: publish.ErrBackpressure},
	}
	for _, s := range steps { // các bước nối nhau nên chạy tuần tự, không t.Run song song
		if s.ack != "" {
			k.finish(t, s.ack, nil)
			continue
		}
		if err := p.Publish(ctx, rec(s.publish, 200), nil); !errors.Is(err, s.wantErr) {
			t.Fatalf("%s: Publish = %v, muốn %v", s.name, err, s.wantErr)
		}
	}
}

// Bản ghi lớn hơn cả hai trần vẫn vào được khi không có gì đang chờ, nếu không kết nối treo mãi.
func TestPublish_OversizeWhenEmpty(t *testing.T) {
	t.Parallel()
	p := newPublisher(t, &fakeKafka{}, publish.Limits{PerSource: 10, Total: 20})
	if err := p.Publish(context.Background(), rec("web-01", 100), nil); err != nil {
		t.Errorf("Publish bản ghi lớn khi rỗng: %v", err)
	}
}

// PublishWait chặn khi trần của nguồn đầy (kết nối ngừng đọc socket) và đi tiếp ngay khi Kafka
// xác nhận bản ghi của chính nguồn đó.
func TestPublishWait_BlocksUntilAck(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		k := &fakeKafka{}
		p := newPublisher(t, k, publish.Limits{PerSource: 300, Total: 1 << 20})
		ctx := context.Background()
		if err := p.PublishWait(ctx, rec("web-01", 200), nil); err != nil {
			t.Fatalf("PublishWait 1: %v", err)
		}
		if err := p.PublishWait(ctx, rec("db-01", 200), nil); err != nil {
			t.Fatalf("PublishWait của nguồn khác: %v", err)
		}
		returned := blocked(ctx, t, p, rec("web-01", 200))
		k.finish(t, "db-01", nil)
		stillBlocked(t, returned) // chỗ của db-01 không nới trần của web-01
		k.finish(t, "web-01", nil)
		if err := <-returned; err != nil {
			t.Errorf("PublishWait sau xác nhận: %v", err)
		}
	})
}

// PublishWait chặn vì trần chung đầy thì bất kỳ nguồn nào được xác nhận cũng nới chỗ cho nó.
func TestPublishWait_TotalFreedByAnySource(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		one := size(rec("web-01", 200))
		k := &fakeKafka{}
		p := newPublisher(t, k, publish.Limits{PerSource: one, Total: 2 * one})
		ctx := context.Background()
		for _, s := range []string{"web-01", "db-01"} {
			if err := p.PublishWait(ctx, rec(s, 200), nil); err != nil {
				t.Fatalf("PublishWait %s: %v", s, err)
			}
		}
		fw := blocked(ctx, t, p, rec("fw-01", 200))
		k.finish(t, "web-01", nil)
		if err := <-fw; err != nil {
			t.Errorf("PublishWait của fw-01 sau khi web-01 được xác nhận: %v", err)
		}
	})
}

// ctx huỷ (đang tắt) đánh thức lời gọi đang chờ, dù chờ ở trần nào; bản ghi đó không được gửi.
func TestPublishWait_ContextCancelled(t *testing.T) {
	t.Parallel()
	one := size(rec("web-01", 200))
	tests := []struct {
		name   string
		limits publish.Limits
		second string // nguồn của bản ghi bị chặn
	}{
		{name: "chờ trần của nguồn", limits: publish.Limits{PerSource: one, Total: 10 * one}, second: "web-01"},
		{name: "chờ trần chung", limits: publish.Limits{PerSource: one, Total: one}, second: "db-01"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				k := &fakeKafka{}
				p := newPublisher(t, k, tt.limits)
				if err := p.PublishWait(context.Background(), rec("web-01", 200), nil); err != nil {
					t.Fatalf("PublishWait 1: %v", err)
				}
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				if err := p.PublishWait(ctx, rec(tt.second, 200), nil); !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("PublishWait khi ctx hết hạn = %v, muốn DeadlineExceeded", err)
				}
				if n := len(k.sent()); n != 1 {
					t.Errorf("Kafka nhận %d bản ghi, muốn 1: bản bị huỷ không được gửi", n)
				}
			})
		})
	}
}

// Stalled: có bản ghi chờ mà Kafka im lặng quá ngưỡng; thời gian rảnh không tính (06-4 mục 6).
func TestStalled(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		k := &fakeKafka{}
		p := newPublisher(t, k, publish.Limits{})
		time.Sleep(time.Minute) // rảnh một phút: không phải treo
		if p.Stalled(time.Now(), 30*time.Second) {
			t.Fatal("Stalled = true khi không có bản ghi nào chờ")
		}
		if err := p.Publish(context.Background(), rec("web-01", 10), nil); err != nil {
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
		k.finish(t, "web-01", nil)
		if p.Stalled(time.Now(), 30*time.Second) {
			t.Error("Stalled = true sau khi Kafka xác nhận, muốn false")
		}
	})
}

// TestPublish_Pending: Pending đếm đúng những bản ghi Kafka chưa trả lời, vì con số đó là thứ người vận hành đọc khi tắt mà
// hàng đợi chưa xả hết. Bản ghi bị từ chối cũng đã có kết quả nên không còn được đếm.
func TestPublish_Pending(t *testing.T) {
	t.Parallel()
	k := &fakeKafka{}
	p := newPublisher(t, k, publish.Limits{})
	expect := func(when string, records int, bytes int64) {
		t.Helper()
		if n, b := p.Pending(); n != records || b != bytes {
			t.Errorf("%s: Pending = %d bản ghi, %d byte; muốn %d, %d", when, n, b, records, bytes)
		}
	}
	expect("chưa gửi gì", 0, 0)
	a, b := rec("a", 10), rec("b", 500)
	for _, r := range []*ingestv1.RawRecord{a, a, b} {
		if err := p.PublishWait(t.Context(), r, func(error) {}); err != nil {
			t.Fatal(err)
		}
	}
	expect("gửi ba bản", 3, 2*size(a)+size(b))
	k.finish(t, "a", nil)
	expect("một bản được xác nhận", 2, size(a)+size(b))
	k.finish(t, "b", errors.New("rejected"))
	expect("một bản bị từ chối", 1, size(a))
	k.finish(t, "a", nil)
	expect("xong hết", 0, 0)
}
