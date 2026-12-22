// Package watermark theo dõi các INSERT đang chạy của Event Sink và công bố mốc an toàn lên
// sink.watermark (LLD 06-5 mục 3.6, HLD mục 8.3).
//
// Bất biến: với mọi W đã công bố, mọi dòng của sink này chưa thấy được trong kho lúc công bố sẽ có
// ingest_time >= W. Detection chỉ đọc cửa sổ kết thúc trước W trừ biên lệch đồng hồ, nên không bỏ
// sót dòng nào của một INSERT đang dở.
package watermark

import (
	"context"
	"sync"
	"time"
)

// Tracker giữ mốc bắt đầu của mọi lô đang ghi. An toàn khi dùng đồng thời.
type Tracker struct {
	// mu bảo vệ các trường dưới. Đồng hồ được đọc trong khoá: một lần Read khi rảnh không thể trả
	// giờ muộn hơn mốc của Begin xếp sau nó.
	mu    sync.Mutex
	next  uint64
	marks map[uint64]time.Time
}

// NewTracker tạo tracker chưa có lô nào.
func NewTracker() *Tracker { return &Tracker{marks: map[uint64]time.Time{}} }

// Mark là mốc của một lô đang ghi.
type Mark struct {
	t  *Tracker
	id uint64
}

// Begin ghi nhận một lô bắt đầu ghi lúc này. Gọi một lần trước lần INSERT đầu tiên của lô và giữ
// tới khi lô xong hẳn, qua mọi lần thử lại và chia đôi: một INSERT mà sink thấy timeout vẫn có thể
// được máy chủ ghi xong sau đó.
func (t *Tracker) Begin() Mark {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.next++
	t.marks[t.next] = time.Now()
	return Mark{t, t.next}
}

// Done báo lô đã xong hẳn: mọi dòng đã ở kho hoặc DLQ. Lô bị bỏ dở (tắt giữa chừng) thì không gọi,
// để watermark không vượt qua nó và sink không công bố là đã tắt sạch.
func (m Mark) Done() {
	m.t.mu.Lock()
	defer m.t.mu.Unlock()
	delete(m.t.marks, m.id)
}

// Read trả watermark và giờ lúc đọc: mốc của lô cũ nhất chưa xong, hoặc chính now khi rảnh.
func (t *Tracker) Read() (mark, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now = time.Now()
	mark = now
	for _, m := range t.marks {
		if m.Before(mark) {
			mark = m
		}
	}
	return mark, now
}

// Idle báo không còn lô nào chưa xong.
func (t *Tracker) Idle() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.marks) == 0
}

const (
	// interval: công bố ít nhất mỗi 5 s kể cả khi W đứng yên, để published_at cho thấy sink còn sống.
	interval = 5 * time.Second
	// retryDelay là nhịp thử lại khi Kafka không nhận.
	retryDelay = time.Second
	// sendTimeout giới hạn một lần công bố, để Kafka treo không giữ vòng công bố mãi.
	sendTimeout = 10 * time.Second
	// maxAge: INSERT chỉ được bắt đầu khi lần công bố gần nhất chưa quá chừng này. Cộng 30 s dài
	// nhất của một INSERT vẫn dưới 60 s mà người đọc chờ trước khi loại một sink im lặng.
	maxAge = 20 * time.Second
)

// SendFunc ghi một mốc lên sink.watermark và chờ Kafka xác nhận.
type SendFunc func(ctx context.Context, mark, publishedAt time.Time) error

// Options là phần tuỳ chọn của Publisher.
type Options struct {
	// Result được gọi sau mỗi lần công bố, từ goroutine của Run: nil khi Kafka đã xác nhận.
	Result func(err error)
}

// Publisher công bố watermark của Tracker và cho biết lần công bố gần nhất còn mới không.
type Publisher struct {
	tracker *Tracker
	send    SendFunc
	result  func(error)
	wake    chan struct{} // kích thước 1: nhiều Notify gần nhau gộp thành một lần công bố

	// mu bảo vệ các trường dưới.
	mu      sync.Mutex
	acked   time.Time     // published_at của lần gần nhất được xác nhận; zero khi chưa có
	mark    time.Time     // W của lần đó
	started time.Time     // lúc tạo, để Lag có nghĩa trước lần công bố đầu tiên
	changed chan struct{} // đóng rồi thay mới sau mỗi lần được xác nhận
}

// NewPublisher tạo publisher; chưa công bố gì tới khi Run.
func NewPublisher(t *Tracker, send SendFunc, o Options) *Publisher {
	if o.Result == nil {
		o.Result = func(error) {}
	}
	return &Publisher{
		tracker: t, send: send, result: o.Result,
		wake: make(chan struct{}, 1), started: time.Now(), changed: make(chan struct{}),
	}
}

// Run công bố ngay, rồi sau mỗi Notify và ít nhất mỗi 5 s, tới khi ctx bị huỷ. Chỉ một goroutine
// công bố nên các mốc tới Kafka đúng thứ tự đọc.
func (p *Publisher) Run(ctx context.Context) {
	for {
		delay := interval
		err := p.publish(ctx)
		if ctx.Err() != nil {
			return
		}
		p.result(err)
		if err != nil {
			delay = retryDelay
		}
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-p.wakeAfter(err):
			t.Stop()
		case <-t.C:
		}
	}
}

// wakeAfter trả kênh đánh thức; sau một lần lỗi thì nil, để Notify không biến thành thử lại liên
// tục khi Kafka đang chết.
func (p *Publisher) wakeAfter(err error) <-chan struct{} {
	if err != nil {
		return nil
	}
	return p.wake
}

func (p *Publisher) publish(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	mark, now := p.tracker.Read()
	if err := p.send(ctx, mark, now); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.acked, p.mark = now, mark
	close(p.changed)
	p.changed = make(chan struct{})
	return nil
}

// Notify yêu cầu công bố sớm, gọi sau mỗi lô xong. Không chặn.
func (p *Publisher) Notify() {
	select {
	case p.wake <- struct{}{}:
	default: // đã có một yêu cầu đang chờ, lần công bố đó sẽ thấy trạng thái mới
	}
}

// WaitFresh chờ tới khi lần công bố gần nhất được xác nhận chưa quá 20 s. Gọi trước mỗi INSERT,
// sau Begin. Trả lỗi của ctx khi ctx kết thúc trước.
func (p *Publisher) WaitFresh(ctx context.Context) error {
	for {
		p.mu.Lock()
		fresh := !p.acked.IsZero() && time.Since(p.acked) <= maxAge
		changed := p.changed
		p.mu.Unlock()
		if fresh {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}

// Lag trả tuổi của watermark đã công bố gần nhất; trước lần đầu tiên thì tính từ lúc khởi động.
func (p *Publisher) Lag() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.acked.IsZero() {
		return time.Since(p.started)
	}
	return time.Since(p.mark)
}
