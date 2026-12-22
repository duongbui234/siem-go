package errclass

import (
	"sync"
	"time"
)

// Outage mô tả một sự cố tạm thời tới lúc được hỏi.
type Outage struct {
	Failures int           // số lần lỗi từ đầu sự cố
	Duration time.Duration // từ lần lỗi đầu tiên
	// Prolonged đúng cho đúng một lần Failed: lần đầu tiên sự cố dài quá ngưỡng. Nơi gọi log
	// ERROR ở lần đó, các lần khác WARN.
	Prolonged bool
}

// OutageTracker theo dõi một phụ thuộc của một vòng nền, để một lần khởi động lại của kho không
// thành bão dòng ERROR (quy-tac-code mục 4). Sự cố là khoảng từ lỗi Transient đầu tiên tới lần
// thành công kế tiếp. Tracker không tự log: nơi gọi log để vết log trỏ đúng vòng bị ảnh hưởng.
// Dùng được từ nhiều goroutine.
type OutageTracker struct {
	threshold time.Duration

	// mu bảo vệ các trường dưới.
	mu        sync.Mutex
	since     time.Time
	failures  int
	prolonged bool
}

// NewOutageTracker tạo tracker báo sự cố kéo dài sau threshold.
func NewOutageTracker(threshold time.Duration) *OutageTracker {
	return &OutageTracker{threshold: threshold}
}

// Failed ghi nhận một lần lỗi lúc now.
func (t *OutageTracker) Failed(now time.Time) Outage {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.failures == 0 {
		t.since = now
	}
	t.failures++
	o := Outage{Failures: t.failures, Duration: now.Sub(t.since)}
	if !t.prolonged && o.Duration > t.threshold {
		t.prolonged, o.Prolonged = true, true
	}
	return o
}

// Recovered ghi nhận một lần thành công lúc now. was = false khi không có sự cố nào đang mở,
// tức không có gì để log.
func (t *OutageTracker) Recovered(now time.Time) (o Outage, was bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.failures == 0 {
		return Outage{}, false
	}
	o = Outage{Failures: t.failures, Duration: now.Sub(t.since)}
	t.failures, t.prolonged = 0, false
	return o, true
}
