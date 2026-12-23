// Package health giữ trạng thái sống và sẵn sàng của một tiến trình siem-go và phục vụ
// /healthz, /readyz trên cổng quản trị (LLD 02 mục 3.12).
package health

import (
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// Checker gom trạng thái sẵn sàng của mọi target trong tiến trình.
// Tiến trình sẵn sàng khi đã có target đăng ký, mọi target đã báo sẵn sàng và chưa bắt đầu tắt.
type Checker struct {
	onReady      func()    // chỉ đọc sau NewChecker
	readyOnce    sync.Once // onReady chạy đúng một lần
	shuttingDown atomic.Bool

	mu     sync.Mutex // mu bảo vệ probes; trạng thái từng Probe là atomic riêng của nó
	probes []*Probe
}

// NewChecker tạo Checker chưa có target nào. onReady (có thể nil) được gọi đúng một lần,
// lần đầu mọi target đã đăng ký cùng sẵn sàng; app dùng nó để log mốc "ready".
func NewChecker(onReady func()) *Checker { return &Checker{onReady: onReady} }

// Probe là nơi một target báo nó sẵn sàng hay không.
type Probe struct {
	c     *Checker
	name  string
	ready atomic.Bool
}

// SetReady đặt trạng thái sẵn sàng của target: true khi nhận được việc,
// false khi một phụ thuộc chết và target không làm được việc (ví dụ Kafka mất quá 30 s).
func (p *Probe) SetReady(ready bool) {
	p.ready.Store(ready)
	if ready && p.c.onReady != nil && len(p.c.notReady()) == 0 {
		p.c.readyOnce.Do(p.c.onReady)
	}
}

// Probe đăng ký một target và trả Probe của nó, ban đầu chưa sẵn sàng.
func (c *Checker) Probe(name string) *Probe {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := &Probe{c: c, name: name}
	c.probes = append(c.probes, p)
	return p
}

// ShuttingDown đánh dấu tiến trình bắt đầu tắt: /readyz trả 503 từ lúc này,
// trước khi target ngừng nhận việc, để bộ cân bằng tải rút tiến trình ra sớm nhất.
func (c *Checker) ShuttingDown() { c.shuttingDown.Store(true) }

// notReady trả tên các target chưa sẵn sàng; rỗng và không tắt nghĩa là sẵn sàng. Chưa target nào
// đăng ký thì cũng chưa sẵn sàng: cổng quản trị phục vụ trước khi target chạy, và "mọi target đã
// sẵn sàng" đúng một cách rỗng sẽ mời bộ cân bằng tải gửi việc vào một cổng chưa mở.
func (c *Checker) notReady() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.probes) == 0 {
		return []string{"no target registered"}
	}
	var names []string
	for _, p := range c.probes {
		if !p.ready.Load() {
			names = append(names, p.name)
		}
	}
	slices.Sort(names)
	return names
}

// Handler phục vụ /healthz (tiến trình còn chạy vòng chính) và /readyz.
// Thân trả lời chỉ chứa tên target, không chứa dữ liệu của tổ chức.
func (c *Checker) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n")) // lỗi ghi nghĩa là người gọi đã đi, không còn ai để báo
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if c.shuttingDown.Load() {
			http.Error(w, "shutting down", http.StatusServiceUnavailable)
			return
		}
		if names := c.notReady(); len(names) > 0 {
			http.Error(w, "not ready: "+strings.Join(names, ","), http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ready\n"))
	})
	return mux
}
