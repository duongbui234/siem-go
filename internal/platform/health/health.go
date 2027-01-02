// Package health giữ trạng thái sống và sẵn sàng của một tiến trình siem-go và phục vụ
// /healthz, /readyz trên cổng quản trị (LLD 02 mục 3.12).
//
// Hai câu hỏi tách nhau. "Tiến trình có nhận việc được không" quyết mã của /readyz, và chỉ do
// chính tiến trình: đã khởi động, cổng còn mở, chưa tắt. "Hệ nó dựa vào còn sống không" chỉ nằm
// trong thân trả lời và một số đo. Trộn hai câu là hạ /readyz khi một hệ dùng chung chết, và bộ
// cân bằng tải loại mọi bản cùng lúc (ADR-0029).
package health

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
)

// Tên các hệ ngoài dùng ở SetDependency: thân /readyz và nhãn dependency của số đo. Hằng để hai
// target không viết hai tên cho cùng một hệ.
const (
	Kafka      = "kafka"
	ClickHouse = "clickhouse"
	Postgres   = "postgres"
)

// Checker gom trạng thái của mọi target trong tiến trình. Tiến trình sẵn sàng khi đã có target đăng
// ký, mọi target đã báo sẵn sàng và chưa bắt đầu tắt. Cũng là một prometheus.Collector của
// siem_dependency_up, để số đo và thân /readyz đọc cùng một chỗ. Dùng đồng thời được.
type Checker struct {
	onReady   func()        // chỉ đọc sau NewChecker
	readyOnce sync.Once     // onReady chạy đúng một lần
	draining  chan struct{} // đóng lúc bắt đầu tắt; đây cũng là cờ mà /readyz đọc
	drainOnce sync.Once     // đóng draining đúng một lần

	// mu bảo vệ các trường dưới. Cờ sẵn sàng của từng Probe là atomic riêng của nó.
	mu     sync.Mutex
	probes []*Probe
	// up là lần dùng gần nhất của mỗi (target, hệ) có thành công không; chưa dùng thì không có mục.
	up      map[dependency]bool
	paused  map[string]string // target → vì sao nó đang tự ngừng nhận việc
	profile string
	note    string
}

// dependency là một hệ ngoài nhìn từ một target.
type dependency struct{ target, name string }

// NewChecker tạo Checker chưa có target nào. onReady (có thể nil) được gọi đúng một lần,
// lần đầu mọi target đã đăng ký cùng sẵn sàng; app dùng nó để log mốc "ready".
func NewChecker(onReady func()) *Checker {
	return &Checker{onReady: onReady, draining: make(chan struct{}), up: map[dependency]bool{}, paused: map[string]string{}}
}

// SetInstall đặt kiểu cài và câu cảnh báo (rỗng: không có) mà /readyz trả kèm, để người nhìn một
// máy đang chạy biết nó thuộc loại nào và có chịu được mất máy không.
func (c *Checker) SetInstall(profile, note string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.profile, c.note = profile, note
}

// Probe là nơi một target báo trạng thái của nó.
type Probe struct {
	c     *Checker
	name  string
	ready atomic.Bool
}

// SetReady báo target đã khởi động và cổng của nó còn mở. Không dùng cho hệ ngoài: hệ chết thì gọi
// SetDependency, vì target đang chờ một hệ vẫn đang làm đúng việc của nó.
func (p *Probe) SetReady(ready bool) {
	p.ready.Store(ready)
	if !ready || p.c.onReady == nil {
		return
	}
	if _, all := p.c.waiting(); all {
		p.c.readyOnce.Do(p.c.onReady)
	}
}

// SetDependency ghi kết quả lần dùng gần nhất của target với hệ name (Kafka, ClickHouse,
// Postgres). Gọi từ kết quả của việc thật (ghi, commit, truy vấn): cổng quản trị không tự hỏi hệ
// nào, nên hệ treo không làm /readyz treo theo. Rẻ, gọi mỗi lần được.
func (p *Probe) SetDependency(name string, up bool) {
	p.c.mu.Lock()
	defer p.c.mu.Unlock()
	p.c.up[dependency{p.name, name}] = up
}

// SetPaused ghi vì sao target đang tự ngừng nhận việc; why rỗng là nó nhận lại rồi. Chỉ vào thân của
// /readyz, không đổi mã: hàng đợi đầy là đầy với mọi bản, và bộ cân bằng tải bỏ hết chúng thì người gửi
// nhận lỗi kết nối thay vì 503 kèm giờ gửi lại (LLD 05 mục 3.7). Rẻ, gọi mỗi giây được.
func (p *Probe) SetPaused(why string) {
	p.c.mu.Lock()
	defer p.c.mu.Unlock()
	if why == "" {
		delete(p.c.paused, p.name)
		return
	}
	p.c.paused[p.name] = why
}

// Probe đăng ký một target và trả Probe của nó, ban đầu chưa sẵn sàng.
func (c *Checker) Probe(name string) *Probe {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := &Probe{c: c, name: name}
	c.probes = append(c.probes, p)
	return p
}

// ShuttingDown đánh dấu tiến trình bắt đầu tắt: /readyz trả 503 từ lúc này và kênh Draining của mọi Probe đóng, trước khi
// target ngừng nhận việc, để bộ cân bằng tải rút tiến trình ra sớm nhất. Gọi nhiều lần được.
func (c *Checker) ShuttingDown() { c.drainOnce.Do(func() { close(c.draining) }) }

// Draining trả kênh đóng lúc tiến trình bắt đầu tắt, trước khi ctx của target bị huỷ: từ đó target vẫn nhận việc nhưng biết
// mình sắp đi (LLD 15c mục 3.5). Mọi Probe của một Checker trả cùng một kênh.
func (p *Probe) Draining() <-chan struct{} { return p.c.draining }

// closed cho biết kênh c đã đóng chưa. Không chặn.
func closed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// CloseWhenDraining thêm "Connection: close" vào câu trả lời của mọi yêu cầu tới sau khi draining đóng, rồi gọi next như
// thường. net/http đóng kết nối sau câu trả lời đó, nên tới lúc cổng đóng thì không còn kết nối nào mà bên gửi có thể đang
// đẩy một yêu cầu mới vào.
//
// Không dùng Server.SetKeepAlivesEnabled(false): nó đóng ngay mọi kết nối rảnh, đúng lúc máy cân bằng tải có thể đang dùng
// một cái. Yêu cầu đã vào trước khi draining đóng thì không được thêm header: muốn thêm phải bọc ResponseWriter, mà bọc thì
// mất phép mà http.MaxBytesReader dùng để cắt thân quá lớn. Kết nối của nó sẽ nhận header ở yêu cầu kế.
func CloseWhenDraining(draining <-chan struct{}, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if closed(draining) {
			w.Header().Set("Connection", "close")
		}
		next.ServeHTTP(w, r)
	})
}

// waiting trả tên các target chưa sẵn sàng. all = true khi có target đăng ký và không target nào
// phải chờ. Chưa target nào đăng ký thì cũng chưa sẵn sàng: cổng quản trị phục vụ trước khi target
// chạy, và "mọi target đã sẵn sàng" đúng một cách rỗng sẽ mời bộ cân bằng tải gửi việc vào một
// cổng chưa mở.
func (c *Checker) waiting() (names []string, all bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.probes {
		if !p.ready.Load() {
			names = append(names, p.name)
		}
	}
	slices.Sort(names)
	return names, len(c.probes) > 0 && len(names) == 0
}

// status là thân của /readyz.
type status struct {
	Status       string            `json:"status"` // ready, not_ready, stopping
	Waiting      []string          `json:"waiting,omitempty"`
	Profile      string            `json:"profile,omitempty"`
	Dependencies map[string]string `json:"dependencies,omitempty"` // tên hệ → up, down
	Paused       map[string]string `json:"paused,omitempty"`       // tên target → vì sao nó ngừng nhận việc
	Note         string            `json:"note,omitempty"`
}

// status dựng câu trả lời của /readyz và mã HTTP của nó. Nhiều target cùng dùng một hệ thì "down"
// thắng: một bên không tới được là điều người vận hành cần biết.
func (c *Checker) status() (int, status) {
	names, all := c.waiting()
	s := status{Status: "ready"}
	code := http.StatusOK
	switch {
	case closed(c.draining):
		s.Status, code = "stopping", http.StatusServiceUnavailable
	case !all:
		s.Status, s.Waiting, code = "not_ready", names, http.StatusServiceUnavailable
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s.Profile, s.Note = c.profile, c.note
	if len(c.paused) > 0 {
		s.Paused = maps.Clone(c.paused) // thân được mã hoá sau khi nhả khoá
	}
	for d, up := range c.up {
		if s.Dependencies == nil {
			s.Dependencies = map[string]string{}
		}
		switch {
		case !up:
			s.Dependencies[d.name] = "down"
		case s.Dependencies[d.name] == "":
			s.Dependencies[d.name] = "up"
		}
	}
	return code, s
}

// Handler phục vụ /healthz (tiến trình còn phục vụ được) và /readyz. /healthz không hỏi gì: nó chỉ
// đỏ khi tiến trình không còn trả lời nổi, vì khởi động lại không chữa được hệ ngoài. Thân trả lời
// chỉ chứa tên target, tên hệ và kiểu cài, không chứa dữ liệu của tổ chức.
func (c *Checker) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n")) // lỗi ghi nghĩa là người gọi đã đi, không còn ai để báo
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		code, body := c.status()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(body) // chỉ có chuỗi nên không lỗi mã hoá được; lỗi ghi như trên
	})
	return mux
}

// dependencyUp mô tả số đo phụ thuộc.
var dependencyUp = prometheus.NewDesc("siem_dependency_up",
	"1 when the target's last real use of the dependency succeeded, 0 when it failed; absent until first use.",
	[]string{"target", "dependency"}, nil)

// Describe thực hiện prometheus.Collector.
func (c *Checker) Describe(ch chan<- *prometheus.Desc) { ch <- dependencyUp }

// Collect thực hiện prometheus.Collector: một chuỗi số cho mỗi (target, hệ) đã dùng.
func (c *Checker) Collect(ch chan<- prometheus.Metric) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for d, up := range c.up {
		var v float64
		if up {
			v = 1
		}
		ch <- prometheus.MustNewConstMetric(dependencyUp, prometheus.GaugeValue, v, d.target, d.name)
	}
}
