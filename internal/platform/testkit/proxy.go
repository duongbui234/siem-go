package testkit

import (
	"bytes"
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Đường mạng giả giữa mã đang thử và một dịch vụ thật: bài thử làm hỏng đường đó thay vì dừng dịch
// vụ, vì lab dùng chung cho mọi bài chạy song song. Có hai dạng dùng cùng một công tắc (Gate):
//
//   - Proxy: một cổng trên máy chuyển tiếp tới một địa chỉ, cho client nhận một địa chỉ cố định
//     (ClickHouse, PostgreSQL).
//   - Dialer: thay cách quay số của client. Cần cho Kafka, vì client hỏi metadata xong là nối thẳng
//     tới địa chỉ broker quảng bá, không qua proxy nào.
//
// Ngoài ba trạng thái, CutAt đặt một bẫy nổ đúng lúc client gửi một chuỗi, cho những lỗi phải rơi vào
// giữa hai câu lệnh mà công tắc bấm tay không trúng được; CutReplyAfter nổ giữa một câu trả lời dài.
//
// Cả hai đều chèn một kết nối TCP thật ở giữa chứ không bọc net.Conn, nên hạn đọc ghi và Close
// của client chạy đúng như khi mạng thật bị nghẽn.

// dialUpstream là hạn nối tới dịch vụ thật.
const dialUpstream = 5 * time.Second

type gateMode int

const (
	gatePass  gateMode = iota // byte đi qua
	gateStall                 // kết nối còn mở, không byte nào đi
	gateCut                   // mọi kết nối bị đóng, kết nối mới đóng ngay
)

// Gate là công tắc của một đường mạng giả: thông, nghẽn, cắt. Dùng đồng thời được.
type Gate struct {
	wg sync.WaitGroup // đếm goroutine nhận và chép; close chờ nó

	// mu bảo vệ các trường dưới
	mu        sync.Mutex
	mode      gateMode
	changed   chan struct{} // đóng rồi thay mới mỗi lần đổi mode, để goroutine đang chờ thức dậy
	conns     map[net.Conn]struct{}
	listeners []net.Listener
	closed    bool  // đã dọn: không mở thêm cổng
	trap      *trap // bẫy đang chờ; nil là không có
	replyLeft int   // byte chiều về còn được đi trước khi cắt
	replyCap  bool  // replyLeft đang có hiệu lực
}

// trap là bẫy một lần của CutAt.
type trap struct {
	pattern []byte
	deliver bool // khúc chứa pattern vẫn tới dịch vụ; chỉ câu trả lời bị bỏ
}

// newGate trả công tắc đang thông và đăng ký dọn nó khi test xong.
func newGate(t testing.TB) *Gate {
	g := &Gate{changed: make(chan struct{}), conns: map[net.Conn]struct{}{}}
	t.Cleanup(g.close)
	return g
}

// Cut đóng mọi kết nối đang mở và đóng ngay mọi kết nối mới, như dịch vụ đã chết.
func (g *Gate) Cut() { g.set(gateCut) }

// Stall giữ kết nối mở nhưng không chuyển byte nào, như dịch vụ treo hay mạng nuốt gói. Client
// chỉ nhận ra bằng hạn chờ của chính nó.
func (g *Gate) Stall() { g.set(gateStall) }

// Restore cho byte đi lại. Byte bị giữ lúc nghẽn đi tiếp; kết nối đã bị cắt thì không sống lại,
// client phải nối mới.
func (g *Gate) Restore() { g.set(gatePass) }

// CutAt cắt kết nối đầu tiên mà client gửi một khúc chứa pattern, một lần duy nhất; kết nối khác và
// kết nối sau đó không bị gì. deliver false thì dịch vụ không nhận khúc đó, như mạng đứt trước khi
// yêu cầu tới nơi. deliver true thì dịch vụ nhận đủ và làm xong, nhưng câu trả lời không về tới
// client, như mạng đứt đúng lúc chờ trả lời. pattern phải nằm gọn trong một lần ghi của client.
func (g *Gate) CutAt(pattern string, deliver bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.trap = &trap{pattern: []byte(pattern), deliver: deliver}
}

// CutReplyAfter cắt đường (như Cut) khi dịch vụ đã trả về quá n byte kể từ lúc gọi, cộng trên mọi
// kết nối, cho lỗi rơi vào giữa lúc client đọc kết quả. Khúc làm tràn bị bỏ cả. Bẫy chỉ nổ một lần.
func (g *Gate) CutReplyAfter(n int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.replyLeft, g.replyCap = n, true
}

// spend trừ n byte chiều về khỏi ngưỡng của CutReplyAfter; false thì ngưỡng vừa tràn và được gỡ.
func (g *Gate) spend(n int) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.replyCap {
		return true
	}
	if g.replyLeft -= n; g.replyLeft >= 0 {
		return true
	}
	g.replyCap = false
	return false
}

// spring trả bẫy nếu chunk làm nó nổ, và gỡ nó; không thì trả nil.
func (g *Gate) spring(chunk []byte) *trap {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.trap == nil || !bytes.Contains(chunk, g.trap.pattern) {
		return nil
	}
	t := g.trap
	g.trap = nil
	return t
}

// set đổi mode và đánh thức mọi goroutine đang chờ; cắt thì đóng luôn các kết nối đang mở.
func (g *Gate) set(m gateMode) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.mode = m
	close(g.changed)
	g.changed = make(chan struct{})
	if m != gateCut {
		return
	}
	for c := range g.conns {
		_ = c.Close()
	}
	clear(g.conns)
}

// pass chặn khi đường đang nghẽn. Trả false khi đường đã cắt: byte đang giữ bị bỏ.
func (g *Gate) pass() bool {
	for {
		g.mu.Lock()
		mode, changed := g.mode, g.changed
		g.mu.Unlock()
		switch mode {
		case gatePass:
			return true
		case gateCut:
			return false
		case gateStall:
			<-changed // đổi mode thì xét lại
		}
	}
}

// forward mở một cổng mới trên máy này, chuyển tiếp mọi kết nối tới target qua công tắc, và trả
// địa chỉ cổng đó.
func (g *Gate) forward(target string) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return "", net.ErrClosed
	}
	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	g.listeners = append(g.listeners, l)
	g.wg.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			g.wg.Go(func() { g.serve(c, target) })
		}
	})
	return l.Addr().String(), nil
}

// serve nối down (phía client) với target và chép hai chiều tới khi một phía đóng hay đường bị cắt.
func (g *Gate) serve(down net.Conn, target string) {
	defer func() { _ = down.Close() }()
	d := net.Dialer{Timeout: dialUpstream}
	up, err := d.DialContext(context.Background(), "tcp", target)
	if err != nil {
		return
	}
	defer func() { _ = up.Close() }()

	g.mu.Lock()
	if g.mode == gateCut {
		g.mu.Unlock()
		return
	}
	g.conns[down], g.conns[up] = struct{}{}, struct{}{}
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		delete(g.conns, down)
		delete(g.conns, up)
	}()

	// Một chiều kết thúc thì đóng cả hai để chiều kia thoát; chờ nó xong rồi mới trả về.
	var dropReply atomic.Bool // bẫy đã nổ với deliver: chiều về không chuyển gì nữa
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.copy(up, down, func(chunk []byte) bool {
			t := g.spring(chunk)
			if t == nil {
				return true
			}
			// Đặt cờ TRƯỚC khi khúc được ghi sang dịch vụ, nên câu trả lời của nó chắc chắn bị bỏ.
			dropReply.Store(t.deliver)
			return t.deliver
		})
		// deliver: chiều này còn đọc từ client, và chỉ dừng khi chiều về thấy câu trả lời rồi đóng.
		_, _ = up.Close(), down.Close()
	}()
	// Chiều về nhận câu trả lời nghĩa là dịch vụ đã làm xong yêu cầu; lúc đó mới cắt.
	g.copy(down, up, func(chunk []byte) bool {
		if !g.spend(len(chunk)) {
			g.Cut()
			return false
		}
		return !dropReply.Load()
	})
	_, _ = down.Close(), up.Close()
	<-done
}

// copy chuyển byte từ src sang dst, đứng lại trước mỗi khúc khi đường đang nghẽn. Khúc đã đọc
// nhưng chưa ghi nằm trong buf suốt lúc nghẽn, rồi đi tiếp khi khôi phục. keep trả false thì khúc
// đó không được chuyển và copy dừng.
func (g *Gate) copy(dst, src net.Conn, keep func([]byte) bool) {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if !g.pass() || !keep(buf[:n]) {
				return
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// close cắt mọi kết nối, đóng mọi cổng và chờ các goroutine thoát.
func (g *Gate) close() {
	g.Cut() // cắt trước: nó đánh thức goroutine đang chờ lúc nghẽn, không thì wg.Wait treo
	g.mu.Lock()
	g.closed = true
	listeners := g.listeners
	g.mu.Unlock()
	for _, l := range listeners {
		_ = l.Close()
	}
	g.wg.Wait()
}

// Proxy là một cổng trên máy này đứng trước một dịch vụ. Client nối vào Addr; bài thử điều khiển
// bằng Cut, Stall, Restore.
type Proxy struct {
	*Gate
	addr string
}

// NewProxy mở proxy tới target (host:port), đóng khi test xong.
func NewProxy(t testing.TB, target string) *Proxy {
	t.Helper()
	g := newGate(t)
	addr, err := g.forward(target)
	if err != nil {
		t.Fatalf("testkit.NewProxy: %v", err)
	}
	return &Proxy{Gate: g, addr: addr}
}

// Addr trả host:port để client nối vào.
func (p *Proxy) Addr() string { return p.addr }

// Dialer thay cách quay số của một client: mỗi địa chỉ thật có một cổng proxy riêng, tất cả dùng
// chung một công tắc. Đưa Dial vào app.WithKafkaDial hay kafkax.Config.Dial.
type Dialer struct {
	*Gate

	// mu bảo vệ các trường dưới
	mu      sync.Mutex
	proxies map[string]string // địa chỉ thật → địa chỉ proxy trên máy này
}

// NewDialer trả Dialer đang thông, đóng mọi cổng của nó khi test xong. Sau đó Dial trả lỗi.
func NewDialer(t testing.TB) *Dialer {
	t.Helper()
	return &Dialer{Gate: newGate(t), proxies: map[string]string{}}
}

// Dial nối tới addr qua proxy của địa chỉ đó. Gọi được từ nhiều goroutine; không đụng t, nên client
// còn đang quay số lúc test kết thúc chỉ nhận lỗi.
func (d *Dialer) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	proxy, err := d.proxyFor(addr)
	if err != nil {
		return nil, err
	}
	var nd net.Dialer
	return nd.DialContext(ctx, network, proxy)
}

// proxyFor trả cổng proxy của addr, mở mới ở lần đầu.
func (d *Dialer) proxyFor(addr string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if p, ok := d.proxies[addr]; ok {
		return p, nil
	}
	p, err := d.forward(addr)
	if err != nil {
		return "", err
	}
	d.proxies[addr] = p
	return p, nil
}
