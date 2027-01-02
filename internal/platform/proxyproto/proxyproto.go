package proxyproto

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Listener bọc một cổng nghe đứng sau máy cân bằng tải. Accept trả về ngay, không chờ header: người gửi chậm chỉ làm chậm
// chính nó. Đặt nó dưới TLS (header nằm trước byte đầu của bắt tay) và trên trần kết nối (kết nối đang chờ header cũng
// chiếm chỗ). Điền mọi trường trước lần Accept đầu rồi không đổi nữa; sau đó gọi từ nhiều goroutine được.
type Listener struct {
	net.Listener
	// Trusted là các máy cân bằng tải đã khai. Máy trong đây phải gửi header; nơi khác không được gửi. Rỗng nghĩa là
	// không ai được gửi.
	Trusted []netip.Prefix
	// HeaderTimeout là hạn để máy đã khai gửi xong header, tính từ lúc Accept; phải dương.
	HeaderTimeout time.Duration
	// OnReject được gọi đúng một lần cho mỗi kết nối bị đóng vì header. from là địa chỉ thật của bên nối tới, không phải
	// địa chỉ khai trong header; reason là một hằng Reason…. Nó chạy ở goroutine đang đọc kết nối, có thể cùng lúc cho
	// nhiều kết nối, và không được chặn.
	OnReject func(from net.Addr, reason string)
}

// Accept chờ kết nối kế tiếp và luôn trả *Conn. Không đọc byte nào. Lỗi là lỗi của listener bên dưới, nguyên vẹn, để vòng
// nhận phân loại được.
func (l *Listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &Conn{
		Conn: c, trusted: l.trusts(c.RemoteAddr()), due: time.Now().Add(l.HeaderTimeout), onReject: l.OnReject,
	}, nil
}

// trusts cho biết from có phải một máy cân bằng tải đã khai không. Địa chỉ không đọc được thành IP thì không tin.
func (l *Listener) trusts(from net.Addr) bool {
	tcp, ok := from.(*net.TCPAddr)
	if !ok {
		return false
	}
	addr := tcp.AddrPort().Addr().Unmap() // cổng nghe kép IPv4 và IPv6 trả người gửi IPv4 dạng ::ffff:a.b.c.d
	for _, p := range l.Trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Conn là một kết nối mà phần đầu có thể là header PROXY. Header được đọc một lần, lúc ReadHeader, Read hay RemoteAddr
// được gọi lần đầu; sau đó Read đi thẳng xuống dưới, không khoá và không cấp phát.
//
// Từ máy đã khai: phải có header, và RemoteAddr trả địa chỉ trong đó. Từ nơi khác: không đòi gì, nhưng byte đầu mà giống
// chữ ký của header thì kết nối bị đóng. Dùng từ nhiều goroutine được như net.Conn.
type Conn struct {
	net.Conn
	trusted  bool
	due      time.Time // hạn của header
	onReject func(net.Addr, string)

	// passing thành true khi phần đầu đã xem xong và không còn byte nào đang giữ. Ghi sau cùng, nên ai thấy true thì cũng
	// thấy claimed đã đặt.
	passing atomic.Bool

	// mu giữ trọn một lần xem phần đầu, kể cả lúc chờ mạng, và bảo vệ các trường dưới.
	mu sync.Mutex
	// claimed là địa chỉ người gửi trong header; nil nghĩa là dùng địa chỉ thật (LOCAL, hay không qua proxy).
	claimed net.Addr
	err     error // khác nil: kết nối đã bị đóng vì phần đầu, mọi lần đọc sau trả đúng lỗi này
	// peek giữ byte đã đọc thử từ nơi chưa khai; peek[from:to] chưa giao cho người gọi. settled: đã biết chúng không phải
	// header.
	peek     [len(signature)]byte
	from, to int
	settled  bool

	// deadlineMu bảo vệ các trường dưới và việc đặt hạn đọc xuống dưới. Tách khỏi mu: SetReadDeadline phải chạy được
	// trong lúc một lần đọc đang chờ, đó là cách duy nhất đánh thức nó.
	deadlineMu sync.Mutex
	readLimit  time.Time // hạn đọc do người gọi đặt; zero là không hạn
	waiting    bool      // đang chờ header: hạn thật là cái sớm hơn giữa readLimit và due
}

// ReadHeader đọc header nếu kết nối tới từ máy đã khai; nơi khác thì trả nil ngay, không đọc gì. Gọi nó trước khi hỏi
// RemoteAddr, để việc chờ mạng huỷ được bằng ctx.
//
// Chặn tới khi đủ header, hết hạn (của header, hay hạn đọc sớm hơn do người gọi đặt), hay ctx bị huỷ. Lỗi thì kết nối đã đóng và OnReject đã được gọi; riêng ctx bị huỷ, hay
// chính phía mình đóng kết nối, thì không gọi vì người gửi không làm gì sai. Gọi lại thì trả cùng kết quả, không đọc thêm.
func (c *Conn) ReadHeader(ctx context.Context) error {
	if !c.trusted || c.passing.Load() {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.header(ctx)
}

// header làm việc của ReadHeader. Người gọi giữ mu, và kết nối là của máy đã khai.
func (c *Conn) header(ctx context.Context) error {
	if c.err != nil || c.passing.Load() {
		return c.err
	}
	c.wait(true)
	// Đóng hẳn chứ không đặt hạn về quá khứ: header đọc dở thì luồng này không dùng tiếp được nữa.
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	addr, local, err := readHeader(c.Conn)
	if !stop() {
		c.err = ctx.Err()
		return c.err
	}
	if err != nil {
		c.err = err
		if !errors.Is(err, net.ErrClosed) {
			c.reject(reasonOf(err))
		}
		return err
	}
	c.wait(false)
	if !local {
		c.claimed = net.TCPAddrFromAddrPort(addr)
	}
	c.passing.Store(true)
	return nil
}

// reject đóng kết nối rồi báo lý do. Người gọi giữ mu và đã đặt err, nên mỗi kết nối tới đây nhiều nhất một lần.
func (c *Conn) reject(reason string) {
	_ = c.Close()
	c.onReject(c.Conn.RemoteAddr(), reason)
}

// Read đọc phần sau header. Lần đầu có thể phải chờ và kiểm header; lỗi của header là lỗi của Read.
func (c *Conn) Read(p []byte) (int, error) {
	if c.passing.Load() {
		return c.Conn.Read(p)
	}
	return c.firstRead(p)
}

// firstRead là Read khi phần đầu chưa xem xong.
func (c *Conn) firstRead(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.trusted {
		if err := c.header(context.Background()); err != nil {
			return 0, err
		}
	}
	if c.err != nil {
		return 0, c.err
	}
	if c.passing.Load() { // header vừa xong, hay lần đọc trước vừa giao nốt byte đang giữ
		return c.Conn.Read(p)
	}
	return c.sniff(p)
}

// sniff đọc byte đầu của một nơi chưa khai và so dần với chữ ký của header. Người gọi giữ mu. Khác ở byte nào thì giao lại
// đủ số byte đã đọc, kể cả khi người gọi lấy từng ít một. Giống đủ 12 byte thì đóng và không đọc byte thứ 13: nơi này
// không được nói hộ địa chỉ của ai (T-30), và để nó đi tiếp thì header thành một dòng log rác của nguồn.
//
// Không đặt hạn riêng: kết nối không qua proxy được phép im lâu như trước khi có gói này.
func (c *Conn) sniff(p []byte) (int, error) {
	if !c.settled {
		n, same, err := readSignature(c.Conn, c.peek[:], c.to)
		c.to = n
		switch {
		case same:
			c.err = &headerError{ReasonStranger, "sent by an address that is not a declared proxy"}
			c.reject(ReasonStranger)
			return 0, c.err
		case err != nil && (n == 0 || !errors.Is(err, io.EOF)):
			// Chưa giao gì, nên giữ byte lại cho lần đọc sau: người gọi có thể chỉ hết hạn đọc rồi đọc tiếp.
			return 0, err
		}
		c.settled = true // hết luồng khi mới giống một phần cũng vào đây: giao byte trước, EOF hiện ở lần đọc sau
	}
	n := copy(p, c.peek[c.from:c.to])
	c.from += n
	if c.from == c.to {
		c.passing.Store(true)
	}
	return n, nil
}

// RemoteAddr trả địa chỉ của người gửi: địa chỉ trong header khi qua máy đã khai, địa chỉ thật của kết nối khi không.
// Chưa ai gọi ReadHeader thì nó tự đọc, nên có thể chặn tới hết hạn của header; quên gọi vì vậy chỉ chậm chứ không sai
// danh tính. Header hỏng thì kết nối đã đóng, và đây là địa chỉ của proxy.
func (c *Conn) RemoteAddr() net.Addr {
	if c.trusted {
		_ = c.ReadHeader(context.Background()) // lỗi hiện ra ở lần Read kế
		if c.passing.Load() && c.claimed != nil {
			return c.claimed
		}
	}
	return c.Conn.RemoteAddr()
}

// SetDeadline đặt hạn đọc và hạn ghi, như net.Conn.
func (c *Conn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

// SetReadDeadline đặt hạn đọc. Trong lúc chờ header, hạn của người gọi được nhớ và chỉ có tác dụng khi nó sớm hơn hạn của
// header; header xong thì nó áp nguyên. Thiếu bước nhớ thì hạn 10 giây của bắt tay TLS nới hạn 5 giây của header, hoặc hạn
// 5 giây dính lại và cắt một kết nối lành.
func (c *Conn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.readLimit = t
	return c.applyReadLimit()
}

// wait bật hay tắt hạn của header.
func (c *Conn) wait(on bool) {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.waiting = on
	_ = c.applyReadLimit() // chỉ hỏng khi kết nối đã đóng, và lần đọc kế nói ra điều đó
}

// applyReadLimit đặt xuống dưới hạn đọc đang có hiệu lực. Người gọi giữ deadlineMu.
func (c *Conn) applyReadLimit() error {
	t := c.readLimit
	if c.waiting && (t.IsZero() || c.due.Before(t)) {
		t = c.due
	}
	return c.Conn.SetReadDeadline(t)
}

// CloseWrite đóng chiều gửi của kết nối bên dưới và để chiều đọc mở; lớp dưới không biết làm thì trả
// errors.ErrUnsupported. Phải viết ra vì net.Conn không có phương thức này, nên nhúng net.Conn là che mất nó.
func (c *Conn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return errors.ErrUnsupported
}
