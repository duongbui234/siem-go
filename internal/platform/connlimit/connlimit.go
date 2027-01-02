// Package connlimit đặt trần số kết nối cùng lúc cho một cổng nghe (T-22).
package connlimit

import (
	"errors"
	"net"
	"sync"
)

// listener nhận tối đa cap(slots) kết nối cùng lúc: kết nối kế tiếp nằm trong hàng đợi của hệ điều hành cho tới khi
// một kết nối đóng, nên bộ nhớ dành cho kết nối có trần. Tự viết thay vì dùng golang.org/x/net/netutil: vài chục dòng,
// và Close phải đánh thức được Accept đang chờ chỗ.
type listener struct {
	net.Listener
	// slots có một phần tử cho mỗi kết nối đang mở.
	slots chan struct{}
	// closed đóng khi Close được gọi.
	closed    chan struct{}
	closeOnce sync.Once
}

// Listener bọc l với trần n kết nối, n phải dương. Mỗi cổng bọc listener của mình bằng một cái riêng: dùng chung một
// trần thì kết nối chưa xác thực của cổng này làm cổng kia hết chỗ. Cổng chạy TLS thì bọc TLS ở ngoài cái trả về, để
// kết nối đang bắt tay cũng được tính. Accept và Close của kết quả gọi đồng thời được.
func Listener(l net.Listener, n int) net.Listener {
	return &listener{Listener: l, slots: make(chan struct{}, n), closed: make(chan struct{})}
}

// Accept chờ có chỗ rồi mới nhận, nên nó chặn khi đã đủ trần. Trả net.ErrClosed khi listener đã đóng.
func (l *listener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.closed:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err //nolint:wrapcheck // net/http và vòng nhận syslog phân loại lỗi Accept theo giá trị gốc
	}
	return &conn{Conn: c, release: sync.OnceFunc(func() { <-l.slots })}, nil
}

// Close đóng listener gốc và đánh thức Accept đang chờ chỗ.
func (l *listener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return l.Listener.Close() //nolint:wrapcheck // người gọi so net.ErrClosed
}

// conn trả chỗ của mình đúng một lần khi đóng.
type conn struct {
	net.Conn
	release func()
}

// Close đóng kết nối rồi trả chỗ.
func (c *conn) Close() error {
	defer c.release()
	return c.Conn.Close() //nolint:wrapcheck // người gọi so lỗi theo giá trị gốc
}

// CloseWrite đóng chiều gửi và để chiều đọc mở; chỗ vẫn bị chiếm tới Close, vì kết nối vẫn còn. Lớp dưới không biết làm
// thì trả errors.ErrUnsupported. Phải viết ra: net.Conn không có phương thức này, nên nhúng nó là che mất CloseWrite của
// *net.TCPConn với mọi lớp ở trên.
func (c *conn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite() //nolint:wrapcheck // người gọi so lỗi theo giá trị gốc
	}
	return errors.ErrUnsupported
}
