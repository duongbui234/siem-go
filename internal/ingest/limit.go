package ingest

import (
	"net"
	"sync"
)

// limitListener nhận tối đa cap(slots) kết nối cùng lúc: kết nối kế tiếp nằm trong hàng đợi của hệ
// điều hành cho tới khi một kết nối đóng, nên bộ nhớ dành cho kết nối có trần (T-22). Cửa HTTP và
// cửa syslog mỗi cửa bọc listener của mình bằng một cái riêng: dùng chung một trần thì kết nối chưa
// xác thực của cửa này làm cửa kia hết chỗ. Tự viết thay vì dùng golang.org/x/net/netutil: vài chục
// dòng, và Close phải đánh thức được Accept đang chờ chỗ.
type limitListener struct {
	net.Listener
	// slots có một phần tử cho mỗi kết nối đang mở.
	slots chan struct{}
	// closed đóng khi Close được gọi.
	closed    chan struct{}
	closeOnce sync.Once
}

// newLimitListener bọc l với trần n kết nối.
func newLimitListener(l net.Listener, n int) *limitListener {
	return &limitListener{Listener: l, slots: make(chan struct{}, n), closed: make(chan struct{})}
}

// Accept chờ có chỗ rồi mới nhận, nên nó chặn khi đã đủ trần. Trả net.ErrClosed khi listener đã đóng.
func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.closed:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err //nolint:wrapcheck // net/http và acceptSyslog phân loại lỗi Accept theo giá trị gốc
	}
	return &limitConn{Conn: c, release: sync.OnceFunc(func() { <-l.slots })}, nil
}

// Close đóng listener gốc và đánh thức Accept đang chờ chỗ.
func (l *limitListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return l.Listener.Close() //nolint:wrapcheck // người gọi so net.ErrClosed
}

// limitConn trả chỗ của mình đúng một lần khi đóng.
type limitConn struct {
	net.Conn
	release func()
}

// Close đóng kết nối rồi trả chỗ.
func (c *limitConn) Close() error {
	defer c.release()
	return c.Conn.Close() //nolint:wrapcheck // người gọi so lỗi theo giá trị gốc
}
