package connlimit_test

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/duongbui234/siem-go/internal/platform/connlimit"
)

// pipeListener là listener trong bộ nhớ: synctest chỉ lái được goroutine khi không cái nào chờ mạng thật.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

// Accept trả đầu phía máy chủ của kết nối kế tiếp.
func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// Close thôi nhận.
func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

// Addr trả địa chỉ giả của listener trong bộ nhớ.
func (l *pipeListener) Addr() net.Addr { return &net.UnixAddr{Name: "pipe", Net: "pipe"} }

// dial nối một kết nối mới, chặn tới khi Accept nhận nó hay listener đóng.
func (l *pipeListener) dial() (net.Conn, error) {
	server, client := net.Pipe()
	select {
	case l.conns <- server:
		return client, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// Quá trần kết nối thì kết nối kế tiếp chờ, không bị từ chối; đóng một kết nối thì nó vào; đóng listener đánh thức
// Accept đang chờ chỗ (T-22).
func TestLimitListener_T22(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		inner := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
		l := connlimit.Listener(inner, 1)
		accepted := make(chan net.Conn)
		errs := make(chan error, 1)
		// accept nhận một kết nối trong goroutine riêng và đưa nó, hay lỗi, ra kênh.
		accept := func() {
			go func() {
				c, err := l.Accept()
				if err != nil {
					errs <- err
					return
				}
				accepted <- c
			}()
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		// dial nối một client giữ kết nối tới khi bài xong.
		dial := func() {
			go func() {
				c, err := inner.dial()
				if err == nil {
					<-ctx.Done()
					_ = c.Close()
				}
			}()
		}
		accept()
		dial()
		first := <-accepted
		accept()
		dial()
		synctest.Wait()
		select {
		case <-accepted:
			t.Fatal("kết nối thứ hai được nhận khi trần là 1")
		default:
		}
		_ = first.Close()
		second := <-accepted
		_ = first.Close() // đóng hai lần không trả hai chỗ
		accept()
		synctest.Wait()
		select {
		case <-accepted:
			t.Fatal("kết nối thứ ba được nhận")
		case err := <-errs:
			t.Fatalf("Accept: %v", err)
		default:
		}
		_ = l.Close()
		if err := <-errs; !errors.Is(err, net.ErrClosed) {
			t.Errorf("Accept sau Close = %v, muốn net.ErrClosed", err)
		}
		_ = second.Close()
	})
}
