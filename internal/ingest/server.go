package ingest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"sync"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Các hạn và trần của cổng HTTP (LLD 03 mục 3.8 và 5). Chúng chặn client gửi nhỏ giọt và kết nối
// bỏ không trước khi ta cấp gì cho chúng (T-22); con số chưa đo, trừ khi ghi khác.
const (
	readHeaderTimeout = 5 * time.Second
	// readTimeout là hạn đọc cả yêu cầu; quá hạn khi đang đọc thân là 408.
	readTimeout = 30 * time.Second
	// writeTimeout tính từ lúc đọc xong header: đủ cho thân chậm nhất cộng ackTimeout.
	writeTimeout       = 45 * time.Second
	idleTimeout        = 60 * time.Second
	maxHeaderBytes     = 16 << 10
	maxHTTPConnections = 1024
	// httpDrain là hạn chờ các yêu cầu đang xử lý khi tắt: lô đang chờ Kafka được chờ nốt
	// ackTimeout, cộng thời gian ghi câu trả lời.
	httpDrain = ackTimeout + 5*time.Second
)

// newHTTPServer dựng máy chủ của cổng HTTP với mọi hạn ở trên. Không bật TLS nên chỉ nói HTTP/1.
func newHTTPServer(h http.Handler, log *slog.Logger) *http.Server {
	return &http.Server{
		Handler:           recoverPanic(h, log),
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
}

// serveHTTP phục vụ l tới khi ctx bị huỷ rồi tắt êm: thôi nhận kết nối, chờ yêu cầu đang xử lý tối
// đa httpDrain, quá thì cắt. Trả lỗi chỉ khi cổng chết mà không ai yêu cầu tắt. Chặn tới lúc mọi
// kết nối rảnh đã đóng.
func serveHTTP(ctx context.Context, srv *http.Server, l net.Listener, log *slog.Logger) error {
	served := make(chan error, 1)
	go func() { served <- srv.Serve(l) }()
	select {
	case err := <-served:
		return fmt.Errorf("serve http ingest: %w", err)
	case <-ctx.Done():
	}
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), httpDrain)
	defer cancel()
	if err := srv.Shutdown(stopCtx); err != nil {
		_ = srv.Close() // quá hạn: cắt nốt kết nối còn treo để handler thoát
		log.WarnContext(ctx, "http ingest drain timed out", logging.KeyError, err)
	}
	// Serve đã thoát vì Shutdown thì trả ErrServerClosed; lỗi khác là cổng hỏng đúng lúc tắt.
	if err := <-served; !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve http ingest: %w", err)
	}
	return nil
}

// recoverPanic là lớp ngoài cùng: panic thành 503, vì lỗi là của siem-go và nguồn nên gửi lại. Log
// ghi stack, KHÔNG ghi giá trị panic: nó có thể chép nội dung log (T-17). http.ErrAbortHandler được
// ném tiếp, đó là cách net/http cắt một kết nối.
func recoverPanic(h http.Handler, log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			v := recover()
			if v == nil {
				return
			}
			if err, ok := v.(error); ok && errors.Is(err, http.ErrAbortHandler) {
				panic(v)
			}
			log.ErrorContext(r.Context(), "panic in http ingest handler", logging.KeyStack, string(debug.Stack()))
			// Handler chỉ ghi câu trả lời ở bước cuối, nên tới đây chưa gì được gửi đi.
			writeReply(w, reply{}.unavailable(errors.New("panic")))
		}()
		h.ServeHTTP(w, r)
	})
}

// limitListener nhận tối đa cap(slots) kết nối cùng lúc: kết nối kế tiếp nằm trong hàng đợi của hệ
// điều hành cho tới khi một kết nối đóng, nên bộ nhớ dành cho kết nối có trần (T-22). Tự viết thay
// vì dùng golang.org/x/net/netutil: vài chục dòng, và Close phải đánh thức được Accept đang chờ chỗ.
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

// Accept chờ có chỗ rồi mới nhận. Trả net.ErrClosed khi listener đã đóng.
func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.closed:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err //nolint:wrapcheck // net/http phân loại lỗi Accept theo giá trị gốc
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
	return c.Conn.Close() //nolint:wrapcheck // net/http so lỗi theo giá trị gốc
}
