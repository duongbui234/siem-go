package loggen

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// TLSFiles là ba tệp PEM để loggen nói syslog TLS có chứng chỉ client (RFC 5425):
// chứng chỉ và khoá của nguồn, cùng CA dùng để kiểm chứng chỉ của Ingest Gateway.
// `make lab-certs` sinh bộ mẫu web-01 và db-01 trong deploy/lab/certs.
type TLSFiles struct {
	Cert string // chứng chỉ client PEM; Ingest Gateway tra nguồn theo vân tay của nó
	Key  string // khoá riêng PEM của chứng chỉ client
	CA   string // CA PEM tin cậy cho chứng chỉ máy chủ
}

// Load đọc ba tệp thành cấu hình TLS cho client. Lỗi đọc tệp hay tệp sai định dạng
// trả về ở đây, trước khi mở kết nối, để cấu hình sai dừng sớm với thông báo rõ.
func (f TLSFiles) Load() (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(f.Cert, f.Key)
	if err != nil {
		return nil, fmt.Errorf("load client certificate %s: %w", f.Cert, err)
	}
	caPEM, err := os.ReadFile(f.CA)
	if err != nil {
		return nil, fmt.Errorf("read CA %s: %w", f.CA, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("read CA %s: no PEM certificate found", f.CA)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		// RFC 5425 mục 4.2 yêu cầu ít nhất TLS 1.2; Ingest Gateway cũng không nhận thấp hơn.
		MinVersion: tls.VersionTLS12,
	}, nil
}

// Conn là kết nối syslog TLS tới Ingest Gateway, dùng làm io.Writer cho Stream.
//
// Syslog không có xác nhận ở tầng ứng dụng, nên Conn tự canh ba cách hỏng để
// loggen báo lỗi thay vì treo hay im lặng như đã gửi:
//   - máy chủ đóng kết nối hoặc từ chối chứng chỉ: goroutine đọc thấy EOF hay cảnh báo TLS;
//   - máy chủ ngừng đọc: mỗi lần ghi có hạn writeTimeout;
//   - ctx bị huỷ (Ctrl+C): lần ghi đang chặn nhả ngay.
type Conn struct {
	raw          net.Conn // socket dưới TLS: đóng thẳng khi không cần close_notify, vì tls.Conn.Close tự chờ tới 5 s
	tls          *tls.Conn
	writeTimeout time.Duration
	stopAbort    func() bool
	readerDone   chan struct{}

	// mu bảo vệ các trường dưới
	mu        sync.Mutex
	cancelled error // ctx của Dial đã huỷ (Ctrl+C): mọi lần ghi trả lỗi ngay, Close không chờ máy chủ
	readErr   error // kết quả Read của watch; khác nil nghĩa là không ghi tiếp được
	lostEarly bool  // watch kết thúc trước khi Close bắt đầu: máy chủ bỏ ta giữa chừng
	closing   bool  // Close đã bắt đầu: EOF sau đó là máy chủ đáp close_notify
	writeErr  error // lần ghi đã hỏng: tls.Conn không dùng lại được, Close bỏ bước close_notify
}

// Dial mở TCP, bắt tay TLS có chứng chỉ client với addr ("host:port"). Bắt tay bị
// huỷ theo ctx. ServerName lấy từ host nếu cfg chưa đặt, nên chứng chỉ máy chủ phải có
// SAN khớp địa chỉ dùng trong -addr (chứng chỉ lab có localhost, 127.0.0.1, ingest.lab).
func Dial(ctx context.Context, addr string, cfg *tls.Config, writeTimeout time.Duration) (*Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("parse address %q: %w", addr, err)
	}
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}
	c, err := newConn(ctx, raw, withServerName(cfg, host), writeTimeout)
	if err != nil {
		return nil, fmt.Errorf("tls handshake with %s: %w", addr, err)
	}
	return c, nil
}

// withServerName trả bản sao cfg có ServerName; không sửa cfg của người gọi.
func withServerName(cfg *tls.Config, host string) *tls.Config {
	c := cfg.Clone()
	if c.ServerName == "" {
		c.ServerName = host
	}
	return c
}

// newConn bắt tay TLS trên raw rồi chạy goroutine đọc. Tách khỏi Dial để test chạy
// được trên net.Pipe trong bong bóng synctest.
func newConn(ctx context.Context, raw net.Conn, cfg *tls.Config, writeTimeout time.Duration) (*Conn, error) {
	tc := tls.Client(raw, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close() // bắt tay hỏng thì kết nối vô dụng; lỗi bắt tay mới là lỗi cần báo
		return nil, err
	}
	c := &Conn{raw: raw, tls: tc, writeTimeout: writeTimeout, readerDone: make(chan struct{})}
	// Ctrl+C: đặt hạn đã qua để lần ghi đang chặn trả lỗi ngay thay vì chờ hết writeTimeout.
	// Ghi nhận trước rồi mới đặt hạn: Write đặt hạn mới rồi kiểm cờ, nên dù hai bên xen
	// nhau thế nào thì hạn cuối cùng vẫn là "đã qua".
	c.stopAbort = context.AfterFunc(ctx, func() {
		c.mu.Lock()
		c.cancelled = context.Cause(ctx)
		c.mu.Unlock()
		c.expireDeadline()
	})
	go c.watch()
	return c, nil
}

// expireDeadline làm mọi lần ghi đang chặn và sắp tới trả lỗi ngay.
func (c *Conn) expireDeadline() {
	_ = c.tls.SetWriteDeadline(time.Unix(1, 0)) // lỗi chỉ xảy ra khi kết nối đã đóng: không còn gì để nhả
}

// watch đọc kết nối tới khi lỗi. Máy chủ syslog không bao giờ gửi dữ liệu ứng dụng,
// nên mọi kết quả của Read (EOF, cảnh báo TLS như "bad certificate", hay byte lạ) đều
// nghĩa là kết nối không còn dùng được. Không có goroutine này thì client chỉ biết mất
// kết nối khi bộ đệm socket đầy, có thể sau hàng nghìn bản ghi đã "gửi" vào khoảng không.
func (c *Conn) watch() {
	defer close(c.readerDone)
	var buf [1]byte
	_, err := c.tls.Read(buf[:])
	if err == nil {
		err = errors.New("unexpected data from syslog server")
	}
	c.mu.Lock()
	c.readErr = err
	c.lostEarly = !c.closing
	c.mu.Unlock()
	c.expireDeadline()
}

// abortErr trả lý do không được ghi tiếp, nil nếu kết nối còn dùng được.
func (c *Conn) abortErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cancelled != nil {
		return fmt.Errorf("send aborted: %w", c.cancelled)
	}
	if c.readErr != nil {
		return fmt.Errorf("connection lost: %w", c.readErr)
	}
	return nil
}

// Write ghi p với hạn writeTimeout. Stream gọi Write qua bufio, mỗi lần tới 64 KiB.
func (c *Conn) Write(p []byte) (int, error) {
	if err := c.abortErr(); err != nil {
		return 0, err
	}
	_ = c.tls.SetWriteDeadline(time.Now().Add(c.writeTimeout)) // lỗi chỉ khi đã đóng; Write ngay dưới sẽ báo
	// Kiểm lại sau khi đặt hạn: nếu ctx huỷ hay watch kết luận mất kết nối giữa hai bước,
	// hạn vừa đặt đã ghi đè hạn "đã qua" của họ. Đặt lại để lần ghi không chặn tới writeTimeout.
	if c.abortErr() != nil {
		c.expireDeadline()
	}
	n, err := c.tls.Write(p)
	if err != nil {
		c.mu.Lock()
		c.writeErr = err
		c.mu.Unlock()
		// Lỗi gốc thường chỉ là "i/o timeout" hay "broken pipe"; lý do thật (huỷ, máy chủ
		// đóng, chứng chỉ bị từ chối) nằm ở abortErr.
		if cause := c.abortErr(); cause != nil {
			return n, fmt.Errorf("%w (write: %w)", cause, err)
		}
		return n, err
	}
	return n, nil
}

// Close kết thúc phiên theo kiểu có xác nhận: gửi close_notify rồi chờ máy chủ đóng
// phía của nó (EOF), tối đa writeTimeout. Máy chủ chỉ đóng sau khi đã đọc hết, nên EOF
// lúc này là bằng chứng duy nhất syslog cho biết bản ghi cuối đã tới. Ngược lại Close
// trả lỗi khi:
//   - kết nối đã mất trước đó (watch thấy EOF hay lỗi trước khi ta đóng);
//   - máy chủ trả cảnh báo TLS: với TLS 1.3 client xong bắt tay trước khi máy chủ kiểm
//     chứng chỉ client, nên lần gửi ngắn có thể "thành công" rồi mới nhận "bad certificate";
//   - máy chủ không đóng trong hạn.
//
// ctx đã huỷ thì bỏ bước chờ: người dùng muốn dừng ngay, và máy chủ ngừng đọc thì
// close_notify cũng chặn.
func (c *Conn) Close() error {
	c.stopAbort()
	c.mu.Lock()
	c.closing = true
	usable := c.cancelled == nil && !c.lostEarly && c.writeErr == nil
	c.mu.Unlock()

	var graceful error
	if usable {
		_ = c.tls.SetWriteDeadline(time.Now().Add(c.writeTimeout)) // lỗi chỉ khi đã đóng; CloseWrite sẽ báo
		if err := c.tls.CloseWrite(); err != nil {
			graceful = fmt.Errorf("send close_notify: %w", err)
		} else {
			timer := time.NewTimer(c.writeTimeout)
			select {
			case <-c.readerDone:
			case <-timer.C:
				graceful = errors.New("syslog server did not close the connection after close_notify")
			}
			timer.Stop()
		}
	}
	// Đóng socket thẳng, không qua tls.Conn.Close: close_notify đã gửi ở trên hoặc không
	// gửi được, và tls.Conn.Close sẽ thử gửi lại với hạn riêng 5 s. Đóng cũng nhả watch.
	closeErr := c.raw.Close()
	<-c.readerDone

	if err := c.abortCause(); err != nil {
		return err
	}
	if graceful != nil {
		return graceful
	}
	if usable {
		return closeErr
	}
	return nil
}

// abortCause là lỗi Close phải báo dựa trên kết quả của watch: mất kết nối trước khi
// đóng, hoặc sau close_notify mà máy chủ trả gì khác EOF.
func (c *Conn) abortCause() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.readErr == nil:
		return nil
	case c.lostEarly:
		return fmt.Errorf("connection lost: %w", c.readErr)
	case errors.Is(c.readErr, io.EOF), errors.Is(c.readErr, net.ErrClosed):
		// EOF: máy chủ đóng sau close_notify, đường bình thường. ErrClosed: chính ta đóng
		// (hết hạn chờ hoặc ctx huỷ); lỗi đó đã có ở graceful.
		return nil
	default:
		return fmt.Errorf("connection rejected by syslog server: %w", c.readErr)
	}
}
