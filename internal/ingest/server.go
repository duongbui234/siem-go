package ingest

import (
	"context"
	"errors"
	"fmt"
	stdlog "log"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/platform/clientaddr"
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

// newHTTPServer dựng máy chủ của cổng HTTP với mọi hạn ở trên, chỉ nói HTTP/1. TLS nằm ở listener
// của người gọi; bắt tay chịu hạn readHeaderTimeout. handshake đếm kết nối bắt tay hỏng. clients nói máy cân bằng tải
// nào được khai hộ địa chỉ người gửi (T-30): lớp đó nằm ngoài cùng, nên mọi thứ bên trong thấy địa chỉ đã thay.
func newHTTPServer(h http.Handler, clients clientaddr.Config, log *slog.Logger, handshake prometheus.Counter) *http.Server {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Server{
		Protocols:         protocols,
		Handler:           clientaddr.Handler(clients, recoverPanic(h, log)),
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          stdlog.New(serverLog{log: log, handshake: handshake}, "", 0),
	}
}

// handshakeError là đầu câu net/http ghi khi bắt tay TLS hỏng.
// TestIngest_TLSNonLoopback_T21 đỏ nếu một bản Go đổi câu này.
const handshakeError = "http: TLS handshake error"

// serverLog nhận các dòng lỗi của net/http. Bắt tay hỏng được đếm và ghi DEBUG như cửa syslog: máy
// quét trên mạng sinh rất nhiều, không được làm đầy đĩa (T-22). Lỗi khác ghi WARN.
type serverLog struct {
	log       *slog.Logger
	handshake prometheus.Counter
}

// Write thoả io.Writer cho log.Logger: mỗi lần gọi là một dòng.
func (s serverLog) Write(p []byte) (int, error) {
	msg := strings.TrimSuffix(string(p), "\n")
	if strings.HasPrefix(msg, handshakeError) {
		s.handshake.Inc()
		s.log.Debug("tls handshake rejected", logging.KeyError, msg)
	} else {
		s.log.Warn("http server error", logging.KeyError, msg)
	}
	return len(p), nil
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

// recoverPanic là lớp ngoài cùng của phần xử lý, chỉ dưới lớp thay địa chỉ người gửi: panic thành 503, vì lỗi là của siem-go và nguồn nên gửi lại. Log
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
			// Handler chỉ ghi câu trả lời ở bước cuối, nên tới đây chưa gì được gửi đi. Câu trả lời mang hình dạng của
			// giao thức theo đường dẫn, để bên gửi HEC hay OTLP hiểu là "gửi lại".
			out := outcome{}.unavailable(errors.New("panic"))
			writeAnswer(w, out, protocolFor(r.URL.Path).answer(r, out))
		}()
		h.ServeHTTP(w, r)
	})
}
