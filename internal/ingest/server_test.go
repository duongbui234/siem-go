package ingest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/ingest/publish"
	"github.com/duongbui234/siem-go/internal/platform/clientaddr"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/platform/tlsconf"
)

// pipeListener là listener trong bộ nhớ: synctest chỉ lái được đồng hồ khi không goroutine nào chờ
// mạng thật.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

// newPipeListener tạo listener chưa có kết nối nào.
func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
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

// Addr trả địa chỉ giả.
func (l *pipeListener) Addr() net.Addr { return &net.UnixAddr{Name: "pipe", Net: "pipe"} }

// dial mở một kết nối mới, trả đầu phía client; lỗi khi listener đã đóng.
func (l *pipeListener) dial() (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.conns <- server:
		return client, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// serveDoor chạy cổng HTTP của d trên listener trong bộ nhớ, như Gateway.Run làm; hàm trả về chờ
// máy chủ tắt xong. Bài phải gọi nó trước khi thoát khỏi synctest.
func serveDoor(t *testing.T, d *door) (l *pipeListener, stop func()) {
	t.Helper()
	l = newPipeListener()
	served := make(chan error, 1)
	go func() { served <- serveHTTP(d.ctx, d.server(), l, d.log) }()
	return l, func() {
		t.Helper()
		d.shutdown()
		if err := <-served; err != nil {
			t.Errorf("serveHTTP: %v", err)
		}
	}
}

// server dựng máy chủ của d như Gateway.Run làm.
func (d *door) server() *http.Server {
	return newHTTPServer(d.httpDoor, clientaddr.Config{}, d.log, d.m.rejected.WithLabelValues(reasonHandshake))
}

// send mở một kết nối và ghi raw lên đó.
func send(t *testing.T, l *pipeListener, raw string) net.Conn {
	t.Helper()
	c, err := l.dial()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if _, err := io.WriteString(c, raw); err != nil {
		t.Fatal(err)
	}
	return c
}

// answered đọc câu trả lời trên c, mã trả về là 0 khi máy chủ đóng kết nối mà không nói gì.
func answered(t *testing.T, c net.Conn) <-chan int {
	t.Helper()
	code := make(chan int, 1)
	go func() {
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			code <- 0
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		code <- resp.StatusCode
	}()
	return code
}

// head là phần header của một lô đúng với thân dài n byte.
func head(n string) string {
	return "POST /ingest HTTP/1.1\r\nHost: siem\r\nAuthorization: Bearer " + bastionToken + "\r\nContent-Length: " + n + "\r\n\r\n"
}

// slowHEC và slowOTLP là yêu cầu khai 100 byte thân mà chỉ gửi 3, ở hai cửa còn lại.
const (
	slowHEC = "POST /services/collector/event HTTP/1.1\r\nHost: siem\r\nAuthorization: Splunk " + bastionToken +
		"\r\nContent-Length: 100\r\n\r\nabc"
	slowOTLP = "POST /v1/logs HTTP/1.1\r\nHost: siem\r\nAuthorization: Bearer " + bastionToken +
		"\r\nContent-Type: application/x-protobuf\r\nContent-Length: 100\r\n\r\nabc"
)

// TestIngest_ForwardedForFromStranger_T30: đi qua đúng máy chủ mà Gateway.Run dựng, địa chỉ trong bản ghi và trong log
// chỉ đổi khi yêu cầu tới từ máy cân bằng tải đã khai, và khi đó chỉ theo phần do nó viết. Người lạ gửi cùng header đó,
// hay không khai proxy nào, thì địa chỉ là của kết nối. Nguồn luôn là của token (INV-03).
func TestIngest_ForwardedForFromStranger_T30(t *testing.T) {
	t.Parallel()
	const proxy, stranger = "172.31.86.11:39518", "172.31.86.99:40000"
	lb := []netip.Prefix{netip.MustParsePrefix("172.31.86.11/32")}
	tests := []struct {
		name    string
		trusted []netip.Prefix
		peer    string
		sent    []string
		want    string
		invalid float64
	}{
		{name: "nơi chưa khai", trusted: lb, peer: stranger, sent: []string{"192.0.2.7"}, want: stranger},
		{name: "không khai proxy nào", peer: proxy, sent: []string{"192.0.2.7"}, want: proxy},
		{name: "qua proxy", trusted: lb, peer: proxy, sent: []string{"192.0.2.7"}, want: "192.0.2.7:0"},
		{name: "qua proxy, người gửi tự đặt header", trusted: lb, peer: proxy, sent: []string{"9.9.9.9", "192.0.2.7"}, want: "192.0.2.7:0"},
		{name: "proxy quên đặt header: vẫn nhận log", trusted: lb, peer: proxy, want: proxy, invalid: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := newDoor(t, publish.Limits{})
			d.kafka.auto = true
			clients := clientaddr.Config{Trusted: tt.trusted, Invalid: d.m.forwardedInvalid, Log: d.log}
			srv := newHTTPServer(d.httpDoor, clients, d.log, d.m.rejected.WithLabelValues(reasonHandshake))

			r := call{header: keyed("b-1"), body: "một\n"}.request(t.Context())
			r.RemoteAddr = tt.peer
			for _, v := range tt.sent {
				r.Header.Add("X-Forwarded-For", v)
			}
			w := httptest.NewRecorder()
			srv.Handler.ServeHTTP(w, r)
			if w.Code != http.StatusOK {
				t.Fatalf("trả %d %s", w.Code, w.Body)
			}

			recs := d.kafka.sent(t)
			if len(recs) != 1 || recs[0].GetPeerAddr() != tt.want || recs[0].GetSourceId() != "bastion" {
				t.Errorf("bản ghi %v, muốn một bản của bastion mang peer_addr %q", recs, tt.want)
			}
			if logs := d.logs.String(); !strings.Contains(logs, `"addr":"`+tt.want+`"`) || strings.Contains(logs, "9.9.9.9") {
				t.Errorf("log phải mang địa chỉ %q:\n%s", tt.want, logs)
			}
			if got := counter(t, d.reg, "siem_ingest_forwarded_invalid_total"); got != tt.invalid {
				t.Errorf("số đo header hỏng = %v, muốn %v", got, tt.invalid)
			}
		})
	}
}

// Client nhỏ giọt bị cắt: header sau 5 giây, không câu trả lời; thân sau 30 giây, 408 và chỗ đã
// giữ được trả (T-22). Ở cửa HEC và OTLP cùng ca đó là 503, vì bên gửi bỏ lô khi gặp 408: exporter
// otlphttp của Collector chỉ gửi lại 429, 502, 503, 504.
func TestIngest_SlowBody_T22(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		sent string
		code int
		at   time.Duration
	}{
		{name: "header không bao giờ xong", sent: "POST /ingest HTTP/1.1\r\nHost: siem\r\n", code: 0, at: readHeaderTimeout},
		{name: "thân không bao giờ xong", sent: head("100") + "abc", code: http.StatusRequestTimeout, at: readTimeout},
		{name: "HEC: thân không bao giờ xong", sent: slowHEC, code: http.StatusServiceUnavailable, at: readTimeout},
		{name: "OTLP: thân không bao giờ xong", sent: slowOTLP, code: http.StatusServiceUnavailable, at: readTimeout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				d := newDoor(t, publish.Limits{})
				l, stop := serveDoor(t, d)
				start := time.Now()
				code := <-answered(t, send(t, l, tt.sent))
				if elapsed := time.Since(start); code != tt.code || elapsed != tt.at {
					t.Errorf("mã %d sau %v, muốn %d sau %v", code, elapsed, tt.code, tt.at)
				}
				stop()
				all, err := d.pub.Admit("bastion", publish.DefaultTotalQueueBytes)
				if err != nil {
					t.Fatalf("chỗ còn bị giữ: %v", err)
				}
				all.Close()
			})
		})
	}
}

// Lúc cổng đóng: thân đang đọc dở có thêm bodyGrace rồi nhận 503, yêu cầu đang chờ Kafka được chờ nốt và vẫn 200, và
// không kết nối mới nào được nhận (LLD 03 mục 3.8, LLD 15c mục 3.5).
func TestIngest_GracefulStop(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := newDoor(t, publish.Limits{})
		l, stop := serveDoor(t, d)
		waitingKafka := answered(t, send(t, l, head("1")+"a"))
		halfRead := answered(t, send(t, l, head("100")+"abc"))
		synctest.Wait()

		start := time.Now()
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			stop()
		}()
		if code := <-halfRead; code != http.StatusServiceUnavailable || time.Since(start) != bodyGrace {
			t.Errorf("đang đọc dở: mã %d sau %v, muốn 503 sau %v", code, time.Since(start), bodyGrace)
		}
		synctest.Wait()
		select {
		case code := <-waitingKafka:
			t.Fatalf("đang chờ Kafka: trả %d khi Kafka chưa trả lời", code)
		default:
		}
		if _, err := l.dial(); !errors.Is(err, net.ErrClosed) {
			t.Errorf("kết nối mới lúc đang tắt: %v, muốn bị từ chối", err)
		}
		d.kafka.answer(t, 1, nil)
		if code := <-waitingKafka; code != http.StatusOK {
			t.Errorf("đang chờ Kafka: mã %d, muốn 200", code)
		}
		<-stopped
	})
}

// TestIngest_SlowBodyAtShutdown: thân đang đọc dở lúc cổng đóng. Tới đủ trong bodyGrace thì lô đi hết đường như mọi lô khác và
// được 200, kể cả khi Kafka trả lời sau mốc bodyGrace: hạn đọc đặt lúc đóng phải được gỡ, không thì net/http tưởng client đã
// đi và huỷ lời chờ Kafka. Không tới đủ thì 503 đúng ở mốc đó, nên bên gửi nhỏ giọt không giữ được tiến trình (T-22), và
// không bản ghi nào của nó tới Kafka.
func TestIngest_SlowBodyAtShutdown(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		rest   time.Duration // phần còn lại của thân tới sau ngần này; 0 là không bao giờ
		kafka  time.Duration // Kafka xác nhận sau khi nhận lô ngần này
		code   int
		at     time.Duration
		copies int // số bản ghi tới Kafka
	}{
		{name: "xong ở giây 2", rest: 2 * time.Second, code: http.StatusOK, at: 2 * time.Second, copies: 1},
		{name: "xong ở giây 2, Kafka trả lời ở giây 7", rest: 2 * time.Second, kafka: 5 * time.Second, code: http.StatusOK, at: 7 * time.Second, copies: 1},
		{name: "xong ở giây 4, quá hạn", rest: 4 * time.Second, code: http.StatusServiceUnavailable, at: bodyGrace},
		{name: "không bao giờ xong", code: http.StatusServiceUnavailable, at: bodyGrace},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				d := newDoor(t, publish.Limits{})
				l, stop := serveDoor(t, d)
				c := send(t, l, head("6")+"abc")
				code := answered(t, c)
				synctest.Wait()

				start := time.Now()
				type reply struct {
					code int
					at   time.Duration
				}
				got := make(chan reply, 1)
				go func() {
					c := <-code
					got <- reply{code: c, at: time.Since(start)}
				}()
				stopped := make(chan struct{})
				go func() {
					defer close(stopped)
					stop()
				}()
				if tt.rest > 0 {
					time.Sleep(tt.rest)
					_, _ = io.WriteString(c, "def") // quá hạn thì máy chủ đã đóng: lỗi ghi là điều mong đợi
					synctest.Wait()
				}
				if tt.copies > 0 {
					time.Sleep(tt.kafka)
					synctest.Wait()
					d.kafka.answer(t, 1, nil)
				}
				if g := <-got; g.code != tt.code || g.at != tt.at {
					t.Errorf("mã %d sau %v, muốn %d sau %v", g.code, g.at, tt.code, tt.at)
				}
				<-stopped
				if n := len(d.kafka.sent(t)); n != tt.copies {
					t.Errorf("%d bản ghi tới Kafka, muốn %d", n, tt.copies)
				}
			})
		})
	}
}

// deadlineRecorder là ResponseWriter ghi lại mọi lần đặt hạn đọc. Lần đặt một hạn thật mất một mili giây, lần gỡ thì không:
// người gỡ mà không chờ lần đặt xong sẽ bị nó đè lên.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	mu   sync.Mutex
	sets []time.Time
}

// SetReadDeadline là phép mà http.ResponseController tìm trên ResponseWriter.
func (w *deadlineRecorder) SetReadDeadline(at time.Time) error {
	if !at.IsZero() {
		time.Sleep(time.Millisecond)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.sets = append(w.sets, at)
	return nil
}

// stopAtEOF là thân đọc được một lần, và lệnh đóng cổng tới đúng lúc byte cuối vừa đọc xong.
type stopAtEOF struct {
	data string
	stop func()
}

// Read trả cả data cùng io.EOF.
func (b *stopAtEOF) Read(p []byte) (int, error) {
	b.stop()
	return copy(p, b.data), io.EOF
}

// TestIngest_ShutdownAsBodyEnds: cổng đóng đúng lúc thân vừa đọc xong, khi hàm đặt hạn và handler chạy song song. Sau khi
// thân đã đủ thì không được còn hạn đọc nào: còn là net/http đọc thử kết nối gặp hạn, tưởng client đã đi, và một lô Kafka
// đã ghi bị trả 503. Gọi thẳng handler, vì khe này hẹp tới mức qua kết nối thật thì hầu như không bao giờ trúng.
func TestIngest_ShutdownAsBodyEnds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := newDoor(t, publish.Limits{})
		d.kafka.auto = true
		r := call{body: "abc"}.request(t.Context())
		r.Body = io.NopCloser(&stopAtEOF{data: "abc", stop: d.shutdown})
		w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		d.ServeHTTP(w, r)
		synctest.Wait()
		if w.Code != http.StatusOK {
			t.Errorf("mã %d, muốn 200: thân đã tới đủ và Kafka đã xác nhận", w.Code)
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		if len(w.sets) != 2 || w.sets[0].IsZero() || !w.sets[1].IsZero() {
			t.Errorf("các lần đặt hạn đọc %v, muốn một hạn rồi một lần gỡ", w.sets)
		}
	})
}

// Client đóng chiều gửi rồi vẫn đọc: net/http coi là client đã đi và huỷ context của yêu cầu.
// Handler trả về mà không ghi gì thì net/http tự gửi "200 OK" rỗng, tức là hứa "đã bền" cho một lô
// Kafka chưa xác nhận (INV-01). Câu trả lời phải là 503. Dùng TCP thật, ngoài synctest, vì
// net.Pipe không đóng được một chiều.
func TestIngest_HalfClosedClientNeverGets200_INV01(t *testing.T) {
	t.Parallel()
	d := newDoor(t, publish.Limits{})
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- serveHTTP(d.ctx, d.server(), l, d.log) }()
	defer func() {
		d.shutdown()
		if err := <-served; err != nil {
			t.Errorf("serveHTTP: %v", err)
		}
	}()

	var dialer net.Dialer
	c, err := dialer.DialContext(t.Context(), "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if _, err := io.WriteString(c, head("1")+"a"); err != nil {
		t.Fatal(err)
	}
	half, ok := c.(*net.TCPConn)
	if !ok {
		t.Fatalf("kết nối kiểu %T, muốn TCP", c)
	}
	if err := half.CloseWrite(); err != nil {
		t.Fatal(err)
	}

	if code := <-answered(t, c); code != http.StatusServiceUnavailable {
		t.Errorf("mã %d khi Kafka chưa xác nhận, muốn 503", code)
	}
	if n := counter(t, d.reg, "siem_ingest_client_gone_total"); n != 1 {
		t.Errorf("client_gone_total = %v, muốn 1", n)
	}
}

// Sau lớp TLS thì các hạn vẫn như cũ: thân nhỏ giọt là 408, và lúc tắt thân đang đọc dở nhận 503
// sau bodyGrace. Đặt hạn đọc trên kết nối TLS không làm hỏng chiều ghi.
func TestIngest_SlowBodyOverTLS_T22(t *testing.T) {
	t.Parallel()
	pki := testkit.NewPKI(t)
	pair := pki.Server(t)
	cert, err := tls.LoadX509KeyPair(pair.CertFile, pair.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		stop bool // tắt cổng trong lúc thân đang đọc dở
		code int
		at   time.Duration
	}{
		{name: "thân không bao giờ xong", code: http.StatusRequestTimeout, at: readTimeout},
		{name: "tắt khi đang đọc dở", stop: true, code: http.StatusServiceUnavailable, at: bodyGrace},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				d := newDoor(t, publish.Limits{})
				l := newPipeListener()
				served := make(chan error, 1)
				go func() {
					served <- serveHTTP(d.ctx, d.server(), tls.NewListener(l, tlsconf.HTTP(cert)), d.log)
				}()
				raw, err := l.dial()
				if err != nil {
					t.Fatal(err)
				}
				// Đồng hồ giả bắt đầu năm 2000 nên chứng chỉ "chưa tới hạn": bài này không kiểm chuỗi.
				// Tắt session ticket để net.Pipe (không đệm) không kẹt hai chiều ghi sau bắt tay.
				c := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, SessionTicketsDisabled: true, MinVersion: tls.VersionTLS12}) //nolint:gosec // G402: xem trên
				t.Cleanup(func() { _ = raw.Close() })
				start := time.Now()
				if _, err := io.WriteString(c, head("100")+"abc"); err != nil {
					t.Fatal(err)
				}
				code := answered(t, c)
				synctest.Wait()
				if tt.stop {
					d.shutdown()
				}
				if got, elapsed := <-code, time.Since(start); got != tt.code || elapsed != tt.at {
					t.Errorf("mã %d sau %v, muốn %d sau %v", got, elapsed, tt.code, tt.at)
				}
				_ = raw.Close()
				d.shutdown()
				if err := <-served; err != nil {
					t.Errorf("serveHTTP: %v", err)
				}
			})
		})
	}
}

// Người lạ gửi header PROXY vào một cửa syslog thật nhiều lần: lần nào cũng đếm, nhưng log WARN chỉ một dòng mỗi phút cho
// mỗi cửa (T-22), có địa chỉ của nó và không có byte nào của header. Không khai proxy nào thì cũng vậy (T-30).
func TestSyslog_StrangerProxyHeader_T30(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer // chỉ goroutine của bài ghi: wrapSyslog báo ngay trong lời gọi Read
		g := &Gateway{log: slog.New(slog.NewTextHandler(&logs, nil)), m: newMetrics(), syslogLimit: 100}
		reg := prometheus.NewRegistry()
		if err := g.m.register(reg); err != nil {
			t.Fatal(err)
		}
		inner := newPipeListener()
		l := g.wrapSyslog(inner, doorSyslogTCP)
		const header = "\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c\xc0\x00\x02\x07\xac\x1f\x56\x15\x9c\x41\x19\x72"
		for range 2 {
			for range 3 {
				go func() {
					c, err := inner.dial()
					if err != nil {
						return
					}
					_, _ = c.Write([]byte(header)) // hỏng giữa chừng: cửa đóng sau 12 byte
				}()
				c, err := l.Accept()
				if err != nil {
					t.Fatal(err)
				}
				if n, err := c.Read(make([]byte, 64)); n != 0 || err == nil {
					t.Errorf("Read = %d, %v, muốn 0 byte và lỗi", n, err)
				}
			}
			time.Sleep(strangerLogEvery)
		}
		if n := counter(t, reg, "siem_ingest_proxy_rejected_total", doorSyslogTCP, "stranger"); n != 6 {
			t.Errorf("siem_ingest_proxy_rejected_total = %v, muốn 6", n)
		}
		if n := strings.Count(logs.String(), "level=WARN"); n != 2 || strings.Contains(logs.String(), "QUIT") {
			t.Errorf("%d dòng WARN, muốn 2 (hai phút) và không có byte của header:\n%s", n, logs.String())
		}
		if !strings.Contains(logs.String(), "addr=") || !strings.Contains(logs.String(), "door=syslog_tcp") {
			t.Errorf("WARN thiếu địa chỉ hay cửa:\n%s", logs.String())
		}
	})
}

// Trần của cửa syslog tính cả kết nối đang bắt tay, và không kết nối dở hay việc tắt nào giữ chỗ mãi
// (T-22, TD-29). Bài chạy vòng nhận thật trên listener trong bộ nhớ, theo đồng hồ giả; client không
// gửi byte nào nên bắt tay không bao giờ xong và không cần chứng chỉ. Kết nối đã xác thực thì ở
// TestSyslog_ConnectionLimit_T22.
func TestSyslog_HalfHandshakeAndStop_T22(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		stop bool // tắt cổng khi client thứ hai còn đang chờ chỗ
		at   time.Duration
	}{
		{name: "bắt tay dở trả chỗ khi quá hạn", at: handshakeTimeout},
		{name: "tắt không chờ bắt tay dở", stop: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				g := &Gateway{
					log:         slog.New(slog.DiscardHandler),
					m:           newMetrics(),
					syslogTLS:   &tls.Config{MinVersion: tls.VersionTLS12},
					syslogLimit: 1,
				}
				reg := prometheus.NewRegistry()
				if err := g.m.register(reg); err != nil {
					t.Fatal(err)
				}
				inner := newPipeListener()
				l := g.syslogListener(inner)
				ctx, cancel := context.WithCancelCause(t.Context())
				var wg sync.WaitGroup
				wg.Go(func() { g.acceptSyslog(ctx, l, &wg, cancel, g.serve) })
				stop := func() {
					cancel(nil)
					_ = l.Close() // Run đóng listener khi ctx huỷ
					wg.Wait()
				}
				defer stop()

				first, err := inner.dial()
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = first.Close() }()
				start := time.Now()
				type dialed struct {
					conn  net.Conn
					err   error
					after time.Duration
				}
				second := make(chan dialed, 1)
				go func() {
					c, err := inner.dial()
					second <- dialed{conn: c, err: err, after: time.Since(start)}
				}()
				synctest.Wait()
				select {
				case <-second:
					t.Fatal("kết nối thứ hai được nhận khi trần là 1")
				default:
				}
				if n := counter(t, reg, "siem_syslog_connections"); n != 1 {
					t.Errorf("siem_syslog_connections = %v, muốn 1", n)
				}

				if tt.stop {
					stop()
					if elapsed := time.Since(start); elapsed != tt.at {
						t.Errorf("tắt mất %v, muốn %v", elapsed, tt.at)
					}
					if n := counter(t, reg, "siem_syslog_connections"); n != 0 {
						t.Errorf("sau khi tắt còn %v kết nối", n)
					}
				}
				got := <-second
				if tt.stop {
					// Lúc tắt, chỗ của kết nối dở có thể được trả trước khi listener kịp đóng, nên client
					// đang chờ hoặc bị từ chối, hoặc được nhận rồi bị đóng ngay. Mã không hứa thứ tự nào;
					// điều phải đúng là nó không bị giữ lại.
					if got.err != nil {
						if !errors.Is(got.err, net.ErrClosed) {
							t.Errorf("client đang chờ lúc tắt: %v, muốn bị từ chối", got.err)
						}
						return
					}
					defer func() { _ = got.conn.Close() }()
					if _, err := got.conn.Read(make([]byte, 1)); err == nil {
						t.Error("client được nhận lúc tắt mà kết nối không bị đóng")
					}
					return
				}
				if got.err != nil || got.after != tt.at {
					t.Fatalf("client thứ hai: lỗi %v sau %v, muốn vào sau %v", got.err, got.after, tt.at)
				}
				defer func() { _ = got.conn.Close() }()
				// Chỗ được trả trước khi serve đếm xong: quá hạn thì crypto/tls tự đóng kết nối từ
				// goroutine riêng của nó, nên client thứ hai có thể vào khi serve còn đang chạy. Chờ
				// mọi goroutine đứng lại rồi mới đọc bộ đếm.
				synctest.Wait()
				if n := counter(t, reg, "siem_ingest_rejected_total"); n != 1 {
					t.Errorf("siem_ingest_rejected_total = %v, muốn 1 lần bắt tay quá hạn", n)
				}
			})
		})
	}
}
