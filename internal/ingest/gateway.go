// Package ingest là target ingest (ADR-0005): nhận log qua hai cửa, gắn nguồn từ danh tính kết nối,
// ghi RawRecord vào ingest.raw và chỉ đếm là đã nhận sau khi Kafka xác nhận.
//
//   - POST /ingest với token (http.go): 200 nghĩa là cả lô đã bền; không được thì nguồn gửi lại. Chạy
//     TLS khi khai chứng chỉ, HTTP thường trên loopback khi không.
//   - syslog qua TLS có chứng chỉ client (conn.go), chỉ mở khi khai client_ca: không có Ack, sức ép
//     ngược là ngừng đọc socket.
//   - syslog TCP thường (plain.go), chỉ mở khi khai syslog_tcp_addr: danh tính là địa chỉ đã khai,
//     một danh tính yếu; cùng vòng đọc với cửa TLS.
package ingest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/ingest/identity"
	"github.com/duongbui234/siem-go/internal/ingest/publish"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

const (
	// handshakeTimeout giới hạn bắt tay TLS, để kết nối mở rồi im không giữ goroutine mãi
	// (T-22; con số chưa đo).
	handshakeTimeout = 10 * time.Second
	// stallAfter: Kafka không trả kết quả nào quá ngần này khi có bản ghi chờ thì /readyz ghi
	// kafka "down".
	stallAfter = 30 * time.Second
	// drainTimeout là hạn của cả phần tắt, tính từ lúc được yêu cầu: hai cửa ngừng và producer xả
	// hàng đợi. Nhỏ hơn shutdown_timeout mặc định 30 s.
	drainTimeout = 20 * time.Second
	// acceptBackoff là thời gian chờ trước khi Accept lại sau lỗi tạm (hết file descriptor).
	acceptBackoff = 100 * time.Millisecond
	// produceLinger là thời gian producer chờ gom lô. Dài hơn mặc định vì một kết nối gửi liên tục
	// thì lô to đỡ tốn yêu cầu, còn syslog không có Ack nên nguồn không thấy độ trễ này.
	produceLinger = 20 * time.Millisecond
	// maxSyslogConnections là trần số kết nối cùng lúc của một cửa syslog (TLS và TCP thường đếm riêng), kể cả kết nối
	// đang bắt tay
	// (T-22). Cùng số với cửa HTTP. Nguồn syslog giữ kết nối lâu, nên đây cũng là trần số nguồn gửi
	// cùng lúc vào một bản ingest; con số chưa đo.
	maxSyslogConnections = 1024
	// maxBufferedRecords đủ lớn để trần byte, không phải trần số bản ghi, là thứ chạm trước.
	maxBufferedRecords = 1 << 20
	// minProducerBufferBytes đủ cho bản ghi Kafka của một lô HTTP lớn nhất: thân 4 MiB cộng phong bì
	// của 10.000 dòng, chưa tới 8 MiB. Đặt total_queue_bytes nhỏ hơn thì lô đó vẫn được nhận khi
	// đang rảnh, và producer không được từ chối nó.
	minProducerBufferBytes = 16 << 20
)

// Gateway là target ingest.
type Gateway struct {
	log       *slog.Logger
	install   uuid.UUID
	addr      string // của syslog TLS
	tcpAddr   string // của syslog TCP thường; rỗng nghĩa là không mở
	httpAddr  string // của POST /ingest
	gatewayID string
	// syslogTLS nil nghĩa là không mở cửa syslog; httpTLS nil nghĩa là cửa HTTP không có TLS.
	syslogTLS, httpTLS *tls.Config
	// syslogLimit là maxSyslogConnections; chỉ test hạ nó xuống, trước khi gọi Run.
	syslogLimit int
	dir         identity.Directory
	producer    *kafkax.Producer
	// fill đo hàng đợi ingest.raw. Cả hai cửa hỏi nó trước khi nhận thêm, để Kafka không bao giờ phải xoá
	// phần normalizer chưa đọc (INV-01).
	fill *kafkax.Fill
	// ready là kafka.Ready: chưa đóng thì chưa kết nối nào được đọc.
	ready <-chan struct{}
	pub   *publish.Publisher
	m     metrics
	// địa chỉ đang nghe của các cửa, đặt trong Run
	bound, boundTCP, boundHTTP atomic.Pointer[net.Addr]
}

// ErrNoFill là lỗi tạo target khi thiếu phép đo hàng đợi: lỗi ghép target, không phải cấu hình. Chạy
// thiếu nó thì không ai biết hàng đợi sắp đầy.
var ErrNoFill = errors.New("ingest queue measurement missing")

// New tạo gateway từ cấu hình: đọc chứng chỉ và CA ingest nếu khai, tạo producer. dir trả lời danh
// tính nào thuộc nguồn nào; fill đo hàng đợi của topic, bắt buộc, và Run chạy nó. Chưa mở cổng: cổng
// dịch vụ mở trong Run, sau cổng quản trị (quy-tac-code mục 6).
func New(_ context.Context, ic config.Ingest, install uuid.UUID, kafka kafkax.Config, topic string, fill *kafkax.Fill, dir identity.Directory, log *slog.Logger, reg prometheus.Registerer) (*Gateway, error) {
	if fill == nil {
		return nil, ErrNoFill
	}
	var missing []error
	if ic.HTTPAddr == "" { // rỗng là nghe mọi địa chỉ, cổng ngẫu nhiên
		missing = append(missing, errors.New("ingest.http_addr is required for ingest"))
	}
	if len(kafka.Brokers) == 0 {
		missing = append(missing, errors.New("kafka.brokers is required for ingest"))
	}
	if err := errors.Join(missing...); err != nil {
		return nil, err
	}
	syslogTLS, httpTLS, err := loadTLS(ic)
	if err != nil {
		return nil, err
	}
	gatewayID := ic.GatewayID
	if gatewayID == "" {
		if gatewayID, err = os.Hostname(); err != nil {
			return nil, fmt.Errorf("gateway id from hostname: %w", err)
		}
	}
	limits := publish.Limits{PerSource: ic.QueueBytes, Total: ic.TotalQueueBytes}.WithDefaults()
	// publish đếm mỗi dòng nhiều hơn số byte franz-go đếm (thêm publish.LineOverhead), nên trần của
	// franz-go đặt bằng trần chung: publish chặn trước, franz-go không bao giờ phải chặn hay từ chối.
	// Ngoại lệ là lô duy nhất được publish nhận dù to hơn trần chung, nên không đặt dưới
	// minProducerBufferBytes.
	producer, err := kafkax.NewProducer(kafka, kafkax.Linger(produceLinger),
		kafkax.BufferLimit(int(max(limits.Total, minProducerBufferBytes)), maxBufferedRecords), fill.Hook())
	if err != nil {
		return nil, err
	}
	pub, err := publish.New(producer, topic, limits, reg)
	if err != nil {
		producer.Close()
		return nil, err
	}
	fill.CountHeld(pub.Held)
	m := newMetrics()
	if err := m.register(reg); err != nil {
		producer.Close()
		return nil, err
	}
	return &Gateway{
		log:       log,
		install:   install,
		addr:      ic.SyslogTLSAddr,
		tcpAddr:   ic.SyslogTCPAddr,
		httpAddr:  ic.HTTPAddr,
		gatewayID: gatewayID,
		syslogTLS: syslogTLS,
		httpTLS:   httpTLS,
		dir:       dir,
		producer:  producer,
		fill:      fill,
		ready:     kafka.Ready,
		pub:       pub,
		m:         m,

		syslogLimit: maxSyslogConnections,
	}, nil
}

// loadTLS đọc cặp chứng chỉ, dùng chung cho hai cửa (LLD 03 mục 3.6, 3.8). Không khai chứng chỉ thì
// cả hai cấu hình là nil: chỉ còn cửa HTTP thường, mà config đã buộc nghe trên loopback. Khai
// client_ca thì có thêm cửa syslog, và khi đó thiếu chứng chỉ là lỗi.
func loadTLS(ic config.Ingest) (syslog, httpDoorTLS *tls.Config, err error) {
	if ic.TLSCert == "" && ic.TLSKey == "" && ic.ClientCA == "" {
		return nil, nil, nil
	}
	cert, err := tls.LoadX509KeyPair(ic.TLSCert, ic.TLSKey)
	if err != nil {
		return nil, nil, fmt.Errorf("load ingest tls key pair: %w", err)
	}
	httpDoorTLS = httpTLSConfig(cert)
	if ic.ClientCA == "" {
		return nil, httpDoorTLS, nil
	}
	caPEM, err := os.ReadFile(ic.ClientCA)
	if err != nil {
		return nil, nil, fmt.Errorf("read ingest client ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, nil, fmt.Errorf("ingest client ca %s: no PEM certificate", ic.ClientCA)
	}
	syslog = serverTLS(cert)
	syslog.ClientAuth = tls.RequireAndVerifyClientCert // chứng chỉ client do CA ingest ký và còn hạn
	syslog.ClientCAs = pool
	return syslog, httpDoorTLS, nil
}

// serverTLS là phần chung của hai cửa: TLS 1.2 trở lên, bộ mã "intermediate" của Mozilla.
func serverTLS(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		// Chỉ áp cho TLS 1.2; bộ mã TLS 1.3 của Go đều thuộc danh sách intermediate.
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
	}
}

// httpTLSConfig là TLS của cửa HTTP: không đòi chứng chỉ client vì danh tính là token. Chỉ chào
// HTTP/1.1: hạn đọc theo từng yêu cầu và trần kết nối ở server.go được tính cho một yêu cầu trên một
// kết nối.
func httpTLSConfig(cert tls.Certificate) *tls.Config {
	c := serverTLS(cert)
	c.NextProtos = []string{"http/1.1"}
	return c
}

// Counter trả bộ đếm đã nhận theo (nguồn, giờ), để test và đối soát đọc trực tiếp.
func (g *Gateway) Counter() *publish.AckCounter { return g.pub.Counter() }

// Addr trả địa chỉ cửa syslog đang nghe; nil trước khi Run báo sẵn sàng.
func (g *Gateway) Addr() net.Addr {
	if a := g.bound.Load(); a != nil {
		return *a
	}
	return nil
}

// TCPAddr trả địa chỉ cửa syslog TCP thường đang nghe; nil khi không mở hay trước khi Run báo sẵn sàng.
func (g *Gateway) TCPAddr() net.Addr {
	if a := g.boundTCP.Load(); a != nil {
		return *a
	}
	return nil
}

// HTTPAddr trả địa chỉ cửa HTTP đang nghe; nil trước khi Run báo sẵn sàng.
func (g *Gateway) HTTPAddr() net.Addr {
	if a := g.boundHTTP.Load(); a != nil {
		return *a
	}
	return nil
}

// Run mở các cửa và phục vụ tới khi ctx bị huỷ, rồi tắt: ngừng nhận kết nối mới; các cửa syslog ngừng
// đọc mọi kết nối; cửa HTTP trả 503 cho thân đang đọc dở và chờ nốt lô đang chờ Kafka; cuối cùng
// producer xả hàng đợi, cả thảy trong drainTimeout. Phần nguồn syslog đã gửi mà gateway chưa đọc
// khỏi socket thì mất (syslog không có Ack) và không được đếm. Phép đo hàng đợi chạy cạnh hai cửa;
// target chỉ báo sẵn sàng sau lần đo đầu tiên (watchQueue).
func (g *Gateway) Run(ctx context.Context, p *health.Probe) error {
	var lc net.ListenConfig
	var syslog net.Listener // nil: cửa syslog không mở
	if g.syslogTLS != nil {
		l, err := lc.Listen(ctx, "tcp", g.addr)
		if err != nil {
			return fmt.Errorf("listen syslog tls %s: %w", g.addr, err)
		}
		addr := l.Addr()
		g.bound.Store(&addr)
		syslog = g.syslogListener(l)
		defer func() { _ = l.Close() }() // đã đóng khi tắt bình thường; đường lỗi bên dưới cần nó
	}
	var plain net.Listener // nil: cửa syslog TCP thường không mở
	if g.tcpAddr != "" {
		l, err := lc.Listen(ctx, "tcp", g.tcpAddr)
		if err != nil {
			return fmt.Errorf("listen syslog tcp %s: %w", g.tcpAddr, err)
		}
		addr := l.Addr()
		g.boundTCP.Store(&addr)
		// Trần riêng của cửa này, như cửa TLS và cửa HTTP: cửa nọ đầy không lấy chỗ của cửa kia.
		plain = newLimitListener(l, g.syslogLimit)
		defer func() { _ = l.Close() }()
	}
	hl, err := lc.Listen(ctx, "tcp", g.httpAddr)
	if err != nil {
		return fmt.Errorf("listen http ingest %s: %w", g.httpAddr, err)
	}
	httpAddr := hl.Addr()
	g.boundHTTP.Store(&httpAddr)
	// Trần kết nối nằm dưới TLS, nên kết nối đang bắt tay cũng được tính.
	web := net.Listener(newLimitListener(hl, maxHTTPConnections))
	if g.httpTLS != nil {
		web = tls.NewListener(web, g.httpTLS)
	}
	// fail dừng cả cổng từ goroutine của producer hay của một yêu cầu khi ingest.raw bị tạo lại, và
	// khi một cửa tự chết.
	ctx, fail := context.WithCancelCause(ctx)
	defer fail(nil)
	var stopped atomic.Pointer[time.Time] // lúc bắt đầu tắt, mốc của drainTimeout
	stopMark := context.AfterFunc(ctx, func() { now := time.Now(); stopped.Store(&now) })
	defer stopMark()

	door := &httpDoor{
		log: g.log, install: g.install, gatewayID: g.gatewayID, dir: g.dir, pub: g.pub, queue: g.fill, m: g.m,
		stop: ctx, fail: fail,
	}
	var wg sync.WaitGroup
	wg.Go(func() { g.watchKafka(ctx, p) })
	wg.Go(func() { g.watchQueue(ctx, p) })
	var fillErr, httpErr error
	wg.Go(func() {
		if fillErr = g.fill.Run(ctx); fillErr != nil {
			fail(fillErr)
		}
	})
	wg.Go(func() {
		srv := newHTTPServer(door, g.log, g.m.rejected.WithLabelValues(reasonHandshake))
		if httpErr = serveHTTP(ctx, srv, web, g.log); httpErr != nil {
			fail(httpErr)
		}
	})
	if syslog != nil {
		stopAccept := context.AfterFunc(ctx, func() { _ = syslog.Close() }) // Accept trả lỗi ngay khi tắt
		defer stopAccept()
		wg.Go(func() { g.acceptSyslog(ctx, syslog, &wg, fail, g.serve) })
		g.log.InfoContext(ctx, "syslog tls listening", logging.KeyAddr, g.Addr().String())
	} else {
		g.log.InfoContext(ctx, "syslog tls not opened: ingest.client_ca is not set")
	}
	if plain != nil {
		stopAccept := context.AfterFunc(ctx, func() { _ = plain.Close() })
		defer stopAccept()
		wg.Go(func() { g.acceptSyslog(ctx, plain, &wg, fail, g.servePlain) })
		// WARN, không phải INFO: bật cửa này là bỏ mã hoá và nhận danh tính yếu, và người vận hành phải thấy (T-21).
		g.log.WarnContext(ctx, "syslog tcp listening: not encrypted, and the sender is identified only by its declared address "+
			"(weak identity)", logging.KeyAddr, g.TCPAddr().String())
	}
	g.log.InfoContext(ctx, "http ingest listening", logging.KeyAddr, httpAddr.String(), logging.KeyTLS, g.httpTLS != nil)

	<-ctx.Done()
	wg.Wait()

	// Bản ghi đã vào hàng đợi phải được gửi nốt: ctx đã huỷ nên dùng hạn riêng, tính từ lúc bắt đầu
	// tắt vì cửa HTTP đã dùng một phần của nó.
	deadline := time.Now()
	if t := stopped.Load(); t != nil {
		deadline = *t
	}
	drainCtx, cancel := context.WithDeadline(context.WithoutCancel(ctx), deadline.Add(drainTimeout))
	defer cancel()
	err = g.producer.Flush(drainCtx)
	// Topic bị tạo lại là lý do dừng thật, kể cả khi xả hàng đợi cũng hỏng.
	if cause := context.Cause(ctx); errors.Is(cause, kafkax.ErrTopicRecreated) {
		return cause
	}
	if err := errors.Join(httpErr, fillErr); err != nil {
		return err
	}
	if err != nil {
		return fmt.Errorf("drain ingest queue: %w", err)
	}
	return nil
}

// syslogListener dựng listener của cửa syslog trên l: trần kết nối nằm dưới TLS, nên kết nối đang bắt
// tay cũng được tính. Accept của nó trả *tls.Conn như serve đòi; đóng nó thì đóng l và đánh thức
// Accept đang chờ chỗ. Dùng trong Run và trong test của chính việc nối dây này.
func (g *Gateway) syslogListener(l net.Listener) net.Listener {
	return tls.NewListener(newLimitListener(l, g.syslogLimit), g.syslogTLS)
}

// acceptSyslog nhận kết nối của một cửa syslog tới khi listener đóng, mỗi kết nối một goroutine chạy
// serve trong wg. Người gọi phải đang giữ một chỗ trong wg cho chính vòng này. Vòng nhận dừng vì lý do
// nào thì cả cổng dừng theo, để tiến trình không chạy tiếp với một cửa đã chết.
func (g *Gateway) acceptSyslog(ctx context.Context, l net.Listener, wg *sync.WaitGroup, fail context.CancelCauseFunc,
	serve func(context.Context, net.Conn, context.CancelCauseFunc),
) {
	defer fail(nil)
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			g.log.WarnContext(ctx, "accept syslog connection", logging.KeyAddr, l.Addr().String(), logging.KeyError, err)
			select {
			case <-ctx.Done():
			case <-time.After(acceptBackoff):
			}
			continue
		}
		wg.Go(func() { serve(ctx, conn, fail) })
	}
}

// watchQueue báo target sẵn sàng khi hàng đợi đã được đo lần đầu: trước đó mọi lô đều nhận 503, nên chưa có
// gì để bộ cân bằng tải gửi tới. Từ đó mỗi giây nó chép lý do đang ngừng nhận vào thân của /readyz, và log
// một dòng mỗi lần ngừng hay nhận lại. Mã của /readyz không đổi theo hàng đợi (health.Probe.SetPaused).
func (g *Gateway) watchQueue(ctx context.Context, p *health.Probe) {
	measured := g.fill.Measured()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	stopped := false // chỉ tính từ lần đo đầu: lúc khởi động đã có dòng log của Guard
	for {
		_, why := g.fill.Open()
		p.SetPaused(why)
		if measured == nil && (why != "") != stopped {
			stopped = why != ""
			if stopped {
				g.log.WarnContext(ctx, "stopped accepting logs", logging.KeyReason, why)
			} else {
				g.log.InfoContext(ctx, "accepting logs again")
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-measured:
			measured = nil // kênh nil không bao giờ sẵn, nên nhánh này chỉ chạy một lần
			p.SetReady(true)
		case <-t.C:
		}
	}
}

// watchKafka báo trạng thái Kafka mỗi giây, từ việc ghi ingest.raw: quá stallAfter không có kết
// quả nào khi có bản ghi chờ là "down", còn lại là "up" kể từ lần xác nhận đầu. /readyz không đổi mã:
// Kafka nghẽn là nghẽn cho mọi bản, hạ nó thì bộ cân bằng tải loại hết (ADR-0029). Chưa có log nào
// đi qua thì không báo gì, nên cửa nhận rảnh không biết Kafka chết.
func (g *Gateway) watchKafka(ctx context.Context, p *health.Probe) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	stalled := false
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s := g.pub.Stalled(now, stallAfter)
			switch {
			case s:
				p.SetDependency(health.Kafka, false)
			case g.pub.Acked():
				p.SetDependency(health.Kafka, true)
			}
			switch {
			case s && !stalled:
				g.log.WarnContext(ctx, "kafka not acknowledging", logging.KeyDependency, health.Kafka, logging.KeyDuration, stallAfter)
			case !s && stalled:
				g.log.InfoContext(ctx, "kafka acknowledging again", logging.KeyDependency, health.Kafka)
			}
			stalled = s
		}
	}
}

// Close đóng producer. Run đã xả hàng đợi; bản ghi còn lại (khi xả quá hạn) bị huỷ.
func (g *Gateway) Close(context.Context) error {
	g.producer.Close()
	return nil
}
