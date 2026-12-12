// Package ingest là target ingest-gateway (LLD 06-4, ADR-0005): nhận syslog qua TLS có
// chứng chỉ client, gắn tenant và nguồn từ chứng chỉ đã xác minh, ghi RawRecord vào ingest.raw
// và chỉ đếm là đã nhận sau khi Kafka xác nhận.
//
// Phase 1 chỉ có một kênh (syslog TLS) nên listener nằm ngay trong gói này; kênh thứ hai ở
// Phase 2 thì tách ra listener/ như cây của 06-4 mục 4.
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

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/mini-siem/internal/ingest/identity"
	"github.com/duongbui234/mini-siem/internal/ingest/publish"
	"github.com/duongbui234/mini-siem/internal/platform/config"
	"github.com/duongbui234/mini-siem/internal/platform/health"
	"github.com/duongbui234/mini-siem/internal/platform/kafkax"
	"github.com/duongbui234/mini-siem/internal/platform/logging"
)

const (
	// handshakeTimeout giới hạn bắt tay TLS, để kết nối mở rồi im không giữ goroutine mãi
	// (T-22; con số chốt ở Phase 2, 06-4 việc mở 7).
	handshakeTimeout = 10 * time.Second
	// stallAfter: Kafka không trả kết quả nào quá ngần này khi có bản ghi chờ thì /readyz
	// lỗi để LB rút gateway (06-4 mục 6).
	stallAfter = 30 * time.Second
	// drainTimeout là hạn chờ producer xả hàng đợi khi tắt (06-4 mục 3, "Đóng gateway an toàn").
	drainTimeout = 20 * time.Second
	// acceptBackoff là thời gian chờ trước khi Accept lại sau lỗi tạm (hết file descriptor).
	acceptBackoff = 100 * time.Millisecond
)

// Gateway là target ingest-gateway.
type Gateway struct {
	log       *slog.Logger
	addr      string
	gatewayID string
	tlsConfig *tls.Config
	resolver  identity.Resolver
	producer  *kafkax.Producer
	pub       *publish.Publisher
	m         metrics
	bound     atomic.Pointer[net.Addr] // địa chỉ đang nghe, đặt trong Run
}

// New tạo gateway từ cấu hình: đọc chứng chỉ, CA ingest và Registry YAML, tạo producer.
// Chưa mở cổng: cổng dịch vụ mở trong Run, sau cổng quản trị (quy-tac-code mục 6).
func New(_ context.Context, cfg config.Config, log *slog.Logger, reg prometheus.Registerer) (*Gateway, error) {
	ic := cfg.Ingest
	var missing []error
	for _, f := range []struct{ name, value string }{
		{"ingest.tls_cert", ic.TLSCert},
		{"ingest.tls_key", ic.TLSKey},
		{"ingest.client_ca", ic.ClientCA},
		{"ingest.registry_file", ic.RegistryFile},
	} {
		if f.value == "" {
			missing = append(missing, fmt.Errorf("%s is required for ingest-gateway", f.name))
		}
	}
	if len(cfg.Kafka.Brokers) == 0 {
		missing = append(missing, errors.New("kafka.brokers is required for ingest-gateway"))
	}
	if err := errors.Join(missing...); err != nil {
		return nil, err
	}
	tlsConfig, err := serverTLS(ic)
	if err != nil {
		return nil, err
	}
	resolver, err := identity.LoadYAMLFile(ic.RegistryFile)
	if err != nil {
		return nil, err
	}
	gatewayID := ic.GatewayID
	if gatewayID == "" {
		if gatewayID, err = os.Hostname(); err != nil {
			return nil, fmt.Errorf("gateway id from hostname: %w", err)
		}
	}
	producer, err := kafkax.NewProducer(kafkax.Config{Brokers: cfg.Kafka.Brokers, ClientID: "ingest-gateway"})
	if err != nil {
		return nil, err
	}
	pub, err := publish.New(producer, ic.Topic, ic.QueueBytes, reg)
	if err != nil {
		producer.Close()
		return nil, err
	}
	m := newMetrics()
	if err := m.register(reg); err != nil {
		producer.Close()
		return nil, err
	}
	return &Gateway{
		log:       log,
		addr:      ic.ListenAddr,
		gatewayID: gatewayID,
		tlsConfig: tlsConfig,
		resolver:  resolver,
		producer:  producer,
		pub:       pub,
		m:         m,
	}, nil
}

// serverTLS dựng cấu hình TLS của listener (06-4 mục 2): TLS 1.2 trở lên, bộ mã
// "intermediate" của Mozilla, bắt buộc chứng chỉ client do CA ingest ký và còn hạn.
func serverTLS(ic config.Ingest) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(ic.TLSCert, ic.TLSKey)
	if err != nil {
		return nil, fmt.Errorf("load ingest tls key pair: %w", err)
	}
	caPEM, err := os.ReadFile(ic.ClientCA)
	if err != nil {
		return nil, fmt.Errorf("read ingest client ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("ingest client ca %s: no PEM certificate", ic.ClientCA)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		// Chỉ áp cho TLS 1.2; bộ mã TLS 1.3 của Go đều thuộc danh sách intermediate.
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
	}, nil
}

// Counter trả bộ đếm đã nhận theo (tenant, giờ), để test và đối soát đọc trực tiếp.
func (g *Gateway) Counter() *publish.AckCounter { return g.pub.Counter() }

// Addr trả địa chỉ listener đang nghe; nil trước khi Run báo sẵn sàng.
func (g *Gateway) Addr() net.Addr {
	if a := g.bound.Load(); a != nil {
		return *a
	}
	return nil
}

// Run nghe syslog TLS tới khi ctx bị huỷ, rồi tắt theo 06-4 mục 3: ngừng nhận kết nối mới,
// ngừng đọc mọi kết nối, chờ producer xả hàng đợi tối đa drainTimeout. Phần nguồn đã gửi mà
// gateway chưa đọc khỏi socket thì mất (syslog không có Ack, 06-4 mục 6) và không được đếm.
func (g *Gateway) Run(ctx context.Context, p *health.Probe) error {
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp", g.addr)
	if err != nil {
		return fmt.Errorf("listen syslog tls %s: %w", g.addr, err)
	}
	addr := l.Addr()
	g.bound.Store(&addr)
	tl := tls.NewListener(l, g.tlsConfig)
	stopAccept := context.AfterFunc(ctx, func() { _ = l.Close() }) // Accept trả lỗi ngay khi tắt
	defer stopAccept()

	var wg sync.WaitGroup
	wg.Go(func() { g.watchKafka(ctx, p) })
	g.log.InfoContext(ctx, "syslog tls listening", logging.KeyAddr, addr.String())
	p.SetReady(true)

	for {
		conn, err := tl.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			g.log.WarnContext(ctx, "accept syslog tls connection", logging.KeyError, err)
			select {
			case <-ctx.Done():
			case <-time.After(acceptBackoff):
			}
			continue
		}
		wg.Go(func() { g.serve(ctx, conn) })
	}
	_ = l.Close() // đã đóng bởi AfterFunc khi ctx huỷ; gọi lại vô hại khi thoát vì lý do khác
	wg.Wait()

	// Bản ghi đã vào hàng đợi phải được gửi nốt: ctx đã huỷ nên dùng hạn riêng.
	drainCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), drainTimeout)
	defer cancel()
	if err := g.producer.Flush(drainCtx); err != nil {
		return fmt.Errorf("drain ingest queue: %w", err)
	}
	return nil
}

// watchKafka hạ /readyz khi Kafka không xác nhận gì quá stallAfter, nâng lại khi hồi phục.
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
			case s && !stalled:
				g.log.WarnContext(ctx, "kafka not acknowledging, gateway not ready", logging.KeyDuration, stallAfter)
			case !s && stalled:
				g.log.InfoContext(ctx, "kafka acknowledging again, gateway ready")
			}
			if s != stalled {
				stalled = s
				p.SetReady(!s)
			}
		}
	}
}

// Close đóng producer. Run đã xả hàng đợi; bản ghi còn lại (khi xả quá hạn) bị huỷ.
func (g *Gateway) Close(context.Context) error {
	g.producer.Close()
	return nil
}
