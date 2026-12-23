package ingest

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ingest/envelope"
	"github.com/duongbui234/siem-go/internal/ingest/framing"
	"github.com/duongbui234/siem-go/internal/ingest/identity"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/tenant"
)

// Lý do từ chối kết nối, nhãn reason của siem_ingest_rejected_total (06-4 mục 3, 6).
const (
	reasonHandshake      = "tls_handshake" // chứng chỉ lạ, hết hạn, không do CA ingest ký, hoặc không có
	reasonUnknown        = "unknown_identity"
	reasonChannel        = "channel_not_allowed"
	reasonUnverified     = "unverified"
	reasonRegistryFailed = "registry_unavailable"
)

// serve xử lý một kết nối: bắt tay, xác thực, rồi đọc từng khung và đưa vào hàng đợi của tenant.
// Đọc khung kế tiếp chỉ sau khi khung trước đã vào hàng đợi: hàng đợi đầy thì vòng này dừng
// ở PublishWait, socket không được đọc, nguồn tự chậm lại (06-4 mục 6).
func (g *Gateway) serve(ctx context.Context, raw net.Conn) {
	defer func() { _ = raw.Close() }() // đóng lỗi chỉ xảy ra khi kết nối đã hỏng, không còn gì để làm
	g.m.connections.Inc()
	defer g.m.connections.Dec()
	peer := raw.RemoteAddr().String()

	tc, ok := raw.(*tls.Conn)
	if !ok {
		g.log.ErrorContext(ctx, "listener returned non-tls connection", logging.KeyAddr, peer)
		return
	}
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	err := tc.HandshakeContext(hctx)
	cancel()
	if err != nil {
		// DEBUG: máy quét trên Internet sinh rất nhiều bắt tay hỏng; metric đủ để thấy xu hướng.
		g.m.rejected.WithLabelValues(reasonHandshake).Inc()
		g.log.DebugContext(ctx, "tls handshake rejected", logging.KeyAddr, peer, logging.KeyError, err)
		return
	}
	c, err := identity.FromTLS(ctx, g.resolver, tc.ConnectionState(), identity.ChannelSyslogTLS)
	if err != nil {
		reason := rejectReason(err)
		g.m.rejected.WithLabelValues(reason).Inc()
		// Vân tay giúp người vận hành thêm nguồn vào Registry; nó không phải bí mật.
		g.log.WarnContext(ctx, "connection rejected", logging.KeyAddr, peer, logging.KeyReason, reason,
			logging.KeyFingerprint, fingerprintOf(tc), logging.KeyError, err)
		return
	}

	connID, err := uuid.NewV7()
	if err != nil {
		g.log.ErrorContext(ctx, "generate connection id", logging.KeyError, err)
		return
	}
	ec := envelope.Conn{
		Install:      g.install,
		Auth:         ingestv1.SourceAuth_SOURCE_AUTH_MTLS, // chứng chỉ client đã xác minh ở bắt tay
		Tenant:       c.Tenant,
		SourceID:     c.Source.SourceID,
		Channel:      ingestv1.Channel_CHANNEL_SYSLOG_TLS,
		ConnectionID: connID.String(),
		PeerAddr:     peer,
		GatewayID:    g.gatewayID,
	}
	log := g.log.With(logging.KeyTenantID, c.Tenant.String(), logging.KeySourceID, c.Source.SourceID, logging.KeyAddr, peer)
	log.DebugContext(ctx, "connection accepted")

	// Khi tắt, đặt hạn đọc về quá khứ để Read đang chặn trả về ngay: ngừng đọc socket.
	stop := context.AfterFunc(ctx, func() { _ = raw.SetReadDeadline(time.Now()) })
	defer stop()

	mismatch := g.m.mismatch.WithLabelValues(c.Tenant.String())
	truncated := g.m.truncated.WithLabelValues(c.Tenant.String())
	onDone := onPublished(ctx, log)
	r := framing.NewReader(tc, c.Source.MaxRecordBytes)
	for index := uint64(0); ; index++ {
		f, err := r.Next()
		if err != nil {
			g.endOfStream(ctx, log, err)
			return
		}
		rec, err := envelope.Build(ec, index, f, time.Now())
		if err != nil {
			log.ErrorContext(ctx, "build raw record", logging.KeyError, err) // bất biến bị vi phạm: slug đã kiểm
			return
		}
		if f.Truncated {
			truncated.Inc()
		}
		if hint := rec.GetTenantHint(); hint != "" && hint != c.Tenant.String() {
			mismatch.Inc() // tenant vẫn là tenant của chứng chỉ (ADR-0003, T-01)
		}
		if err := g.pub.PublishWait(ctx, rec, onDone); err != nil {
			return // ctx huỷ khi đang chờ chỗ: đang tắt, bản ghi này chưa vào hàng đợi
		}
	}
}

// onPublished trả callback cho mỗi bản ghi. Syslog không có Ack để báo nguồn, nên lỗi vĩnh
// viễn chỉ được log và đếm (06-4 mục 6); bản ghi đó không vào bộ đếm đã nhận.
func onPublished(ctx context.Context, log *slog.Logger) func(error) {
	return func(err error) {
		if err != nil {
			log.ErrorContext(ctx, "publish raw record failed", logging.KeyError, err)
		}
	}
}

// endOfStream ghi lý do vòng đọc dừng.
func (g *Gateway) endOfStream(ctx context.Context, log *slog.Logger, err error) {
	switch {
	case errors.Is(err, io.EOF), ctx.Err() != nil:
		log.DebugContext(ctx, "connection closed")
	case errors.Is(err, framing.ErrFraming), errors.Is(err, framing.ErrFrameTooLarge), errors.Is(err, io.ErrUnexpectedEOF):
		g.m.framingErrors.Inc()
		log.WarnContext(ctx, "framing error, closing connection", logging.KeyError, err)
	default:
		log.DebugContext(ctx, "connection read failed", logging.KeyError, err)
	}
}

func rejectReason(err error) string {
	switch {
	case errors.Is(err, identity.ErrUnknownIdentity):
		return reasonUnknown
	case errors.Is(err, identity.ErrChannelNotAllowed):
		return reasonChannel
	case errors.Is(err, tenant.ErrUnverified):
		return reasonUnverified
	default:
		return reasonRegistryFailed
	}
}

func fingerprintOf(tc *tls.Conn) string {
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return ""
	}
	sum := sha256.Sum256(certs[0].Raw)
	return hex.EncodeToString(sum[:])
}

type metrics struct {
	connections   prometheus.Gauge
	rejected      *prometheus.CounterVec
	mismatch      *prometheus.CounterVec
	truncated     *prometheus.CounterVec
	framingErrors prometheus.Counter
}

func newMetrics() metrics {
	return metrics{
		connections: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "siem_ingest_connections",
			Help: "Open syslog TLS connections.",
		}),
		rejected: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_ingest_rejected_total",
			Help: "Connections rejected, by reason.",
		}, []string{"reason"}),
		mismatch: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_ingest_tenant_mismatch_total",
			Help: "Records whose self-declared tenant differs from the tenant of the connection identity.",
		}, []string{"tenant"}),
		truncated: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_ingest_truncated_total",
			Help: "Records truncated to the source max_record_bytes.",
		}, []string{"tenant"}),
		framingErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "siem_ingest_framing_errors_total",
			Help: "Connections closed because of a framing error.",
		}),
	}
}

func (m metrics) register(reg prometheus.Registerer) error {
	for _, c := range []prometheus.Collector{m.connections, m.rejected, m.mismatch, m.truncated, m.framingErrors} {
		if err := reg.Register(c); err != nil {
			return fmt.Errorf("register ingest metric: %w", err)
		}
	}
	return nil
}
