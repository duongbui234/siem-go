package ingest

import (
	"context"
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
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/proxyproto"
)

// Lý do từ chối kết nối ở lớp TLS, nhãn reason của siem_ingest_rejected_total. Danh tính bị từ chối
// đếm riêng ở siem_ingest_auth_rejected_total, nhãn reason là identity.Verdict, thêm malformed cho
// yêu cầu HTTP không mang token đúng dạng.
const (
	reasonHandshake  = "tls_handshake" // chứng chỉ hết hạn, không do CA ingest ký, hoặc không có
	reasonUnverified = "unverified"    // bắt tay xong mà chuỗi chứng chỉ chưa được xác minh
	reasonMalformed  = "malformed"     // thiếu Authorization, hai header, hay không phải Bearer sgo_
)

// Nhãn door của siem_ingest_auth_rejected_total và siem_ingest_truncated_records_total: cửa syslog TLS và cửa syslog
// TCP thường.
const (
	doorSyslog    = "syslog"
	doorSyslogTCP = "syslog_tcp"
)

// serve xử lý một kết nối của cửa syslog TLS: đọc header PROXY, bắt tay, tra chứng chỉ, rồi đọc bằng readStream, tra lại
// chứng chỉ ở mỗi bản ghi. Chặn tới khi kết nối đóng hoặc ctx bị huỷ; mỗi kết nối chạy trong goroutine
// riêng. fail dừng cả cổng (onPublished dùng).
func (g *Gateway) serve(ctx context.Context, raw net.Conn, fail context.CancelCauseFunc) {
	defer func() { _ = raw.Close() }() // đóng lỗi chỉ xảy ra khi kết nối đã hỏng, không còn gì để làm
	g.m.connections.Inc()
	defer g.m.connections.Dec()

	tc, ok := raw.(*tls.Conn)
	if !ok {
		g.log.ErrorContext(ctx, "listener returned non-tls connection", logging.KeyAddr, raw.RemoteAddr().String())
		return
	}
	if readProxyHeader(ctx, tc.NetConn()) != nil {
		return // đã đóng và đã đếm ở wrapSyslog
	}
	peer := raw.RemoteAddr().String()
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	err := tc.HandshakeContext(hctx)
	cancel()
	if err != nil {
		// DEBUG: máy quét trên Internet sinh rất nhiều bắt tay hỏng; metric đủ để thấy xu hướng.
		g.m.rejected.WithLabelValues(reasonHandshake).Inc()
		g.log.DebugContext(ctx, "tls handshake rejected", logging.KeyAddr, peer, logging.KeyError, err)
		return
	}
	sum, err := identity.CertSum(tc.ConnectionState())
	if err != nil {
		g.m.rejected.WithLabelValues(reasonUnverified).Inc()
		g.log.WarnContext(ctx, "connection rejected", logging.KeyAddr, peer, logging.KeyReason, reasonUnverified, logging.KeyError, err)
		return
	}
	sourceID, verdict := g.dir.Lookup(identity.KindCert, sum)
	if verdict != identity.Known {
		g.rejectIdentity(ctx, g.log.With(logging.KeyAddr, peer), sum, verdict)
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
		SourceID:     sourceID,
		Channel:      ingestv1.Channel_CHANNEL_SYSLOG_TLS,
		ConnectionID: connID.String(),
		PeerAddr:     peer,
		GatewayID:    g.gatewayID,
	}
	log := g.log.With(logging.KeySourceID, sourceID, logging.KeyConnection, ec.ConnectionID, logging.KeyAddr, peer)
	log.DebugContext(ctx, "connection accepted")

	g.readStream(ctx, tc, stream{
		conn: ec, door: doorSyslog, log: log,
		recheck: func() bool {
			now, v := g.dir.Lookup(identity.KindCert, sum)
			if v == identity.Known && now == sourceID {
				return true
			}
			if v == identity.Known {
				v = identity.Revoked // chứng chỉ đã sang nguồn khác: danh tính của kết nối này không còn
			}
			g.rejectIdentity(ctx, log, sum, v)
			return false
		},
	}, fail)
}

// readProxyHeader đọc header PROXY ở đầu c, kết nối mà wrapSyslog trả, trước khi ai hỏi địa chỉ của nó: RemoteAddr cũng tự
// đọc, nhưng lần chờ đó không huỷ được khi đang tắt. Kết nối không tới từ máy cân bằng tải đã khai thì trả nil ngay. Chặn
// tối đa proxyHeaderTimeout; lỗi thì c đã đóng.
func readProxyHeader(ctx context.Context, c net.Conn) error {
	p, ok := c.(*proxyproto.Conn)
	if !ok {
		return nil // cửa không có lớp đọc header: RemoteAddr là địa chỉ thật của kết nối, không ai khai hộ được
	}
	return p.ReadHeader(ctx)
}

// stream là một kết nối syslog đã có danh tính, chờ được đọc.
type stream struct {
	conn envelope.Conn // phần chung của mọi bản ghi, với nguồn của danh tính
	door string        // nhãn door của số đo
	log  *slog.Logger  // đã mang source_id, connection_id và địa chỉ
	// recheck hỏi lại danh tính sau mỗi khung. false nghĩa là recheck đã đếm và ghi log, kết nối phải đóng.
	recheck func() bool
}

// readStream là vòng đọc chung của hai cửa syslog: tách khung, hỏi lại danh tính, rồi đưa vào hàng đợi.
// Tra ở mỗi bản ghi nên thu hồi có hiệu lực cả trên kết nối đang mở (INV-09).
// Đọc khung kế tiếp chỉ sau khi khung trước đã vào hàng đợi: hàng đợi của nguồn (hay của cả tiến
// trình) đầy thì vòng này dừng ở PublishWait, socket không được đọc, nguồn tự chậm lại.
// Topic chưa được kiểm, hay hàng đợi ingest.raw gần đầy, thì kết nối được nhận và xác thực, nhưng chưa
// byte log nào được đọc; kết nối đang mở thì đứng yên chứ không bị đóng.
// Chặn tới khi kết nối đóng hoặc ctx bị huỷ; raw phải là kết nối mà s.conn mô tả. fail dừng cả cổng.
func (g *Gateway) readStream(ctx context.Context, raw net.Conn, s stream, fail context.CancelCauseFunc) {
	// Chờ bước kiểm topic (LLD 02 mục 3.5). Không đọc thì log nằm ở phía người gửi và trong bộ đệm
	// TCP, không nằm trong bộ nhớ của ta; đọc trước rồi giữ thì tiến trình thoát là mất.
	if kafkax.Await(ctx, g.ready) != nil {
		return // đang tắt khi chưa kiểm xong: chưa đọc gì nên không bỏ gì
	}

	// Khi tắt, đặt hạn đọc về quá khứ để Read đang chặn trả về ngay: ngừng đọc socket.
	stop := context.AfterFunc(ctx, func() { _ = raw.SetReadDeadline(time.Now()) })
	defer stop()

	truncated := g.m.truncated.WithLabelValues(s.conn.SourceID, s.door)
	r := framing.NewReader(raw, framing.MaxRecordBytes)
	for index := uint64(0); ; index++ {
		// Hàng đợi gần đầy thì thôi đọc socket: bộ đệm TCP đầy lên và người gửi tự chậm lại (LLD 05 mục 3.7).
		// Kết nối đang nằm chờ ở Next từ trước thì vẫn nhận nốt một khung: giữ nó lại thì lúc tắt sẽ mất, còn
		// một khung mỗi kết nối thì phần dự trữ của Fill chứa được.
		if g.fill.Wait(ctx) != nil {
			return // đang tắt: khung kế tiếp chưa được đọc nên không bỏ gì
		}
		f, err := r.Next()
		if err != nil {
			g.endOfStream(ctx, s.log, err)
			return
		}
		// Hỏi lại sau khi đã đọc xong khung: khung có thể tới sau lần hỏi trước rất lâu.
		if !s.recheck() {
			return
		}
		rec := envelope.Build(s.conn, index, f, time.Now())
		if f.Truncated {
			truncated.Inc()
		}
		if err := g.pub.PublishWait(ctx, rec, onPublished(ctx, s.log, index, fail)); err != nil {
			return // ctx huỷ khi đang chờ chỗ: đang tắt, bản ghi này chưa vào hàng đợi
		}
	}
}

// onPublished trả callback cho bản ghi thứ index. Syslog không có Ack để báo nguồn, nên lỗi vĩnh
// viễn (ví dụ bản ghi quá 1 MiB) chỉ được đếm và log kèm vị trí, không kèm nội dung (T-17); bản ghi
// đó không vào bộ đếm đã nhận. Topic bị tạo lại thì fail dừng cả cổng: mọi bản ghi sau cũng hỏng,
// đọc tiếp socket là nhận rồi bỏ. Lúc đó hàng đợi hỏng đồng loạt, nên chỉ log lần đầu. Chạy ở
// goroutine của producer nên không được chặn.
func onPublished(ctx context.Context, log *slog.Logger, index uint64, fail context.CancelCauseFunc) func(error) {
	return func(err error) {
		if err == nil || errors.Is(context.Cause(ctx), kafkax.ErrTopicRecreated) {
			return
		}
		log.ErrorContext(ctx, "publish raw record failed", logging.KeyRecordIndex, index, logging.KeyError, err)
		if errors.Is(err, kafkax.ErrTopicRecreated) {
			fail(err)
		}
	}
}

// endOfStream ghi lý do vòng đọc dừng; lỗi khung còn được đếm vì nó thường là nguồn cấu hình sai.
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

// rejectIdentity đếm và ghi log một danh tính không được nhận, ngay trước khi kết nối bị đóng: ở lúc
// mở, hay ở một bản ghi khi kết nối đang mở (khi đó log đã mang source_id và connection_id).
// Unsure là phần thiếu của phía mình (chưa có bảng nguồn, hay bảng quá cũ) và bên gửi nối lại là được,
// nên chỉ ghi DEBUG. Log ghi 12 ký tự đầu của mã băm, đúng cách `siemctl source cert list` gọi tên nó.
func (g *Gateway) rejectIdentity(ctx context.Context, log *slog.Logger, sum [32]byte, v identity.Verdict) {
	g.m.authRejected.WithLabelValues(doorSyslog, v.String()).Inc()
	level := slog.LevelWarn
	if v == identity.Unsure {
		level = slog.LevelDebug
	}
	log.Log(ctx, level, "identity not accepted, closing connection", logging.KeyReason, v.String(), logging.KeyIdentity, hex.EncodeToString(sum[:6]))
}

// metrics là các số đo của hai cửa; số đo của hàng đợi ở gói publish.
type metrics struct {
	connections  prometheus.Gauge
	rejected     *prometheus.CounterVec
	authRejected *prometheus.CounterVec
	// proxyRejected đếm kết nối syslog bị đóng vì header PROXY, theo cửa và hằng proxyproto.Reason….
	proxyRejected *prometheus.CounterVec
	truncated     *prometheus.CounterVec
	framingErrors prometheus.Counter
	requests      *prometheus.CounterVec
	seconds       prometheus.Histogram
	withoutKey    *prometheus.CounterVec
	clientGone    prometheus.Counter
	// forwardedInvalid đếm yêu cầu HTTP từ máy cân bằng tải đã khai mà không nói được địa chỉ người gửi.
	forwardedInvalid prometheus.Counter
	// plainConnections là số kết nối đang mở của cửa syslog TCP thường, đếm riêng với cửa TLS.
	plainConnections prometheus.Gauge
	// batches đếm lô HTTP theo nguồn cho trang nguồn; không phải metric: app lấy ra và ghi vào PostgreSQL.
	batches *batchCounter
	// undeclared nhớ địa chỉ lạ của syslog không mã hoá; cũng không phải metric, app lấy ra theo nhịp.
	undeclared *senderMemory
	// udpPackets đếm gói của cửa syslog UDP theo kết cục; udp gom ba số của chúng theo phút cho app ghi vào PostgreSQL.
	udpPackets *prometheus.CounterVec
	udp        *udpCounter
}

// newMetrics tạo các số đo, chưa đăng ký.
func newMetrics() metrics {
	return metrics{
		batches:    &batchCounter{},
		undeclared: &senderMemory{},
		udp:        &udpCounter{},
		udpPackets: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_ingest_udp_packets_total",
			Help: "Syslog UDP datagrams by result. taken, queue_full, undeclared and empty are what was read from the socket; " +
				"kernel is what the kernel dropped before the program read it; failed is taken and then refused by Kafka for good.",
		}, []string{"result"}),
		plainConnections: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "siem_syslog_tcp_connections",
			Help: "Open plain syslog TCP connections; undeclared addresses are closed at once.",
		}),
		connections: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "siem_syslog_connections",
			Help: "Open syslog TLS connections, handshaking ones included.",
		}),
		rejected: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_ingest_rejected_total",
			Help: "Connections rejected at the TLS layer, by reason.",
		}, []string{"reason"}),
		authRejected: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_ingest_auth_rejected_total",
			Help: "Senders whose identity was not accepted, by door and reason.",
		}, []string{"door", "reason"}),
		proxyRejected: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_ingest_proxy_rejected_total",
			Help: "Syslog connections closed because of a PROXY protocol header, by door and reason; stranger means the sender " +
				"is not in ingest.trusted_proxies.",
		}, []string{"door", "reason"}),
		truncated: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_ingest_truncated_records_total",
			Help: "Records truncated to the size limit of one record.",
		}, []string{"source", "door"}),
		framingErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "siem_ingest_framing_errors_total",
			Help: "Connections closed because of a framing error.",
		}),
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_ingest_http_requests_total",
			Help: "HTTP ingest requests by status code and protocol; 499 means the client left before the answer.",
		}, []string{"code", "protocol"}),
		seconds: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "siem_ingest_http_request_seconds",
			Help:    "Time from reading the headers of an HTTP ingest request to answering it.",
			Buckets: prometheus.DefBuckets,
		}),
		withoutKey: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_ingest_batches_without_key_total",
			Help: "Batches sent without Idempotency-Key: resending one duplicates its events.",
		}, []string{"source"}),
		clientGone: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "siem_ingest_client_gone_total",
			Help: "HTTP clients that left while their batch waited for Kafka.",
		}),
		forwardedInvalid: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "siem_ingest_forwarded_invalid_total",
			Help: "HTTP ingest requests from a trusted proxy whose X-Forwarded-For was missing or unreadable; they carry the address of the proxy.",
		}),
	}
}

// register đăng ký mọi số đo vào reg; trùng tên là lỗi.
func (m metrics) register(reg prometheus.Registerer) error {
	for _, c := range []prometheus.Collector{m.connections, m.plainConnections, m.rejected, m.authRejected, m.proxyRejected, m.truncated, m.framingErrors, m.requests, m.seconds, m.withoutKey, m.clientGone, m.forwardedInvalid, m.udpPackets} {
		if err := reg.Register(c); err != nil {
			return fmt.Errorf("register ingest metric: %w", err)
		}
	}
	return nil
}
