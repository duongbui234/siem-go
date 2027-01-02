package ingest

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/google/uuid"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ingest/envelope"
	"github.com/duongbui234/siem-go/internal/ingest/identity"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Cửa syslog TCP thường, cho thiết bị cũ không biết TLS (LLD 10 mục 3.11, ticket 57). Danh tính là cặp (cổng, địa chỉ
// gửi đã khai), một danh tính YẾU (ADR-0023, T-35); địa chỉ là thuộc tính của kết nối, không phải nội dung log, nên
// INV-03 không đổi. Không mã hoá: ngoại lệ có khai của T-21. Phần đọc là readStream, chung với cửa TLS: cùng bộ tách
// khung, cùng sức ép ngược, cùng cách tắt.

// servePlain xử lý một kết nối của cửa syslog TCP thường: đọc header PROXY, tra địa chỉ gửi; địa chỉ đã khai thì đọc bằng readStream,
// tra lại ở mỗi bản ghi; chưa khai thì đóng ngay, không đọc byte nào, đếm và nhớ. Đóng mà không đọc để bên gửi giữ kết
// nối lâu thấy lần ghi sau hỏng, thay vì gửi mãi vào chỗ bị vứt. Phần nó đã ghi trước khi thấy lỗi thì mất, vì syslog
// không có Ack; trang nguồn là nơi nói ra. Chặn tới khi kết nối đóng hoặc ctx bị huỷ.
func (g *Gateway) servePlain(ctx context.Context, raw net.Conn, fail context.CancelCauseFunc) {
	defer func() { _ = raw.Close() }()
	g.m.plainConnections.Inc()
	defer g.m.plainConnections.Dec()
	// Qua máy cân bằng tải đã khai thì địa chỉ gửi, tức danh tính ở cửa này, là địa chỉ trong header của nó.
	if readProxyHeader(ctx, raw) != nil {
		return // đã đóng và đã đếm ở wrapSyslog
	}
	peer := raw.RemoteAddr().String()

	ap, err := netip.ParseAddrPort(peer)
	if err != nil {
		// Không thể xảy ra với kết nối TCP; nếu có thì từ chối chứ không đoán địa chỉ.
		g.log.ErrorContext(ctx, "unreadable peer address", logging.KeyAddr, peer, logging.KeyError, err)
		return
	}
	addr := ap.Addr().Unmap()
	sourceID, verdict := g.dir.LookupAddr(identity.ChannelSyslogTCP, addr)
	if verdict != identity.Known {
		g.rejectAddress(ctx, g.log.With(logging.KeyAddr, peer), addr, verdict)
		return
	}

	connID, err := uuid.NewV7()
	if err != nil {
		g.log.ErrorContext(ctx, "generate connection id", logging.KeyError, err)
		return
	}
	ec := envelope.Conn{
		Install:      g.install,
		Auth:         ingestv1.SourceAuth_SOURCE_AUTH_ADDRESS,
		SourceID:     sourceID,
		Channel:      ingestv1.Channel_CHANNEL_SYSLOG_TCP,
		ConnectionID: connID.String(),
		PeerAddr:     peer,
		GatewayID:    g.gatewayID,
	}
	log := g.log.With(logging.KeySourceID, sourceID, logging.KeyConnection, ec.ConnectionID, logging.KeyAddr, peer)
	log.DebugContext(ctx, "connection accepted")

	g.readStream(ctx, raw, stream{
		conn: ec, door: doorSyslogTCP, log: log,
		recheck: func() bool {
			now, v := g.dir.LookupAddr(identity.ChannelSyslogTCP, addr)
			if v == identity.Known && now == sourceID {
				return true
			}
			if v == identity.Known {
				v = identity.Revoked // địa chỉ đã sang nguồn khác: kết nối mới sẽ mang nguồn đó
			}
			g.rejectAddress(ctx, log, addr, v)
			return false
		},
	}, fail)
}

// rejectAddress đếm và ghi log một địa chỉ không được nhận, ngay trước khi kết nối bị đóng. Chỉ địa chỉ chắc chắn lạ
// (Unknown) mới được nhớ cho trang nguồn; Unsure là phần thiếu của phía mình (chưa có bảng, hay bảng quá cũ). Log WARN
// chỉ ở lần đầu nhớ địa chỉ đó, để một máy quét hay một thiết bị nối lại liên tục không làm đầy đĩa (T-22).
func (g *Gateway) rejectAddress(ctx context.Context, log *slog.Logger, addr netip.Addr, v identity.Verdict) {
	g.m.authRejected.WithLabelValues(doorSyslogTCP, v.String()).Inc()
	level := slog.LevelDebug
	if v == identity.Unknown && g.m.undeclared.add(identity.ChannelSyslogTCP, addr, time.Now().UTC()) {
		level = slog.LevelWarn
	}
	log.Log(ctx, level, "address not declared, closing connection", logging.KeyReason, v.String())
}
