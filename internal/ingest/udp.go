package ingest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/google/uuid"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ingest/envelope"
	"github.com/duongbui234/siem-go/internal/ingest/framing"
	"github.com/duongbui234/siem-go/internal/ingest/identity"
	"github.com/duongbui234/siem-go/internal/ingest/publish"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Cửa syslog UDP (LLD 10 mục 3.11, ticket 58). Khác hai cửa syslog kia ở ba điểm, và cả ba đều do UDP không có kết nối:
//
//   - Một gói là một bản ghi (RFC 5426). Không có khung, không có đóng kết nối.
//   - Không có sức ép ngược: người gửi không biết ta chậm. Không nhận kịp thì gói mất, nên cửa này không bao giờ chặn ở
//     hàng đợi mà bỏ và đếm, ở cả hai chỗ mất được: trong chương trình (hàng đợi đầy) và trong nhân (bộ đệm nhận đầy).
//   - Danh tính là địa chỉ gửi, giả được (T-35).
const (
	doorSyslogUDP = "syslog_udp" // nhãn door của số đo

	// udpReadBytes đủ cho gói UDP lớn nhất (65.527 byte qua IPv6), nên không gói nào bị nhân cắt lúc đọc.
	udpReadBytes = 64 << 10
	// udpWantBuffer là bộ đệm nhận xin với nhân. Ở mức mặc định 212.992 byte, một chùm gói trong một giây đã mất tới
	// một nửa (LLD 10 mục 3.0, phép thử 8).
	udpWantBuffer = 8 << 20
	// udpKernelEvery là nhịp đọc bộ đếm gói nhân bỏ.
	udpKernelEvery = 10 * time.Second
	// udpDrain là hạn đọc nốt hàng đợi của nhân lúc tắt; udpDrainIdle là quãng im mà sau đó coi như hàng đợi đã rỗng.
	udpDrain     = time.Second
	udpDrainIdle = 20 * time.Millisecond
	// udpLogEvery: mỗi loại cảnh báo của cửa này ghi nhiều nhất một dòng mỗi quãng. Địa chỉ gửi giả được, nên không có
	// trần thì một kẻ gửi gói làm log đầy đĩa (T-22).
	udpLogEvery = 10 * time.Second
)

// Kết cục của một gói, là nhãn result của siem_ingest_udp_packets_total.
const (
	udpTaken      = "taken"      // vào hàng đợi ingest.raw
	udpQueueFull  = "queue_full" // đọc được mà hàng đợi đầy hay đóng
	udpKernel     = "kernel"     // nhân bỏ trước khi chương trình đọc
	udpUndeclared = "undeclared" // địa chỉ chưa khai, hay chưa biết
	udpEmpty      = "empty"      // gói rỗng
	udpFailed     = "failed"     // đã vào hàng đợi (và đã đếm taken) mà Kafka từ chối hẳn
)

// udpPublisher là phần của publish.Publisher mà cửa này dùng: chỉ Publish không chặn.
type udpPublisher interface {
	// Publish đưa rec vào hàng đợi hoặc trả publish.ErrBackpressure ngay; done được gọi khi Kafka trả lời.
	Publish(ctx context.Context, rec *ingestv1.RawRecord, done func(error)) error
}

// udpDoorConfig là những thứ một cửa UDP cần. Tách khỏi Gateway để test dựng được cửa với hàng đợi và thư mục giả.
type udpDoorConfig struct {
	Log *slog.Logger
	// Conn là phần chung của mọi bản ghi; SourceID và PeerAddr đặt theo từng gói.
	Conn envelope.Conn
	Dir  identity.Directory
	// Open hỏi hàng đợi ingest.raw còn nhận không (kafkax.Fill.Open).
	Open func() (bool, string)
	// Wait chặn tới khi topic đã kiểm và hàng đợi đã đo, hoặc trả lỗi của ctx.
	Wait    func(context.Context) error
	Pub     udpPublisher
	Metrics metrics
	// Fail dừng cả cổng (topic bị tạo lại, socket chết).
	Fail func(error)
}

// udpDoor đọc một socket UDP. Mọi gói đi qua một goroutine (serve), nên index và phần đọc không cần khoá; published chạy
// ở goroutine của producer và pollKernel ở goroutine riêng, chúng chỉ đụng metric, udpCounter và logGate (an toàn).
type udpDoor struct {
	log  *slog.Logger
	conn envelope.Conn
	dir  identity.Directory
	open func() (bool, string)
	wait func(context.Context) error
	pub  udpPublisher
	m    metrics
	fail func(error)

	// kernel đọc bộ đếm gói nhân bỏ của socket; serve đặt nó, nil khi không đọc được.
	kernel func() (uint32, error)
	drops  kernelDropCounter
	// index là số thứ tự của bản ghi trong lần mở cổng này, một phần của event_id.
	index uint64
	// done là published, giữ sẵn một giá trị để mỗi gói không phải cấp một closure.
	done func(error)

	unknownLog, dropLog, failLog, kernelLog logGate
}

// newUDPDoor dựng cửa và đặt sẵn mọi ô của siem_ingest_udp_packets_total về 0, để "không mất gói nào" đọc được là 0 chứ
// không phải là không có số đo.
func newUDPDoor(c udpDoorConfig) *udpDoor {
	for _, r := range []string{udpTaken, udpQueueFull, udpKernel, udpUndeclared, udpEmpty, udpFailed} {
		c.Metrics.udpPackets.WithLabelValues(r)
	}
	u := &udpDoor{log: c.Log, conn: c.Conn, dir: c.Dir, open: c.Open, wait: c.Wait, pub: c.Pub, m: c.Metrics, fail: c.Fail}
	u.done = u.published
	return u
}

// listenUDP mở cổng UDP ở addr và sinh mã "kết nối" của lần mở này. Sinh ở đây, trước khi Run chạy goroutine nào, để
// đường lỗi chỉ là trả về.
func listenUDP(ctx context.Context, lc *net.ListenConfig, addr string) (*net.UDPConn, uuid.UUID, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return nil, uuid.Nil, fmt.Errorf("generate connection id: %w", err)
	}
	pc, err := lc.ListenPacket(ctx, "udp", addr)
	if err != nil {
		return nil, uuid.Nil, err
	}
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, uuid.Nil, errors.New("listener is not a udp socket")
	}
	return conn, id, nil
}

// startUDP chỉnh bộ đệm của conn rồi chạy cửa UDP trong wg, với connID là mã "kết nối" của lần mở cổng này: syslog
// không có mã lô, nên event_id phân biệt các lần mở bằng nó (ids.SyslogEventID). Run gọi hàm này một lần.
func (g *Gateway) startUDP(ctx context.Context, conn *net.UDPConn, connID uuid.UUID, wg *sync.WaitGroup, fail context.CancelCauseFunc) {
	u := newUDPDoor(udpDoorConfig{
		Log: g.log,
		Conn: envelope.Conn{
			Install: g.install, Auth: ingestv1.SourceAuth_SOURCE_AUTH_ADDRESS, Channel: ingestv1.Channel_CHANNEL_SYSLOG_UDP,
			ConnectionID: connID.String(), GatewayID: g.gatewayID,
		},
		Dir:  g.dir,
		Open: g.fill.Open,
		Wait: func(ctx context.Context) error {
			if err := kafkax.Await(ctx, g.ready); err != nil {
				return err
			}
			return kafkax.Await(ctx, g.fill.Measured())
		},
		Pub: g.pub, Metrics: g.m, Fail: fail,
	})
	u.tuneBuffer(ctx, conn, g.udpBuffer)
	wg.Go(func() { u.serve(ctx, conn) })
	// WARN: cửa này bỏ mã hoá, nhận danh tính yếu và chịu mất gói; người vận hành phải thấy (T-21, T-35).
	g.log.WarnContext(ctx, "syslog udp listening: not encrypted, the sender is identified only by its declared address, "+
		"which can be spoofed, and datagrams can be lost", logging.KeyAddr, conn.LocalAddr().String())
}

// tuneBuffer xin bộ đệm nhận want byte rồi đọc lại cỡ thật. Nhân cắt lời xin theo net.core.rmem_max mà không báo lỗi,
// nên phải đọc lại; thấp hơn want thì cảnh báo kèm lệnh nới. Không dùng SO_RCVBUFFORCE: nó đòi CAP_NET_ADMIN, quyền lớn
// hơn nhiều so với việc cần làm.
func (u *udpDoor) tuneBuffer(ctx context.Context, conn *net.UDPConn, want int) {
	if err := conn.SetReadBuffer(want); err != nil {
		u.log.WarnContext(ctx, "set udp receive buffer", logging.KeyError, err)
	}
	got, err := receiveBuffer(conn)
	if err != nil {
		u.log.WarnContext(ctx, "cannot read back the udp receive buffer size", logging.KeyError, err)
		return
	}
	if got < want {
		u.log.WarnContext(ctx, "udp receive buffer is smaller than wanted: bursts of syslog will be dropped by the kernel",
			logging.KeyBytes, got, logging.KeyNote, "raise the limit: sysctl -w net.core.rmem_max=4194304")
	}
}

// serve đọc conn tới khi ctx bị huỷ, rồi đọc nốt phần nhân còn giữ (tối đa udpDrain), đọc số gói nhân bỏ lần cuối và
// đóng conn. Chưa sẵn sàng (topic chưa kiểm, hàng đợi chưa đo) thì không đọc: gói nằm trong bộ đệm của nhân, đầy thì
// nhân bỏ và đếm. Tắt trong lúc đó thì gói đang chờ được đọc ra và đếm là bỏ, không mất im lặng. Chặn.
func (u *udpDoor) serve(ctx context.Context, conn *net.UDPConn) {
	defer func() { _ = conn.Close() }() // đóng lỗi chỉ xảy ra khi socket đã đóng
	// quiet giữ giá trị của ctx mà không bị huỷ: phần đọc nốt và đếm chạy sau khi ctx đã huỷ.
	quiet := context.WithoutCancel(ctx)

	pollCtx, stopPoll := context.WithCancel(quiet)
	defer stopPoll()
	var wg sync.WaitGroup
	u.kernel = socketDrops(conn)
	if _, err := u.kernel(); err != nil {
		u.log.WarnContext(ctx, "cannot read the kernel drop counter: datagrams dropped by the kernel are not counted",
			logging.KeyError, err)
		u.kernel = nil
	} else {
		wg.Go(func() { u.pollKernel(pollCtx) })
	}

	buf := make([]byte, udpReadBytes)
	if u.wait(ctx) != nil {
		u.open = func() (bool, string) { return false, "shutting down before the ingest queue was ready" }
	} else {
		u.read(ctx, conn, buf)
	}
	u.drain(quiet, conn, buf)
	stopPoll()
	wg.Wait()
	u.readKernel(quiet) // gói bỏ từ lần đọc trước tới giờ
}

// read đọc từng gói tới khi ctx bị huỷ. Một goroutine, một vùng đệm: handle chép byte ra trước khi lượt đọc sau ghi đè.
// ctx huỷ thì hạn đọc được đặt về quá khứ để Read đang chặn trả về; hàm chỉ trả sau khi việc đặt đó đã xong, nếu không
// nó có thể ghi đè hạn đọc mà drain vừa đặt. Lỗi đọc tạm thời thì chờ một chút rồi đọc tiếp; socket đã đóng thì dừng cả
// cổng, để tiến trình không chạy tiếp với một cửa đã chết.
func (u *udpDoor) read(ctx context.Context, conn *net.UDPConn, buf []byte) {
	woke := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(woke)
		_ = conn.SetReadDeadline(time.Now())
	})
	defer func() {
		if !stop() {
			<-woke
		}
	}()
	for ctx.Err() == nil {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		switch {
		case err == nil:
			u.handle(ctx, buf[:n], from, time.Now())
		case ctx.Err() != nil:
			return
		case errors.Is(err, net.ErrClosed):
			u.fail(fmt.Errorf("syslog udp socket closed: %w", err))
			return
		default:
			u.log.WarnContext(ctx, "read syslog udp", logging.KeyError, err)
			select {
			case <-ctx.Done():
			case <-time.After(acceptBackoff):
			}
		}
	}
}

// drain đọc nốt những gói nhân đang giữ: tới khi im udpDrainIdle, hoặc hết udpDrain khi người gửi không ngừng. Gói tới
// sau đó mất lúc đóng socket và không đếm được (khởi động lại nằm ngoài tỉ lệ mất siem-go công bố).
func (u *udpDoor) drain(ctx context.Context, conn *net.UDPConn, buf []byte) {
	end := time.Now().Add(udpDrain)
	for {
		deadline := time.Now().Add(udpDrainIdle)
		if deadline.After(end) {
			deadline = end
		}
		if conn.SetReadDeadline(deadline) != nil {
			return // socket đã đóng
		}
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		u.handle(ctx, buf[:n], from, time.Now())
	}
}

// handle xử lý một gói: tra nguồn theo địa chỉ gửi, bỏ một "\n" cuối, dựng bản ghi và đưa vào hàng đợi mà không chặn.
// data chỉ được dùng trong lời gọi này: envelope.Build chép byte ra. Mọi gói được đếm đúng một lần vào "đã đọc".
//
// Không cắt: gói UDP lớn nhất nhỏ hơn trần một bản ghi (framing.MaxRecordBytes). Thứ tự các bước có lý do: địa chỉ
// chưa khai không được tính là "mất vì hàng đợi đầy", nên tra địa chỉ trước khi hỏi hàng đợi.
func (u *udpDoor) handle(ctx context.Context, data []byte, from netip.AddrPort, now time.Time) {
	// Cổng mở bằng "udp" nên IPv4 tới dưới dạng ::ffff:a.b.c.d; zone của địa chỉ link-local không nằm trong dải đã khai.
	addr := from.Addr().Unmap().WithZone("")
	sourceID, verdict := u.dir.LookupAddr(identity.ChannelSyslogUDP, addr)
	if verdict != identity.Known {
		u.count(now, udpUndeclared)
		u.rejectAddress(ctx, addr, verdict, now)
		return
	}
	data = bytes.TrimSuffix(data, []byte("\n"))
	if len(data) == 0 {
		u.count(now, udpEmpty)
		return
	}
	if ok, why := u.open(); !ok {
		u.drop(ctx, now, why)
		return
	}
	c := u.conn
	c.SourceID, c.PeerAddr = sourceID, netip.AddrPortFrom(addr, from.Port()).String()
	rec := envelope.Build(c, u.index, framing.Frame{Data: data, OriginalSize: len(data)}, now)
	u.index++
	switch err := u.pub.Publish(ctx, rec, u.done); {
	case err == nil:
		u.count(now, udpTaken)
	case errors.Is(err, publish.ErrBackpressure):
		u.drop(ctx, now, "ingest queue is full")
	default: // không mã hoá được bản ghi
		u.count(now, udpFailed)
		if u.failLog.pass(now) {
			u.log.ErrorContext(ctx, "publish udp record failed", logging.KeyError, err)
		}
	}
}

// count đếm một gói đã đọc khỏi socket theo kết cục của nó, vào metric và vào số theo phút.
func (u *udpDoor) count(now time.Time, result string) {
	var dropped int64
	if result == udpQueueFull || result == udpFailed {
		dropped = 1
	}
	u.m.udp.add(now, 1, dropped, 0)
	u.m.udpPackets.WithLabelValues(result).Inc()
}

// drop đếm một gói bỏ vì hàng đợi ingest.raw không nhận thêm, và cảnh báo thưa. Chặn người đọc ở đây không cứu được gói:
// bộ đệm của nhân đầy rồi nhân bỏ, chỉ là muộn hơn và ở chỗ khó thấy hơn.
func (u *udpDoor) drop(ctx context.Context, now time.Time, why string) {
	u.count(now, udpQueueFull)
	if u.dropLog.pass(now) {
		u.log.WarnContext(ctx, "udp datagrams dropped: ingest.raw cannot take more", logging.KeyReason, why)
	}
}

// rejectAddress đếm một gói từ địa chỉ không được nhận. Chỉ địa chỉ chắc chắn chưa khai (Unknown) được nhớ cho trang
// nguồn; Unsure là phần thiếu của phía mình (bản chụp quá cũ), nhớ nó là báo sai. Log chỉ cho địa chỉ mới và thưa: địa
// chỉ gói UDP giả được, mỗi gói một địa chỉ là chuyện rẻ với kẻ tấn công.
func (u *udpDoor) rejectAddress(ctx context.Context, addr netip.Addr, v identity.Verdict, now time.Time) {
	u.m.authRejected.WithLabelValues(doorSyslogUDP, v.String()).Inc()
	if v != identity.Unknown {
		return
	}
	if u.m.undeclared.add(identity.ChannelSyslogUDP, addr, now) && u.unknownLog.pass(now) {
		u.log.WarnContext(ctx, "udp datagram from an address not declared for this channel, dropped",
			logging.KeyAddr, addr.String())
	}
}

// published là callback của Kafka cho mọi bản ghi của cửa này. Lỗi vĩnh viễn thì gói đã mất: đếm vào "bỏ trong chương
// trình" để tỉ lệ mất nói đúng. Topic bị tạo lại thì dừng cả cổng, như các cửa khác. Chạy ở goroutine của producer nên
// không được chặn.
func (u *udpDoor) published(err error) {
	if err == nil {
		return
	}
	now := time.Now()
	u.m.udp.add(now, 0, 1, 0)
	u.m.udpPackets.WithLabelValues(udpFailed).Inc()
	if u.failLog.pass(now) {
		u.log.Error("publish udp record failed", logging.KeyError, err)
	}
	if errors.Is(err, kafkax.ErrTopicRecreated) {
		u.fail(err)
	}
}

// pollKernel đọc số gói nhân bỏ mỗi udpKernelEvery tới khi ctx bị huỷ. Chặn; chạy trong goroutine riêng vì người đọc
// có thể đang đứng ở Read không biết bao lâu.
func (u *udpDoor) pollKernel(ctx context.Context) {
	t := time.NewTicker(udpKernelEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			u.readKernel(ctx)
		}
	}
}

// readKernel cộng phần tăng của bộ đếm nhân vào số của phút hiện tại (chậm nhất udpKernelEvery sau lúc gói bị bỏ). Đọc
// hỏng thì bỏ lượt này: bộ đếm là cộng dồn, lượt sau tính đủ. Chỉ một goroutine gọi nó tại một thời điểm.
func (u *udpDoor) readKernel(ctx context.Context) {
	if u.kernel == nil {
		return
	}
	cur, err := u.kernel()
	if err != nil {
		u.log.WarnContext(ctx, "read the kernel drop counter", logging.KeyError, err)
		return
	}
	n := u.drops.delta(cur)
	if n == 0 {
		return
	}
	now := time.Now()
	u.m.udp.add(now, 0, 0, n)
	u.m.udpPackets.WithLabelValues(udpKernel).Add(float64(n))
	if u.kernelLog.pass(now) {
		u.log.WarnContext(ctx, "udp datagrams dropped by the kernel before they were read", logging.KeyCount, n)
	}
}

// logGate cho một loại log lọt qua nhiều nhất một lần mỗi udpLogEvery. Giá trị zero dùng được, dùng được từ nhiều
// goroutine. Dòng bị chặn không mất thông tin: số đếm đầy đủ ở metric và udp_counts.
type logGate struct {
	mu   sync.Mutex
	next time.Time
}

// pass trả true khi lúc now được ghi một dòng, và khoá cửa tới now + udpLogEvery.
func (l *logGate) pass(now time.Time) bool { return l.passEvery(now, udpLogEvery) }

// passEvery là pass với quãng do người gọi chọn.
func (l *logGate) passEvery(now time.Time, every time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Before(l.next) {
		return false
	}
	l.next = now.Add(every)
	return true
}
