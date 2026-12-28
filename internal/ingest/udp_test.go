package ingest

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/ingest/envelope"
	"github.com/duongbui234/siem-go/internal/ingest/identity"
	"github.com/duongbui234/siem-go/internal/ingest/publish"
)

// Bài đơn vị của cửa syslog UDP nằm trong gói ingest: udpDoor không xuất ra ngoài, và gọi thẳng handle thì thử được mọi
// nhánh của một gói mà không cần Kafka. Đường đi qua socket thật tới ingest.raw nằm ở udp_integration_test.go.

// udpDirectory trả lời địa chỉ trên cổng UDP theo bảng addrs; địa chỉ không có trong bảng, hay hỏi nhầm cổng, là Unknown.
type udpDirectory struct {
	mu    sync.Mutex
	addrs map[netip.Addr]udpAnswer
}

// udpAnswer là câu trả lời của udpDirectory về một địa chỉ.
type udpAnswer struct {
	source  string
	verdict identity.Verdict
}

// set đổi câu trả lời về addr.
func (d *udpDirectory) set(addr string, a udpAnswer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.addrs == nil {
		d.addrs = map[netip.Addr]udpAnswer{}
	}
	d.addrs[netip.MustParseAddr(addr)] = a
}

// Loaded cài identity.Directory: bảng của bài có sẵn từ đầu. Chỉ /health của cửa HTTP hỏi nó.
func (d *udpDirectory) Loaded() bool { return true }

// Lookup thực hiện identity.Directory; cửa UDP không hỏi token hay chứng chỉ.
func (d *udpDirectory) Lookup(identity.Kind, [32]byte) (string, identity.Verdict) {
	return "", identity.Unknown
}

// LookupAddr thực hiện identity.Directory cho cổng UDP.
func (d *udpDirectory) LookupAddr(c identity.Channel, addr netip.Addr) (string, identity.Verdict) {
	d.mu.Lock()
	defer d.mu.Unlock()
	a, ok := d.addrs[addr.Unmap()]
	if !ok || c != identity.ChannelSyslogUDP {
		return "", identity.Unknown
	}
	return a.source, a.verdict
}

// udpPub là udpPublisher giả: giữ lại bản ghi và callback; err khác nil thì từ chối như hàng đợi đầy; block khác nil thì
// Publish đứng tới khi kênh đóng, để bài làm người đọc khựng lại.
type udpPub struct {
	mu    sync.Mutex
	recs  []*ingestv1.RawRecord
	dones []func(error)
	err   error
	block chan struct{}
}

// Publish thực hiện udpPublisher.
func (p *udpPub) Publish(_ context.Context, rec *ingestv1.RawRecord, done func(error)) error {
	if p.block != nil {
		<-p.block
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return p.err
	}
	p.recs = append(p.recs, rec)
	p.dones = append(p.dones, done)
	return nil
}

// records trả bản sao danh sách bản ghi đã nhận.
func (p *udpPub) records() []*ingestv1.RawRecord {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]*ingestv1.RawRecord(nil), p.recs...)
}

// lockedLog là bộ đệm log có khoá, cho bài mà cửa ghi log từ goroutine khác.
type lockedLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

// Write thoả io.Writer.
func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

// count trả số dòng log chứa cả hai chuỗi level và substr.
func (l *lockedLog) count(level, substr string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for line := range strings.Lines(l.buf.String()) {
		if strings.Contains(line, "level="+level) && strings.Contains(line, substr) {
			n++
		}
	}
	return n
}

// testUDPDoor dựng một cửa UDP sẵn đọc, hàng đợi mở, ghi log vào w.
func testUDPDoor(dir identity.Directory, pub udpPublisher, w io.Writer) *udpDoor {
	return newUDPDoor(udpDoorConfig{
		Log: slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Conn: envelope.Conn{
			Install: testInstall, Auth: ingestv1.SourceAuth_SOURCE_AUTH_ADDRESS, Channel: ingestv1.Channel_CHANNEL_SYSLOG_UDP,
			ConnectionID: "0191f000-0000-7000-8000-000000000000", GatewayID: "gw-1",
		},
		Dir: dir, Open: func() (bool, string) { return true, "" }, Wait: func(context.Context) error { return nil },
		Pub: pub, Metrics: newMetrics(), Fail: func(error) {},
	})
}

// udpMinutes trả tổng mọi phút của số đếm cửa đang giữ, bỏ mốc phút: bài chỉ cần ba con số.
func udpMinutes(u *udpDoor) UDPMinute {
	var sum UDPMinute
	for _, m := range u.m.udp.take() {
		sum.Received += m.Received
		sum.QueueDropped += m.QueueDropped
		sum.KernelDropped += m.KernelDropped
	}
	return sum
}

// udpResult đọc một ô của siem_ingest_udp_packets_total.
func udpResult(u *udpDoor, result string) float64 {
	return counterValue(u.m.udpPackets.WithLabelValues(result))
}

// counterValue đọc giá trị hiện tại của một counter. Dùng thẳng dto của client_model: gói testutil của prometheus kéo
// thêm thư viện mà go.mod chưa có.
func counterValue(c prometheus.Counter) float64 {
	var m dto.Metric
	if err := c.Write(&m); err != nil {
		return -1
	}
	return m.GetCounter().GetValue()
}

// Một gói là một bản ghi (RFC 5426): bỏ một "\n" cuối, giữ nguyên mọi dòng bên trong; gói rỗng không thành bản ghi; gói
// lớn nhất của IPv4 (65.507 byte) và IPv6 (65.527 byte) đi nguyên, không bị cắt. Nguồn đến từ địa chỉ gửi, không từ nội
// dung (INV-03), và event_id theo công thức syslog với mã kết nối của cổng và số thứ tự tăng dần.
func TestUDP_OneDatagramOneRecord_INV03(t *testing.T) {
	t.Parallel()
	big := bytes.Repeat([]byte("x"), 65527)
	tests := []struct {
		name string
		data []byte
		want []byte // nil: không thành bản ghi, đếm là rỗng
	}{
		{name: "một dòng", data: []byte("<86>1 thu"), want: []byte("<86>1 thu")},
		{name: "bỏ xuống dòng cuối", data: []byte("<86>1 thu\n"), want: []byte("<86>1 thu")},
		{name: "chỉ bỏ một xuống dòng", data: []byte("<86>1 thu\n\n"), want: []byte("<86>1 thu\n")},
		{name: "nhiều dòng là một bản ghi", data: []byte("<86>1 a\n<86>1 b\n"), want: []byte("<86>1 a\n<86>1 b")},
		{name: "giống khung đếm byte vẫn là một bản ghi", data: []byte("3 abc"), want: []byte("3 abc")},
		{name: "rỗng", data: []byte{}},
		{name: "chỉ có xuống dòng", data: []byte("\n")},
		{name: "gói lớn nhất", data: big, want: big},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir, pub := &udpDirectory{}, &udpPub{}
			dir.set("192.0.2.1", udpAnswer{source: "fw-01", verdict: identity.Known})
			u := testUDPDoor(dir, pub, t.Output())
			u.handle(t.Context(), tt.data, netip.MustParseAddrPort("[::ffff:192.0.2.1]:40000"), time.Now())
			recs := pub.records()
			if tt.want == nil {
				if len(recs) != 0 || udpResult(u, "empty") != 1 {
					t.Fatalf("gói rỗng: %d bản ghi, empty = %v", len(recs), udpResult(u, "empty"))
				}
				if got := udpMinutes(u); got != (UDPMinute{Received: 1}) {
					t.Errorf("số đếm = %+v, muốn nhận 1", got)
				}
				return
			}
			if len(recs) != 1 {
				t.Fatalf("có %d bản ghi, muốn 1", len(recs))
			}
			r := recs[0]
			if !bytes.Equal(r.GetPayload(), tt.want) || r.GetTruncated() || int(r.GetOriginalSize()) != len(tt.want) {
				t.Errorf("payload %d byte (cắt %v, gốc %d), muốn %d byte", len(r.GetPayload()), r.GetTruncated(), r.GetOriginalSize(), len(tt.want))
			}
			id := ids.SyslogEventID(testInstall, "fw-01", "0191f000-0000-7000-8000-000000000000", 0)
			if r.GetSourceId() != "fw-01" || r.GetPeerAddr() != "192.0.2.1:40000" || r.GetChannel() != ingestv1.Channel_CHANNEL_SYSLOG_UDP ||
				r.GetSourceAuth() != ingestv1.SourceAuth_SOURCE_AUTH_ADDRESS || !bytes.Equal(r.GetEventId(), id[:]) {
				t.Errorf("phong bì sai: nguồn %q, peer %q, kênh %v, auth %v", r.GetSourceId(), r.GetPeerAddr(), r.GetChannel(), r.GetSourceAuth())
			}
			if got := udpMinutes(u); got != (UDPMinute{Received: 1}) || udpResult(u, "taken") != 1 {
				t.Errorf("số đếm = %+v, taken = %v", got, udpResult(u, "taken"))
			}
		})
	}
}

// Byte gói được chép ra trước khi cửa đọc gói kế: vùng đệm đọc bị ghi đè ngay sau handle, bản ghi vẫn giữ nội dung cũ.
func TestUDP_PayloadCopied(t *testing.T) {
	t.Parallel()
	dir, pub := &udpDirectory{}, &udpPub{}
	dir.set("192.0.2.1", udpAnswer{source: "fw-01", verdict: identity.Known})
	u := testUDPDoor(dir, pub, t.Output())
	buf := []byte("<86>1 goi-mot")
	u.handle(t.Context(), buf, netip.MustParseAddrPort("192.0.2.1:1"), time.Now())
	copy(buf, "<86>1 goi-hai")
	u.handle(t.Context(), buf, netip.MustParseAddrPort("192.0.2.1:1"), time.Now())
	recs := pub.records()
	if string(recs[0].GetPayload()) != "<86>1 goi-mot" || string(recs[1].GetPayload()) != "<86>1 goi-hai" {
		t.Errorf("payload = %q, %q", recs[0].GetPayload(), recs[1].GetPayload())
	}
	if recs[0].GetRecordIndex() != 0 || recs[1].GetRecordIndex() != 1 {
		t.Errorf("số thứ tự = %d, %d; muốn 0, 1", recs[0].GetRecordIndex(), recs[1].GetRecordIndex())
	}
}

// Hàng đợi ingest.raw đóng, hàng đợi của nguồn đầy, hay Kafka từ chối sau đó: gói bị bỏ và đếm vào số "bỏ trong chương
// trình", không bao giờ chặn người đọc.
func TestUDP_QueueDrops_Counted_INV10(t *testing.T) {
	t.Parallel()
	t.Run("hàng đợi Kafka đóng", func(t *testing.T) {
		t.Parallel()
		dir, pub := &udpDirectory{}, &udpPub{}
		dir.set("192.0.2.1", udpAnswer{source: "fw-01", verdict: identity.Known})
		u := testUDPDoor(dir, pub, t.Output())
		u.open = func() (bool, string) { return false, "queue is nearly full" }
		u.handle(t.Context(), []byte("a"), netip.MustParseAddrPort("192.0.2.1:1"), time.Now())
		if len(pub.records()) != 0 || udpResult(u, "queue_full") != 1 {
			t.Errorf("publish %d lần, queue_full = %v", len(pub.records()), udpResult(u, "queue_full"))
		}
		if got := udpMinutes(u); got != (UDPMinute{Received: 1, QueueDropped: 1}) {
			t.Errorf("số đếm = %+v", got)
		}
	})
	t.Run("hàng đợi của nguồn đầy", func(t *testing.T) {
		t.Parallel()
		dir, pub := &udpDirectory{}, &udpPub{err: publish.ErrBackpressure}
		dir.set("192.0.2.1", udpAnswer{source: "fw-01", verdict: identity.Known})
		u := testUDPDoor(dir, pub, t.Output())
		u.handle(t.Context(), []byte("a"), netip.MustParseAddrPort("192.0.2.1:1"), time.Now())
		if got := udpMinutes(u); got != (UDPMinute{Received: 1, QueueDropped: 1}) || udpResult(u, "queue_full") != 1 {
			t.Errorf("số đếm = %+v, queue_full = %v", got, udpResult(u, "queue_full"))
		}
	})
	t.Run("Kafka từ chối sau khi đã vào hàng đợi", func(t *testing.T) {
		t.Parallel()
		dir, pub := &udpDirectory{}, &udpPub{}
		dir.set("192.0.2.1", udpAnswer{source: "fw-01", verdict: identity.Known})
		u := testUDPDoor(dir, pub, t.Output())
		u.handle(t.Context(), []byte("a"), netip.MustParseAddrPort("192.0.2.1:1"), time.Now())
		udpMinutes(u) // bỏ phần đã đếm khi nhận
		pub.dones[0](nil)
		pub.dones[0](errors.New("broker said no"))
		if got := udpMinutes(u); got != (UDPMinute{QueueDropped: 1}) || udpResult(u, "failed") != 1 {
			t.Errorf("số đếm = %+v, failed = %v", got, udpResult(u, "failed"))
		}
	})
}

// Địa chỉ chưa khai bị bỏ, đếm và nhớ cho trang nguồn; "chưa biết" (bản chụp quá cũ) thì bỏ mà không nhớ (T-35).
func TestUDP_UndeclaredCounted_T35(t *testing.T) {
	t.Parallel()
	dir, pub := &udpDirectory{}, &udpPub{}
	dir.set("192.0.2.3", udpAnswer{verdict: identity.Unsure})
	u := testUDPDoor(dir, pub, t.Output())
	for range 3 {
		u.handle(t.Context(), []byte("a"), netip.MustParseAddrPort("[::ffff:192.0.2.2]:9"), time.Now())
	}
	u.handle(t.Context(), []byte("a"), netip.MustParseAddrPort("192.0.2.3:9"), time.Now())
	if n := len(pub.records()); n != 0 {
		t.Fatalf("%d bản ghi từ địa chỉ chưa khai", n)
	}
	got := u.m.undeclared.take()
	if len(got) != 1 || got[0].Channel != identity.ChannelSyslogUDP || got[0].Address != netip.MustParseAddr("192.0.2.2") || got[0].Dropped != 3 {
		t.Errorf("địa chỉ lạ = %+v, muốn một 192.0.2.2 của UDP với 3 gói", got)
	}
	if n := udpResult(u, "undeclared"); n != 4 {
		t.Errorf("undeclared = %v, muốn 4", n)
	}
	for reason, want := range map[string]float64{"unknown": 3, "unsure": 1} {
		if n := counterValue(u.m.authRejected.WithLabelValues("syslog_udp", reason)); n != want {
			t.Errorf("auth_rejected{%s} = %v, muốn %v", reason, n, want)
		}
	}
	// Gói bị bỏ vì địa chỉ không phải "mất": nó là gói nhận được, không vào số bỏ.
	if sum := udpMinutes(u); sum != (UDPMinute{Received: 4}) {
		t.Errorf("số đếm = %+v", sum)
	}
}

// Địa chỉ gói UDP giả được: kẻ gửi mỗi gói một địa chỉ mới không được làm đầy đĩa. Log WARN về địa chỉ lạ tối đa một
// dòng mỗi 10 giây (T-22), và bộ nhớ địa chỉ lạ vẫn có trần.
func TestUDP_UndeclaredFlood_LogRateLimited_T22(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		logs := &lockedLog{}
		u := testUDPDoor(&udpDirectory{}, &udpPub{}, logs)
		flood := func(base byte) {
			for i := range 1000 {
				from := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, base, byte(i >> 8), byte(i)}), 9) //nolint:gosec // G115: i < 65536
				u.handle(t.Context(), []byte("a"), from, time.Now())
			}
		}
		flood(1)
		if n := logs.count("WARN", "address not declared"); n != 1 {
			t.Errorf("%d dòng WARN sau 1.000 địa chỉ, muốn 1", n)
		}
		time.Sleep(10 * time.Second)
		flood(2)
		if n := logs.count("WARN", "address not declared"); n != 2 {
			t.Errorf("%d dòng WARN sau 10 giây, muốn 2", n)
		}
		if n := len(u.m.undeclared.take()); n != maxUndeclared {
			t.Errorf("nhớ %d địa chỉ, muốn %d", n, maxUndeclared)
		}
	})
}

// Số đếm gom theo phút UTC để việc nền xét đúng cửa sổ 5 phút; ghi hỏng thì trả lại cộng với số mới; PostgreSQL chết lâu
// thì chỉ giữ một ngày, phút cũ nhất ra trước (INV-10).
func TestUDP_CountsByMinute_INV10(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 12, 29, 9, 0, 30, 0, time.UTC)
	var c udpCounter
	c.add(t0, 1, 0, 0)
	c.add(t0.Add(20*time.Second), 1, 1, 0)
	c.add(t0.Add(40*time.Second), 1, 0, 5) // 09:01:10
	first := c.take()
	want := []UDPMinute{
		{Minute: t0.Truncate(time.Minute), Received: 2, QueueDropped: 1},
		{Minute: t0.Truncate(time.Minute).Add(time.Minute), Received: 1, KernelDropped: 5},
	}
	if diff := cmp.Diff(want, first); diff != "" {
		t.Errorf("take (-muốn +nhận):\n%s", diff)
	}
	if got := c.take(); len(got) != 0 {
		t.Errorf("take lần hai = %v", got)
	}
	c.add(t0, 10, 0, 0)
	c.put(first)
	if got := c.take(); len(got) != 2 || got[0].Received != 12 {
		t.Errorf("sau khi trả lại: %+v", got)
	}
	for i := range maxUDPMinutes + 5 {
		c.add(t0.Add(time.Duration(i)*time.Minute), 1, 0, 0)
	}
	kept := c.take()
	if len(kept) != maxUDPMinutes || !kept[0].Minute.Equal(t0.Truncate(time.Minute).Add(5*time.Minute)) {
		t.Errorf("giữ %d phút, phút đầu %v; muốn %d phút, bỏ 5 phút cũ nhất", len(kept), kept[0].Minute, maxUDPMinutes)
	}
}

// Bộ đếm gói bỏ của nhân là uint32 và quay vòng: hiệu tính trong uint32 rồi cộng dồn.
func TestUDP_KernelCounterWraps(t *testing.T) {
	t.Parallel()
	var k kernelDropCounter
	steps := []struct {
		cur  uint32
		want int64
	}{{cur: 0, want: 0}, {cur: 7, want: 7}, {cur: 7, want: 0}, {cur: 4_294_967_290, want: 4_294_967_283}, {cur: 4, want: 10}}
	for _, s := range steps {
		if got := k.delta(s.cur); got != s.want {
			t.Errorf("delta(%d) = %d, muốn %d", s.cur, got, s.want)
		}
	}
}

// Vòng hỏi gói nhân bỏ đọc mỗi 10 giây và cộng phần tăng; đọc hỏng thì lượt sau tính lại từ số cũ, không mất gói nào.
func TestUDP_KernelPoll(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		u := testUDPDoor(&udpDirectory{}, &udpPub{}, io.Discard)
		values := []struct {
			v   uint32
			err error
		}{{v: 3}, {err: errors.New("fail")}, {v: 10}, {v: 10}}
		var mu sync.Mutex
		var calls int
		u.kernel = func() (uint32, error) {
			mu.Lock()
			defer mu.Unlock()
			r := values[min(calls, len(values)-1)]
			calls++
			return r.v, r.err
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); u.pollKernel(ctx) }()
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if got := udpMinutes(u); got.KernelDropped != 3 {
			t.Errorf("sau 10 s: nhân bỏ %d, muốn 3", got.KernelDropped)
		}
		time.Sleep(30 * time.Second)
		synctest.Wait()
		if got := udpMinutes(u); got.KernelDropped != 7 {
			t.Errorf("sau 40 s: nhân bỏ thêm %d, muốn 7", got.KernelDropped)
		}
		cancel()
		<-done
		if n := udpResult(u, "kernel"); n != 10 {
			t.Errorf("metric kernel = %v, muốn 10", n)
		}
	})
}

// listenLoopbackUDP mở một socket UDP loopback cùng một kết nối gửi tới nó.
func listenLoopbackUDP(t *testing.T) (*net.UDPConn, *net.UDPConn) {
	t.Helper()
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	client, err := net.DialUDP("udp", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return server, client
}

// Mọi gói tới socket hoặc được cửa đọc, hoặc được đếm là nhân bỏ: người đọc khựng lại, bộ đệm nhân tràn, rồi tắt. Số
// đọc được cộng số nhân bỏ phải đúng bằng số đã gửi (ticket 58: hai số riêng).
func TestUDP_EveryDatagramCounted(t *testing.T) {
	t.Parallel()
	server, client := listenLoopbackUDP(t)
	if err := server.SetReadBuffer(16 << 10); err != nil {
		t.Fatal(err)
	}
	dir, pub := &udpDirectory{}, &udpPub{block: make(chan struct{})}
	dir.set("127.0.0.1", udpAnswer{source: "fw-01", verdict: identity.Known})
	u := testUDPDoor(dir, pub, t.Output())
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); u.serve(ctx, server) }()
	const sent = 500
	payload := bytes.Repeat([]byte("x"), 1000)
	for range sent {
		if _, err := client.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	close(pub.block)
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("serve không trả về sau khi tắt")
	}
	got := udpMinutes(u)
	if got.KernelDropped == 0 {
		t.Fatalf("bộ đệm 16 KiB không tràn sau %d gói: %+v", sent, got)
	}
	if got.Received+got.KernelDropped != sent || got.QueueDropped != 0 || int(got.Received) != len(pub.records()) {
		t.Errorf("số đếm = %+v, bản ghi %d; muốn nhận + nhân bỏ = %d", got, len(pub.records()), sent)
	}
}

// Kafka chưa sẵn sàng thì cửa chưa đọc gói nào (bộ đệm nhân giữ chúng); tắt lúc đó thì gói đang nằm trong nhân được đọc
// ra và đếm là bỏ, không mất im lặng.
func TestUDP_ShutdownBeforeReady_Counted(t *testing.T) {
	t.Parallel()
	server, client := listenLoopbackUDP(t)
	dir, pub := &udpDirectory{}, &udpPub{}
	dir.set("127.0.0.1", udpAnswer{source: "fw-01", verdict: identity.Known})
	u := testUDPDoor(dir, pub, t.Output())
	u.wait = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); u.serve(ctx, server) }()
	for range 10 {
		if _, err := client.Write([]byte("a")); err != nil {
			t.Fatal(err)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("serve không trả về sau khi tắt")
	}
	if got := udpMinutes(u); got != (UDPMinute{Received: 10, QueueDropped: 10}) || len(pub.records()) != 0 {
		t.Errorf("số đếm = %+v, bản ghi %d; muốn 10 nhận, 10 bỏ", got, len(pub.records()))
	}
}

// Bộ đệm nhận thật nhỏ hơn số xin thì có cảnh báo lúc mở cổng, kèm lệnh sysctl; đủ thì không nói gì.
func TestUDP_SmallReceiveBufferWarns(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		want int
		warn bool
	}{
		{name: "xin nhỏ thì được đủ", want: 32 << 10, warn: false},
		{name: "xin hơn rmem_max thì cảnh báo", want: 1 << 30, warn: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			server, _ := listenLoopbackUDP(t)
			logs := &lockedLog{}
			u := testUDPDoor(&udpDirectory{}, &udpPub{}, logs)
			u.tuneBuffer(t.Context(), server, tt.want)
			if got := logs.count("WARN", "sysctl -w net.core.rmem_max=4194304"); (got == 1) != tt.warn {
				t.Errorf("số dòng cảnh báo = %d, muốn cảnh báo = %v", got, tt.warn)
			}
		})
	}
}

// FuzzUDP: gói bất kỳ từ địa chỉ bất kỳ không làm cửa sập; mỗi gói thành đúng một trong: một bản ghi mang đúng byte của
// gói (bớt nhiều nhất một "\n" cuối) thuộc nguồn của địa chỉ, gói rỗng, hay gói bỏ vì địa chỉ chưa khai.
func FuzzUDP(f *testing.F) {
	f.Add([]byte("<86>1 thu\n"), []byte{192, 0, 2, 1}, uint16(514))
	f.Add([]byte{}, []byte{192, 0, 2, 2}, uint16(0))
	f.Add([]byte("\n"), netip.MustParseAddr("::ffff:192.0.2.1").AsSlice(), uint16(1))
	f.Add([]byte{0, 0xff, 0xfe}, netip.MustParseAddr("fe80::1").AsSlice(), uint16(65535))
	f.Fuzz(func(t *testing.T, data, ip []byte, port uint16) {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			return
		}
		dir, pub := &udpDirectory{}, &udpPub{}
		dir.set("192.0.2.1", udpAnswer{source: "fw-01", verdict: identity.Known})
		u := testUDPDoor(dir, pub, io.Discard)
		u.handle(context.Background(), data, netip.AddrPortFrom(addr, port), time.Now())
		recs := pub.records()
		if got := udpMinutes(u); got != (UDPMinute{Received: 1}) {
			t.Fatalf("số đếm = %+v", got)
		}
		declared := addr.Unmap() == netip.MustParseAddr("192.0.2.1")
		trimmed := bytes.TrimSuffix(data, []byte("\n"))
		switch {
		case !declared:
			if len(recs) != 0 || udpResult(u, "undeclared") != 1 {
				t.Fatalf("địa chỉ %s chưa khai: %d bản ghi", addr, len(recs))
			}
		case len(trimmed) == 0:
			if len(recs) != 0 || udpResult(u, "empty") != 1 {
				t.Fatalf("gói rỗng: %d bản ghi", len(recs))
			}
		default:
			if len(recs) != 1 || recs[0].GetSourceId() != "fw-01" {
				t.Fatalf("có %d bản ghi, muốn 1 của fw-01", len(recs))
			}
			if !bytes.Equal(recs[0].GetPayload(), trimmed) {
				t.Fatalf("payload %q, muốn %q", recs[0].GetPayload(), trimmed)
			}
		}
	})
}

// BenchmarkUDP là đường nóng của một gói: tra địa chỉ, dựng phong bì, event_id, mã hoá protobuf, giữ chỗ trong hàng đợi,
// giao cho producer (ở đây xác nhận ngay) và đếm. Không gồm lời gọi đọc socket. Gói 200 byte và 2 KiB.
func BenchmarkUDP(b *testing.B) {
	for _, size := range []int{200, 2048} {
		b.Run("byte="+strconv.Itoa(size), func(b *testing.B) {
			pub, err := publish.New(ackingKafka{}, "ingest.raw", publish.Limits{}, prometheus.NewRegistry())
			if err != nil {
				b.Fatal(err)
			}
			dir := &udpDirectory{}
			dir.set("192.0.2.1", udpAnswer{source: "fw-01", verdict: identity.Known})
			u := testUDPDoor(dir, pub, io.Discard)
			data := bytes.Repeat([]byte("x"), size)
			from := netip.MustParseAddrPort("[::ffff:192.0.2.1]:40000")
			now := time.Now()
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				u.handle(context.Background(), data, from, now)
			}
		})
	}
}
