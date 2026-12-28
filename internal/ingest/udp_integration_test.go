//go:build integration

package ingest_test

import (
	"bytes"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/ingest"
	"github.com/duongbui234/siem-go/internal/ingest/identity"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: vào là socket UDP thật, ra là ingest.raw, số đo, số gói theo phút và danh sách địa chỉ lạ. Như cửa TCP, bài gửi
// từ nhiều địa chỉ trong 127.0.0.0/8 bằng cách đặt địa chỉ cục bộ của socket.

// dialUDP mở socket UDP gửi tới cửa syslog UDP từ địa chỉ cục bộ from.
func (g *gateway) dialUDP(t *testing.T, from string) *net.UDPConn {
	t.Helper()
	to, err := net.ResolveUDPAddr("udp", g.udpAddr)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(from)}, to)
	if err != nil {
		t.Fatalf("dial syslog udp từ %s: %v", from, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// udpTotals cộng mọi phút gateway đang giữ (và lấy chúng ra).
func (g *gateway) udpTotals() ingest.UDPMinute {
	var sum ingest.UDPMinute
	for _, m := range g.TakeUDPCounts() {
		sum.Received += m.Received
		sum.QueueDropped += m.QueueDropped
		sum.KernelDropped += m.KernelDropped
	}
	return sum
}

// udpResult đọc một kết cục của siem_ingest_udp_packets_total.
func (g *gateway) udpResult(t *testing.T, result string) float64 {
	t.Helper()
	return g.metric(t, "siem_ingest_udp_packets_total", map[string]string{"result": result})
}

// Gói từ địa chỉ chưa khai cho cổng UDP bị bỏ, đếm và nhớ để trang nguồn hiện (T-35). Địa chỉ khai cho cổng TCP không
// được nhận ở cổng UDP. "Chưa biết" thì bỏ mà không nhớ. Gói của địa chỉ đã khai vẫn vào ingest.raw.
func TestUDP_UndeclaredAddress_T35(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	gw := startGateway(t, testkit.NewPKI(t), options{topic: topic, syslogUDP: true, noClientCA: true})
	gw.dir.setUDPAddr("127.0.0.1", answer{source: "web-01", verdict: identity.Known})
	gw.dir.setUDPAddr("127.0.0.3", answer{verdict: identity.Unsure})
	gw.dir.setAddr("127.0.0.4", answer{source: "web-01", verdict: identity.Known}) // chỉ khai cho TCP

	stranger := gw.dialUDP(t, "127.0.0.2")
	for range 3 {
		send(t, stranger, []byte("<86>1 thu"))
	}
	send(t, gw.dialUDP(t, "127.0.0.3"), []byte("<86>1 thu"))
	send(t, gw.dialUDP(t, "127.0.0.4"), []byte("<86>1 thu"))
	send(t, gw.dialUDP(t, "127.0.0.1"), syslog("db-01", 0, 0))
	gw.waitAcked(t, "web-01", 1, 30*time.Second)
	waitFor(t, "đếm đủ gói chưa khai", func() bool { return gw.udpResult(t, "undeclared") == 5 })

	labels := func(reason string) map[string]string {
		return map[string]string{"door": "syslog_udp", "reason": reason}
	}
	if unknown, unsure := gw.metric(t, "siem_ingest_auth_rejected_total", labels("unknown")),
		gw.metric(t, "siem_ingest_auth_rejected_total", labels("unsure")); unknown != 4 || unsure != 1 {
		t.Errorf("auth_rejected unknown = %v, unsure = %v; muốn 4, 1", unknown, unsure)
	}
	want := []ingest.UndeclaredSender{
		{Channel: identity.ChannelSyslogUDP, Address: netip.MustParseAddr("127.0.0.4"), Dropped: 1},
		{Channel: identity.ChannelSyslogUDP, Address: netip.MustParseAddr("127.0.0.2"), Dropped: 3},
	}
	if diff := cmp.Diff(want, gw.TakeUndeclared(), cmpopts.EquateComparable(netip.Addr{}),
		cmpopts.IgnoreFields(ingest.UndeclaredSender{}, "LastSeen")); diff != "" {
		t.Errorf("địa chỉ lạ (-muốn +nhận):\n%s", diff)
	}
	rec := decode(t, consume(t, topic, 1)[0])
	if rec.GetSourceId() != "web-01" || rec.GetChannel() != ingestv1.Channel_CHANNEL_SYSLOG_UDP {
		t.Errorf("bản ghi của nguồn %q, kênh %v", rec.GetSourceId(), rec.GetChannel())
	}
}

// Một gói là một bản ghi, tới tận ingest.raw: gói nhiều dòng là một bản ghi, gói lớn nhất của IPv4 đi nguyên, gói rỗng
// không thành bản ghi. Phong bì mang kênh SYSLOG_UDP, source_auth ADDRESS và event_id theo công thức syslog; nguồn theo
// địa chỉ dù nội dung tự khai là máy khác (INV-03).
func TestUDP_OneDatagramOneRecord(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	gw := startGateway(t, testkit.NewPKI(t), options{topic: topic, syslogUDP: true, noClientCA: true})
	gw.dir.setUDPAddr("127.0.0.1", answer{source: "web-01", verdict: identity.Known})
	conn := gw.dialUDP(t, "127.0.0.1")

	multi := []byte("<86>1 db-01 a\n<86>1 db-01 b\n")
	big := append([]byte("<86>1 "), bytes.Repeat([]byte("x"), 65507-6)...) // gói UDP lớn nhất qua IPv4
	send(t, conn, []byte{})
	send(t, conn, multi)
	send(t, conn, big)
	gw.waitAcked(t, "web-01", 2, 30*time.Second)

	recs := consume(t, topic, 2)
	first, second := decode(t, recs[0]), decode(t, recs[1])
	if first.GetRecordIndex() > second.GetRecordIndex() {
		first, second = second, first
	}
	if string(first.GetPayload()) != "<86>1 db-01 a\n<86>1 db-01 b" || !bytes.Equal(second.GetPayload(), big) {
		t.Errorf("payload = %q và %d byte", first.GetPayload(), len(second.GetPayload()))
	}
	for i, rec := range []*ingestv1.RawRecord{first, second} {
		id := ids.SyslogEventID(testInstall, "web-01", rec.GetConnectionId(), uint64(i))
		if rec.GetSourceId() != "web-01" || rec.GetChannel() != ingestv1.Channel_CHANNEL_SYSLOG_UDP ||
			rec.GetSourceAuth() != ingestv1.SourceAuth_SOURCE_AUTH_ADDRESS || !strings.HasPrefix(rec.GetPeerAddr(), "127.0.0.1:") ||
			!bytes.Equal(rec.GetEventId(), id[:]) || rec.GetGatewayId() != "gw-test" || rec.GetTruncated() ||
			rec.GetConnectionId() != first.GetConnectionId() {
			t.Errorf("bản ghi %d sai phong bì: nguồn %q, kênh %v, auth %v, peer %q", i, rec.GetSourceId(), rec.GetChannel(),
				rec.GetSourceAuth(), rec.GetPeerAddr())
		}
	}
	waitFor(t, "đếm gói rỗng", func() bool { return gw.udpResult(t, "empty") == 1 })
	if got := gw.udpTotals(); got != (ingest.UDPMinute{Received: 3}) {
		t.Errorf("số gói = %+v, muốn nhận 3", got)
	}
}

// Kafka đứng: hàng đợi của nguồn đầy thì gói bị bỏ và đếm, người đọc không bao giờ đứng lại; Kafka về thì mọi gói đã vào
// hàng đợi tới ingest.raw. Sau khi tắt, số đã đọc cộng số nhân bỏ đúng bằng số đã gửi: không gói nào mất im lặng (hai số
// riêng của ticket 58).
func TestUDP_KafkaStuck_CountsDrops_INV10(t *testing.T) {
	t.Parallel()
	const n = 2000
	topic := testkit.Topic(t, 1)
	kafka := testkit.NewDialer(t)
	gw := startGateway(t, testkit.NewPKI(t), options{topic: topic, queueBytes: 64 << 10, kafka: kafka, syslogUDP: true, noClientCA: true})
	gw.dir.setUDPAddr("127.0.0.1", answer{source: "web-01", verdict: identity.Known})
	conn := gw.dialUDP(t, "127.0.0.1")
	send(t, conn, syslog("web-01", 0, 1024))
	gw.waitAcked(t, "web-01", 1, 30*time.Second)

	kafka.Cut()
	for i := 1; i <= n; i++ {
		send(t, conn, syslog("web-01", i, 1024))
		if i%100 == 0 {
			time.Sleep(time.Millisecond) // nhịp gửi vừa phải, để phần lớn gói tới được chương trình chứ không rơi ở nhân
		}
	}
	waitFor(t, "hàng đợi đầy thì gói bị bỏ và đếm", func() bool { return gw.udpResult(t, "queue_full") > 0 })
	// Người đọc không đứng: gói từ địa chỉ lạ gửi sau đó vẫn được đọc và đếm khi Kafka còn chết. Gửi lại tới khi được
	// đếm: UDP không bảo đảm gói nào tới, và lúc người đọc còn đang chạy theo đợt trên thì bộ đệm của nhân có thể đầy,
	// gói dò bị nhân bỏ (bộ đệm của máy CI nhỏ hơn máy thử). Người đọc đứng thật thì gửi bao nhiêu lần cũng không được đếm.
	stranger := gw.dialUDP(t, "127.0.0.2")
	probes := 0
	waitFor(t, "vẫn đọc khi Kafka chết", func() bool {
		if gw.udpResult(t, "undeclared") > 0 {
			return true
		}
		send(t, stranger, []byte("<86>1 thu"))
		probes++
		return false
	})
	if q := gw.queued(t, "web-01"); q > 64<<10 {
		t.Errorf("hàng đợi của web-01 = %v byte, muốn ≤ 64 KiB", q)
	}

	kafka.Restore()
	gw.stop()
	if err := gw.waitExit(t, 30*time.Second); err != nil {
		t.Fatalf("Run khi tắt: %v", err)
	}
	sum := gw.udpTotals()
	sent := int64(1 + n + probes)
	t.Logf("gửi %d, đọc %d, hàng đợi bỏ %d, nhân bỏ %d", sent, sum.Received, sum.QueueDropped, sum.KernelDropped)
	if sum.Received+sum.KernelDropped != sent {
		t.Errorf("đọc %d + nhân bỏ %d, muốn %d gói đã gửi", sum.Received, sum.KernelDropped, sent)
	}
	if sum.QueueDropped == 0 {
		t.Error("không gói nào bị bỏ vì hàng đợi dù Kafka đứng")
	}
	strangers := int64(gw.udpResult(t, "undeclared"))            // gói dò đã được đọc, không vào hàng đợi
	taken := uint64(sum.Received - sum.QueueDropped - strangers) //nolint:gosec // G115: số dương của bài
	if got := gw.acked("web-01"); got != taken {
		t.Errorf("Kafka xác nhận %d, muốn đúng %d gói đã vào hàng đợi", got, taken)
	}
	consume(t, topic, int(taken)) //nolint:gosec // G115: số dương của bài
}

// Cửa UDP tắt sẵn. Bật thì log cảnh báo rõ: không mã hoá, địa chỉ giả được, gói mất được (T-21, T-35); bộ đệm nhận thật
// nhỏ hơn số xin thì thêm cảnh báo kèm lệnh sysctl.
func TestUDP_OffByDefault_T21(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		open      bool
		udpBuffer int
		small     bool
	}{
		{name: "tắt"},
		{name: "bật", open: true, udpBuffer: 64 << 10},
		{name: "bật, nhân không cho đủ bộ đệm", open: true, udpBuffer: 1 << 30, small: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			logs := &lockedBuffer{}
			gw := startGateway(t, testkit.NewPKI(t), options{
				topic: testkit.Topic(t, 1), syslogUDP: tt.open, udpBuffer: tt.udpBuffer, noClientCA: true, logs: logs,
			})
			if (gw.UDPAddr() != nil) != tt.open {
				t.Errorf("UDPAddr = %v, muốn mở = %v", gw.UDPAddr(), tt.open)
			}
			warned := func(text string) bool {
				for line := range strings.Lines(logs.String()) {
					if strings.Contains(line, "level=WARN") && strings.Contains(line, text) {
						return true
					}
				}
				return false
			}
			if got := warned("can be spoofed"); got != tt.open {
				t.Errorf("cảnh báo địa chỉ giả được = %v, muốn %v", got, tt.open)
			}
			if got := warned("sysctl -w net.core.rmem_max"); got != tt.small {
				t.Errorf("cảnh báo bộ đệm nhỏ = %v, muốn %v:\n%s", got, tt.small, logs.String())
			}
		})
	}
}
