//go:build integration

package ingest_test

import (
	"errors"
	"io"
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

// Seam: vào là socket TCP thường, ra là ingest.raw, bộ đếm Ack, số đo và danh sách địa chỉ lạ. Cả
// dải 127.0.0.0/8 là loopback trên Linux, nên bài gửi từ nhiều địa chỉ nguồn khác nhau bằng cách đặt
// địa chỉ cục bộ của kết nối.

// dialTCP mở kết nối tới cửa syslog TCP từ địa chỉ cục bộ from.
func (g *gateway) dialTCP(t *testing.T, from string) *net.TCPConn {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}, Timeout: 10 * time.Second}
	c, err := d.DialContext(t.Context(), "tcp", g.tcpAddr)
	if err != nil {
		t.Fatalf("dial syslog tcp từ %s: %v", from, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c.(*net.TCPConn)
}

// wantPlainClosed chờ cửa đóng kết nối: đọc ra EOF hay lỗi, trong hạn 10 s.
func wantPlainClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, err := conn.Read(make([]byte, 1))
	var netErr net.Error
	if err == nil || (errors.As(err, &netErr) && netErr.Timeout()) {
		t.Fatalf("kết nối chưa bị đóng: %v", err)
	}
}

// send ghi data vào conn.
func send(t *testing.T, conn io.Writer, data []byte) {
	t.Helper()
	if _, err := conn.Write(data); err != nil {
		t.Fatalf("ghi: %v", err)
	}
}

// Địa chỉ đã khai gửi bằng cả hai kiểu khung: bản ghi thuộc nguồn của địa chỉ dù tự khai là máy
// khác (INV-03), mang source_auth ADDRESS và kênh SYSLOG_TCP, event_id theo công thức syslog.
func TestSyslogTCP_DeclaredAddress_INV03(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	gw := startGateway(t, testkit.NewPKI(t), options{topic: topic, syslogTCP: true, noClientCA: true})
	gw.dir.setAddr("127.0.0.1", answer{source: "web-01", verdict: identity.Known})

	var want [][]byte
	lf, octets := gw.dialTCP(t, "127.0.0.1"), gw.dialTCP(t, "127.0.0.1")
	for i := range 3 {
		msg := syslog("db-01", i, 0)
		send(t, lf, append(msg, '\n'))
		want = append(want, msg)
	}
	for i := 3; i < 6; i++ {
		msg := syslog("db-01", i, 0)
		send(t, octets, octet(msg))
		want = append(want, msg)
	}
	gw.waitAcked(t, "web-01", 6, 30*time.Second)

	var got [][]byte
	for _, kr := range consume(t, topic, 6) {
		rec := decode(t, kr)
		got = append(got, rec.GetPayload())
		id := ids.SyslogEventID(testInstall, "web-01", rec.GetConnectionId(), rec.GetRecordIndex())
		if rec.GetSourceId() != "web-01" || rec.GetChannel() != ingestv1.Channel_CHANNEL_SYSLOG_TCP ||
			rec.GetSourceAuth() != ingestv1.SourceAuth_SOURCE_AUTH_ADDRESS || !strings.HasPrefix(rec.GetPeerAddr(), "127.0.0.1:") ||
			string(rec.GetEventId()) != string(id[:]) || rec.GetGatewayId() != "gw-test" {
			t.Errorf("bản ghi sai phong bì: %v", rec)
		}
	}
	less := func(a, b []byte) bool { return string(a) < string(b) }
	if diff := cmp.Diff(want, got, cmpopts.SortSlices(less)); diff != "" {
		t.Errorf("payload (-muốn +nhận):\n%s", diff)
	}
}

// Địa chỉ chưa khai: kết nối bị đóng trước khi đọc byte nào, được đếm, và nhớ để trang nguồn hiện
// (T-35). Chưa biết (bản chụp quá cũ, hay chưa có) thì cũng đóng nhưng không nhớ: chưa chắc nó lạ.
func TestSyslogTCP_UndeclaredAddress_T35(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	gw := startGateway(t, testkit.NewPKI(t), options{topic: topic, syslogTCP: true, noClientCA: true})
	gw.dir.setAddr("127.0.0.3", answer{verdict: identity.Unsure})

	for range 2 {
		conn := gw.dialTCP(t, "127.0.0.2")
		_, _ = conn.Write([]byte("<86>1 thu\n")) // có thể hỏng vì kết nối đã bị đóng
		wantPlainClosed(t, conn)
	}
	wantPlainClosed(t, gw.dialTCP(t, "127.0.0.3"))

	labels := func(reason string) map[string]string {
		return map[string]string{"door": "syslog_tcp", "reason": reason}
	}
	waitFor(t, "đếm đủ", func() bool {
		return gw.metric(t, "siem_ingest_auth_rejected_total", labels("unknown")) == 2 &&
			gw.metric(t, "siem_ingest_auth_rejected_total", labels("unsure")) == 1
	})
	want := []ingest.UndeclaredSender{{Channel: identity.ChannelSyslogTCP, Address: netip.MustParseAddr("127.0.0.2"), Dropped: 2}}
	if diff := cmp.Diff(want, gw.TakeUndeclared(), cmpopts.EquateComparable(netip.Addr{}),
		cmpopts.IgnoreFields(ingest.UndeclaredSender{}, "LastSeen")); diff != "" {
		t.Errorf("địa chỉ lạ (-muốn +nhận):\n%s", diff)
	}
	consume(t, topic, 0)
}

// Bỏ khai địa chỉ, hay chuyển nó sang nguồn khác, có hiệu lực trên kết nối đang mở ngay ở bản ghi kế
// (INV-09): bản ghi đó không vào ingest.raw.
func TestSyslogTCP_AddressRemoved_INV09(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		then answer
	}{
		{name: "bỏ khai", then: answer{verdict: identity.Unknown}},
		{name: "chuyển nguồn", then: answer{source: "db-01", verdict: identity.Known}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			topic := testkit.Topic(t, 1)
			gw := startGateway(t, testkit.NewPKI(t), options{topic: topic, syslogTCP: true, noClientCA: true})
			gw.dir.setAddr("127.0.0.1", answer{source: "web-01", verdict: identity.Known})
			conn := gw.dialTCP(t, "127.0.0.1")
			send(t, conn, octet(syslog("web-01", 0, 0)))
			gw.waitAcked(t, "web-01", 1, 30*time.Second)

			gw.dir.setAddr("127.0.0.1", tt.then)
			send(t, conn, octet(syslog("web-01", 1, 0)))
			wantPlainClosed(t, conn)
			consume(t, topic, 1)
		})
	}
}

// Dòng dài quá trần một bản ghi bị cắt và mang cờ truncated, dòng kế vẫn đúng: cùng bộ tách khung,
// cùng quy tắc như cửa TLS.
func TestSyslogTCP_LongLine(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	gw := startGateway(t, testkit.NewPKI(t), options{topic: topic, syslogTCP: true, noClientCA: true})
	gw.dir.setAddr("127.0.0.1", answer{source: "web-01", verdict: identity.Known})
	conn := gw.dialTCP(t, "127.0.0.1")
	const size = 300 << 10
	long := []byte("<86>1 " + strings.Repeat("x", size-6))
	send(t, conn, append(long, '\n'))
	send(t, conn, []byte("<86>1 sau\n"))
	gw.waitAcked(t, "web-01", 2, 30*time.Second)
	records := consume(t, topic, 2)
	byIndex := map[uint64]*ingestv1.RawRecord{}
	for _, kr := range records {
		rec := decode(t, kr)
		byIndex[rec.GetRecordIndex()] = rec
	}
	if first := byIndex[0]; !first.GetTruncated() || first.GetOriginalSize() != size || len(first.GetPayload()) != 256<<10 {
		t.Errorf("dòng dài: truncated %v, original %d, payload %d", first.GetTruncated(), first.GetOriginalSize(), len(first.GetPayload()))
	}
	if second := byIndex[1]; second.GetTruncated() || string(second.GetPayload()) != "<86>1 sau" {
		t.Errorf("dòng sau: %q", second.GetPayload())
	}
	if n := gw.metric(t, "siem_ingest_truncated_records_total", map[string]string{"door": "syslog_tcp", "source": "web-01"}); n != 1 {
		t.Errorf("số bản ghi bị cắt = %v, muốn 1", n)
	}
}

// Tắt khi kết nối đang mở và đang rảnh: Run trả về không lỗi, bản ghi đã đọc đều trong ingest.raw, kết
// nối bị đóng.
func TestSyslogTCP_ShutdownCloses(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	gw := startGateway(t, testkit.NewPKI(t), options{topic: topic, syslogTCP: true, noClientCA: true})
	gw.dir.setAddr("127.0.0.1", answer{source: "web-01", verdict: identity.Known})
	conn := gw.dialTCP(t, "127.0.0.1")
	for i := range 5 {
		send(t, conn, octet(syslog("web-01", i, 0)))
	}
	gw.waitAcked(t, "web-01", 5, 30*time.Second)

	gw.stop()
	if err := gw.waitExit(t, 15*time.Second); err != nil {
		t.Errorf("Run khi tắt: %v", err)
	}
	wantPlainClosed(t, conn)
	consume(t, topic, 5)
}

// Cửa TCP thường tắt sẵn. Bật thì log cảnh báo rõ là không mã hoá và danh tính yếu (T-21).
func TestSyslogTCP_OffByDefault_T21(t *testing.T) {
	t.Parallel()
	for _, open := range []bool{false, true} {
		name := "tắt"
		if open {
			name = "bật"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			logs := &lockedBuffer{}
			gw := startGateway(t, testkit.NewPKI(t), options{topic: testkit.Topic(t, 1), syslogTCP: open, noClientCA: true, logs: logs})
			if (gw.TCPAddr() != nil) != open {
				t.Errorf("TCPAddr = %v, muốn mở = %v", gw.TCPAddr(), open)
			}
			warned := false
			for line := range strings.Lines(logs.String()) {
				if strings.Contains(line, "level=WARN") && strings.Contains(line, "not encrypted") {
					warned = true
				}
			}
			if warned != open {
				t.Errorf("cảnh báo không mã hoá = %v, muốn %v:\n%s", warned, open, logs.String())
			}
		})
	}
}

// Trần kết nối cũng áp cho cửa TCP thường (T-22): kết nối vượt trần nằm chờ, chưa được đọc, tới khi
// một kết nối đóng.
func TestSyslogTCP_ConnectionLimit_T22(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	gw := startGateway(t, testkit.NewPKI(t), options{topic: topic, syslogTCP: true, noClientCA: true, syslogLimit: 1})
	gw.dir.setAddr("127.0.0.1", answer{source: "web-01", verdict: identity.Known})
	first := gw.dialTCP(t, "127.0.0.1")
	send(t, first, octet(syslog("web-01", 0, 0)))
	gw.waitAcked(t, "web-01", 1, 30*time.Second)

	second := gw.dialTCP(t, "127.0.0.1") // hệ điều hành nhận, chờ ở hàng đợi accept
	send(t, second, octet(syslog("web-01", 1, 0)))
	time.Sleep(500 * time.Millisecond) // đủ để một bản ghi được đọc nếu trần không chặn
	if got := gw.acked("web-01"); got != 1 {
		t.Fatalf("kết nối thứ hai đã được đọc khi đang đầy trần: acked %d", got)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	gw.waitAcked(t, "web-01", 2, 30*time.Second)
}
