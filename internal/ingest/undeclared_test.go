package ingest

import (
	"net/netip"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/duongbui234/siem-go/internal/ingest/identity"
)

// Bài nằm trong gói ingest vì senderMemory không xuất ra ngoài: Gateway chỉ cho lấy ra và trả lại, qua
// TakeUndeclared và ReturnUndeclared.

// sender dựng một địa chỉ lạ cho bảng muốn.
func sender(c identity.Channel, addr string, at time.Time, dropped int64) UndeclaredSender {
	return UndeclaredSender{Channel: c, Address: netip.MustParseAddr(addr), LastSeen: at, Dropped: dropped}
}

// TestUndeclared_Bounded_T35: địa chỉ lạ được nhớ có trần, địa chỉ lâu không thấy nhất ra trước, số lần bị bỏ cộng
// dồn theo (cổng, địa chỉ); lấy ra thì đếm lại từ đầu, ghi hỏng thì trả lại mà không đè số mới hơn.
func TestUndeclared_Bounded_T35(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC)
	at := func(i int) time.Time { return t0.Add(time.Duration(i) * time.Second) }
	addrs := cmpopts.EquateComparable(netip.Addr{})

	t.Run("cộng dồn theo cổng và địa chỉ", func(t *testing.T) {
		t.Parallel()
		var m senderMemory
		if !m.add(identity.ChannelSyslogTCP, netip.MustParseAddr("::ffff:192.0.2.1"), at(0)) {
			t.Error("lần đầu phải báo là địa chỉ mới")
		}
		if m.add(identity.ChannelSyslogTCP, netip.MustParseAddr("192.0.2.1"), at(1)) {
			t.Error("lần hai không còn là địa chỉ mới")
		}
		m.add(identity.ChannelSyslogUDP, netip.MustParseAddr("192.0.2.1"), at(2))
		m.add(identity.ChannelSyslogTCP, netip.MustParseAddr("fe80::1%eth0"), at(3))
		want := []UndeclaredSender{
			sender(identity.ChannelSyslogTCP, "fe80::1", at(3), 1),
			sender(identity.ChannelSyslogUDP, "192.0.2.1", at(2), 1),
			sender(identity.ChannelSyslogTCP, "192.0.2.1", at(1), 2),
		}
		if diff := cmp.Diff(want, m.take(), addrs); diff != "" {
			t.Errorf("take (-muốn +nhận):\n%s", diff)
		}
		if got := m.take(); len(got) != 0 {
			t.Errorf("take lần hai = %v, muốn rỗng", got)
		}
	})

	t.Run("trần, cũ nhất ra", func(t *testing.T) {
		t.Parallel()
		var m senderMemory
		addr := func(i int) netip.Addr {
			return netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}) //nolint:gosec // G115: i nhỏ hơn 65.536
		}
		for i := range maxUndeclared {
			m.add(identity.ChannelSyslogTCP, addr(i), at(i))
		}
		m.add(identity.ChannelSyslogTCP, addr(0), at(1000)) // địa chỉ cũ nhất gửi lại: nay là mới nhất
		for i := maxUndeclared; i < maxUndeclared+50; i++ {
			m.add(identity.ChannelSyslogTCP, addr(i), at(1000+i))
		}
		got := m.take()
		if len(got) != maxUndeclared {
			t.Fatalf("nhớ %d địa chỉ, muốn %d", len(got), maxUndeclared)
		}
		kept := map[netip.Addr]int64{}
		for _, s := range got {
			kept[s.Address] = s.Dropped
		}
		if kept[addr(0)] != 2 {
			t.Errorf("địa chỉ gửi lại bị đẩy ra, số = %d", kept[addr(0)])
		}
		for i := 1; i <= 50; i++ {
			if _, ok := kept[addr(i)]; ok {
				t.Fatalf("địa chỉ %s cũ nhất vẫn còn", addr(i))
			}
		}
	})

	t.Run("trả lại khi ghi hỏng", func(t *testing.T) {
		t.Parallel()
		var m senderMemory
		m.add(identity.ChannelSyslogTCP, netip.MustParseAddr("192.0.2.1"), at(0))
		m.add(identity.ChannelSyslogTCP, netip.MustParseAddr("192.0.2.2"), at(1))
		taken := m.take()
		m.add(identity.ChannelSyslogTCP, netip.MustParseAddr("192.0.2.1"), at(5))
		m.add(identity.ChannelSyslogTCP, netip.MustParseAddr("192.0.2.3"), at(6))
		m.put(taken)
		want := []UndeclaredSender{
			sender(identity.ChannelSyslogTCP, "192.0.2.3", at(6), 1),
			sender(identity.ChannelSyslogTCP, "192.0.2.1", at(5), 2),
			sender(identity.ChannelSyslogTCP, "192.0.2.2", at(1), 1),
		}
		if diff := cmp.Diff(want, m.take(), addrs); diff != "" {
			t.Errorf("sau khi trả lại (-muốn +nhận):\n%s", diff)
		}
	})
}
