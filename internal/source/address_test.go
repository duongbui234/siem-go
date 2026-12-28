package source_test

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/duongbui234/siem-go/internal/source"
)

// TestParseCIDR_T35 kiểm chữ người khai gõ: địa chỉ trần là /32 hay /128, dạng IPv4-mapped đổi về IPv4, và dải rộng
// hơn /8 (IPv4) hay /32 (IPv6) bị từ chối, vì một dải rộng là mở cửa danh tính yếu cho cả mạng.
func TestParseCIDR_T35(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, in string
		want     string // rỗng khi muốn lỗi
		err      error
		say      string // một mẩu câu lỗi phải có
	}{
		{name: "địa chỉ IPv4 trần", in: "10.1.2.3", want: "10.1.2.3/32"},
		{name: "địa chỉ IPv6 trần", in: "2001:db8::1", want: "2001:db8::1/128"},
		{name: "dải IPv4", in: "192.168.0.0/24", want: "192.168.0.0/24"},
		{name: "khoảng trắng hai đầu", in: "  127.0.0.1/32 ", want: "127.0.0.1/32"},
		{name: "rộng nhất còn nhận, IPv4", in: "10.0.0.0/8", want: "10.0.0.0/8"},
		{name: "rộng nhất còn nhận, IPv6", in: "2001:db8::/32", want: "2001:db8::/32"},
		{name: "IPv4-mapped trần", in: "::ffff:10.1.2.3", want: "10.1.2.3/32"},
		{name: "dải IPv4-mapped", in: "::ffff:10.0.0.0/104", want: "10.0.0.0/8"},
		{name: "quá rộng, IPv4", in: "0.0.0.0/7", err: source.ErrAddressTooWide},
		{name: "cả Internet", in: "0.0.0.0/0", err: source.ErrAddressTooWide},
		{name: "quá rộng, IPv6", in: "2001::/16", err: source.ErrAddressTooWide},
		{name: "cả IPv6", in: "::/0", err: source.ErrAddressTooWide},
		{name: "quá rộng sau khi bỏ dạng mapped", in: "::ffff:0.0.0.0/96", err: source.ErrAddressTooWide},
		{name: "còn bit ngoài mặt nạ", in: "10.1.2.3/8", err: source.ErrBadAddress, say: "10.0.0.0/8"},
		{name: "mặt nạ quá dài", in: "10.0.0.0/33", err: source.ErrBadAddress},
		{name: "có zone", in: "fe80::1%eth0", err: source.ErrBadAddress},
		{name: "tên máy", in: "router-1", err: source.ErrBadAddress},
		{name: "rỗng", in: "", err: source.ErrBadAddress},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := source.ParseCIDR(tt.in)
			if !errors.Is(err, tt.err) {
				t.Fatalf("ParseCIDR(%q) lỗi = %v, muốn %v", tt.in, err, tt.err)
			}
			if tt.err != nil {
				if !strings.Contains(err.Error(), tt.say) {
					t.Errorf("lỗi %q không nói %q", err, tt.say)
				}
				return
			}
			if got.String() != tt.want {
				t.Errorf("ParseCIDR(%q) = %s, muốn %s", tt.in, got, tt.want)
			}
		})
	}
}

// address dựng một dòng của bảng địa chỉ.
func address(ch source.Channel, cidr, id string) source.Address {
	return source.Address{Channel: ch, CIDR: netip.MustParsePrefix(cidr), SourceID: id}
}

// TestAddressIndex_NarrowestWins: dải hẹp nhất chứa địa chỉ thắng, hai cổng tách nhau, địa chỉ IPv4-mapped (cổng nghe
// hai họ địa chỉ trả dạng này) khớp dải IPv4, và địa chỉ có zone vẫn khớp.
func TestAddressIndex_NarrowestWins(t *testing.T) {
	t.Parallel()
	idx := source.IndexAddresses([]source.Address{
		address(source.ChannelSyslogTCP, "10.0.0.0/8", "lon"),
		address(source.ChannelSyslogTCP, "10.1.0.0/16", "vua"),
		address(source.ChannelSyslogTCP, "10.1.2.3/32", "mot-may"),
		address(source.ChannelSyslogUDP, "10.1.2.3/32", "udp"),
		address(source.ChannelSyslogTCP, "fe80::/64", "link-local"),
	})
	tests := []struct {
		name string
		ch   source.Channel
		addr string
		want string // rỗng: không dải nào chứa
	}{
		{name: "một máy", ch: source.ChannelSyslogTCP, addr: "10.1.2.3", want: "mot-may"},
		{name: "dải vừa", ch: source.ChannelSyslogTCP, addr: "10.1.9.9", want: "vua"},
		{name: "dải lớn", ch: source.ChannelSyslogTCP, addr: "10.200.0.1", want: "lon"},
		{name: "ngoài mọi dải", ch: source.ChannelSyslogTCP, addr: "11.0.0.1"},
		{name: "cổng kia", ch: source.ChannelSyslogUDP, addr: "10.1.2.3", want: "udp"},
		{name: "cổng kia không có dải", ch: source.ChannelSyslogUDP, addr: "10.1.9.9"},
		{name: "IPv4-mapped", ch: source.ChannelSyslogTCP, addr: "::ffff:10.1.2.3", want: "mot-may"},
		{name: "IPv6 có zone", ch: source.ChannelSyslogTCP, addr: "fe80::5%eth0", want: "link-local"},
		{name: "IPv6 ngoài dải", ch: source.ChannelSyslogTCP, addr: "2001:db8::1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := idx.Find(tt.ch, netip.MustParseAddr(tt.addr))
			if ok != (tt.want != "") || got.SourceID != tt.want {
				t.Errorf("Find(%s, %s) = %q, %v; muốn %q", tt.ch, tt.addr, got.SourceID, ok, tt.want)
			}
		})
	}
	// Bảng rỗng và địa chỉ zero không làm hỏng gì.
	if _, ok := source.IndexAddresses(nil).Find(source.ChannelSyslogTCP, netip.MustParseAddr("10.0.0.1")); ok {
		t.Error("bảng rỗng mà khớp")
	}
	if _, ok := idx.Find(source.ChannelSyslogTCP, netip.Addr{}); ok {
		t.Error("địa chỉ zero mà khớp")
	}
}

// TestTable_AddressesRoundTrip_INV15: bảng địa chỉ đi qua tệp bản chụp (JSON) không mất gì, và một tệp ghi bởi bản cũ,
// chưa có phần này, vẫn đọc được thành bảng địa chỉ rỗng. Không đi vào Sizes: rỗng là bình thường.
func TestTable_AddressesRoundTrip_INV15(t *testing.T) {
	t.Parallel()
	table := source.Table{
		StorageClasses: map[int]int{0: 90},
		Sources:        map[string]source.Source{"web-01": {ID: "web-01"}},
		Identities:     map[source.Hash]source.Identity{},
		Addresses:      []source.Address{address(source.ChannelSyslogTCP, "10.1.0.0/16", "web-01")},
	}
	data, err := json.Marshal(table)
	if err != nil {
		t.Fatal(err)
	}
	var got source.Table
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(table.Addresses, got.Addresses, cmpopts.EquateComparable(netip.Prefix{})); diff != "" {
		t.Errorf("địa chỉ sau một vòng (-muốn +nhận):\n%s", diff)
	}
	var old source.Table
	if err := json.Unmarshal([]byte(`{"storage_classes":{},"sources":{},"identities":{}}`), &old); err != nil || old.Addresses != nil {
		t.Errorf("tệp của bản cũ = %v, %v; muốn không lỗi và không địa chỉ nào", old.Addresses, err)
	}
	if n := len(table.Sizes()); n != 2 {
		t.Errorf("Sizes có %d phần, muốn 2: bảng địa chỉ rỗng không được làm bản chụp bị từ chối", n)
	}
}

// FuzzParseCIDR: chữ từ form trên web, từ dòng lệnh. Không panic; kết quả được nhận thì đã bỏ dạng mapped, không còn
// bit ngoài mặt nạ, không rộng hơn trần, và đọc lại chính nó ra đúng nó.
func FuzzParseCIDR(f *testing.F) {
	for _, s := range []string{"10.0.0.0/8", "::ffff:10.0.0.0/104", "2001:db8::/32", "fe80::1%eth0", "1.2.3.4", "/", "10.0.0.0/-1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p, err := source.ParseCIDR(s)
		if err != nil {
			return
		}
		minBits := 8
		if p.Addr().Is6() {
			minBits = 32
		}
		if !p.IsValid() || p.Addr().Is4In6() || p != p.Masked() || p.Bits() < minBits {
			t.Fatalf("ParseCIDR(%q) = %s không đúng luật", s, p)
		}
		if again, err := source.ParseCIDR(p.String()); err != nil || again != p {
			t.Fatalf("đọc lại %s = %s, %v", p, again, err)
		}
	})
}

// BenchmarkAddressIndex đo việc tra chạy ở mỗi bản ghi của syslog không mã hoá, trên bảng đầy trần.
func BenchmarkAddressIndex(b *testing.B) {
	table := make([]source.Address, 0, source.MaxAddresses)
	for i := range source.MaxAddresses {
		table = append(table, source.Address{
			Channel: source.ChannelSyslogTCP, SourceID: "web-01",
			CIDR: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24),
		})
	}
	idx := source.IndexAddresses(table)
	hit, miss := netip.MustParseAddr("10.3.255.7"), netip.MustParseAddr("192.0.2.1")
	b.ReportAllocs()
	for b.Loop() {
		idx.Find(source.ChannelSyslogTCP, hit)
		idx.Find(source.ChannelSyslogTCP, miss)
	}
}
