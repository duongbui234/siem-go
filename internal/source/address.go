package source

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Địa chỉ đã khai cho syslog không mã hoá (LLD 10 mục 3.11, ADR-0023): danh tính YẾU của nguồn, là cặp (cổng nghe, dải
// địa chỉ). Địa chỉ gửi là thuộc tính của kết nối, không phải nội dung log, nên quy tắc "nguồn lấy từ danh tính kết nối"
// không đổi (INV-03); nhưng địa chỉ giả được, nhất là qua UDP, nên nơi nào hiện nó đều nói đây là danh tính yếu.

// Channel là cổng syslog không mã hoá mà một địa chỉ được khai cho; chữ của nó là giá trị cột channel.
type Channel string

const (
	// ChannelSyslogTCP là cổng syslog TCP thường.
	ChannelSyslogTCP Channel = "syslog_tcp"
	// ChannelSyslogUDP là cổng syslog UDP.
	ChannelSyslogUDP Channel = "syslog_udp"
)

const (
	// MaxAddresses là trần số dải địa chỉ của một bản cài (LLD 10 mục 5): bản chụp đọc cả bảng.
	MaxAddresses = 1024
	// minBitsV4, minBitsV6 là độ dài mặt nạ ngắn nhất được khai: rộng hơn là mở cửa danh tính yếu cho cả mạng. Ràng
	// buộc của bảng giữ đúng hai số này; ở đây để trả lỗi nói được, trước khi chạm kho.
	minBitsV4, minBitsV6 = 8, 32
	// mappedBits là số bit đứng trước phần IPv4 trong một địa chỉ IPv4-mapped (::ffff:a.b.c.d).
	mappedBits = 96
)

// Lỗi về địa chỉ. Người gọi hỏi bằng errors.Is.
var (
	// ErrBadAddress: không phải địa chỉ IP hay dải CIDR dùng được.
	ErrBadAddress = errors.New("bad address")
	// ErrAddressTooWide: dải rộng hơn /8 (IPv4) hay /32 (IPv6).
	ErrAddressTooWide = errors.New("address range too wide")
	// ErrBadChannel: không phải syslog_tcp hay syslog_udp.
	ErrBadChannel = errors.New("unknown channel")
)

// Address là một dải địa chỉ đã khai cho nguồn SourceID trên cổng Channel. netip.Prefix tự ghi ra JSON thành chữ, nên
// bản chụp trên đĩa đọc được bằng mắt.
type Address struct {
	Channel   Channel      `json:"channel"`
	CIDR      netip.Prefix `json:"cidr"`
	SourceID  string       `json:"source_id"`
	CreatedAt time.Time    `json:"created_at"`
}

// ParseCIDR đọc chữ người khai gõ (form web, dòng lệnh): một địa chỉ, thành /32 hay /128, hoặc một dải CIDR. Địa chỉ
// và dải dạng IPv4-mapped đổi về IPv4, vì cửa nhận cũng bỏ dạng đó trước khi tra. Bit ngoài mặt nạ ("10.1.2.3/8") là
// lỗi kèm gợi ý thay vì tự cắt: người gõ thường muốn một máy, và cắt im lặng là khai cả 16 triệu địa chỉ.
//
// Lỗi: ErrBadAddress (không đọc được, có zone, còn bit ngoài mặt nạ), ErrAddressTooWide.
func ParseCIDR(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil { // ParsePrefix từ chối luôn địa chỉ có zone
			return netip.Prefix{}, fmt.Errorf("%w %q: want an IP address or a range like 10.0.0.0/24", ErrBadAddress, s)
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("%w %q: want an IP address or a range like 10.0.0.0/24", ErrBadAddress, s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() && p.Bits() >= mappedBits {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-mappedBits)
	}
	// Dải IPv4-mapped ngắn hơn /96 còn phần ::ffff nằm ngoài mặt nạ, nên câu này từ chối nó luôn.
	if p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("%w %q: bits are set outside the mask, did you mean %s", ErrBadAddress, s, p.Masked())
	}
	narrowest := minBitsV4
	if p.Addr().Is6() {
		narrowest = minBitsV6
	}
	if p.Bits() < narrowest {
		return netip.Prefix{}, fmt.Errorf("%w: %s, want at most /%d for IPv4 and /%d for IPv6", ErrAddressTooWide, p, minBitsV4, minBitsV6)
	}
	return p, nil
}

// rangeKey là một dải trên một cổng; lengthKey là một họ địa chỉ trên một cổng.
type (
	rangeKey struct {
		channel Channel
		prefix  netip.Prefix
	}
	lengthKey struct {
		channel Channel
		v4      bool
	}
)

// AddressIndex tra "địa chỉ này trên cổng này thuộc nguồn nào" cho đường chạy theo từng bản ghi. Với mỗi độ dài mặt nạ
// đang được dùng, từ dài tới ngắn, nó cắt địa chỉ tới độ dài đó và tra một map: chi phí theo số độ dài (thường một tới
// ba), không theo số dải. Duyệt cả 1.024 dải ở mỗi bản ghi thì đắt hơn phần còn lại của đường nhận. Không sửa sau khi
// dựng nên dùng được từ nhiều goroutine.
type AddressIndex struct {
	ranges  map[rangeKey]Address
	lengths map[lengthKey][]int // xếp giảm dần
}

// IndexAddresses dựng chỉ mục của bảng địa chỉ addresses, một lần cho mỗi bản chụp. addresses rỗng hay nil cho chỉ mục
// không khớp gì. Dải không hợp lệ (tệp bản chụp bị sửa tay) thì bị bỏ.
func IndexAddresses(addresses []Address) *AddressIndex {
	x := &AddressIndex{ranges: make(map[rangeKey]Address, len(addresses)), lengths: map[lengthKey][]int{}}
	for _, a := range addresses {
		if !a.CIDR.IsValid() {
			continue
		}
		p := a.CIDR.Masked()
		x.ranges[rangeKey{a.Channel, p}] = a
		k := lengthKey{a.Channel, p.Addr().Is4()}
		if !slices.Contains(x.lengths[k], p.Bits()) {
			x.lengths[k] = append(x.lengths[k], p.Bits())
		}
	}
	for _, bits := range x.lengths {
		slices.Sort(bits)
		slices.Reverse(bits) // dải hẹp nhất, tức mặt nạ dài nhất, được hỏi trước
	}
	return x
}

// Find trả dải hẹp nhất chứa addr trên cổng ch; ok = false là không dải nào. Bỏ dạng IPv4-mapped trước (cổng nghe cả
// hai họ trả địa chỉ IPv4 dạng đó) và bỏ zone. Không cấp phát, không chặn.
func (x *AddressIndex) Find(ch Channel, addr netip.Addr) (a Address, ok bool) {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return Address{}, false
	}
	for _, bits := range x.lengths[lengthKey{ch, addr.Is4()}] {
		p, err := addr.Prefix(bits) // Prefix bỏ zone; lỗi chỉ khi bits quá dài cho họ này, không thể ở đây
		if err != nil {
			continue
		}
		if a, ok = x.ranges[rangeKey{ch, p}]; ok {
			return a, true
		}
	}
	return Address{}, false
}
