// Package lookup giữ bảng tra của bản cài (LLD 12 mục 3.10): đọc tệp CSV, đưa khoá về một dạng, đóng cả bảng thành một
// bản không sửa được, ghi và đọc PostgreSQL, và tra một giá trị. Khoá IP khớp dải hẹp nhất; tên miền, băm và chữ khớp
// đúng cả khoá. Gói chỉ biết PostgreSQL và platform: ai dùng bảng thì import nó, không ngược lại.
package lookup

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Trần của một bảng và của cả bản cài (INV-10). Một bản nằm trọn trong bộ nhớ của mọi tiến trình dùng nó, nên mỗi
// trần là một giới hạn bộ nhớ.
const (
	// MaxRows là số dòng dữ liệu tối đa của một bản.
	MaxRows = 1_000_000
	// MaxSize là số byte tối đa của tệp đưa vào, và của một bản khi chưa nén.
	MaxSize = 64 << 20
	// MaxColumns là số cột tối đa, kể cả cột khoá.
	MaxColumns = 20
	// MaxTables là số bảng tối đa, kể cả bảng đi kèm chưa có dữ liệu.
	MaxTables = 50
	// MaxCell là số byte tối đa của một ô. Ô được chép vào kết quả của mỗi sự kiện khớp, nên một ô khổng lồ là một
	// đường làm phình cảnh báo.
	MaxCell = 1024
)

// Kind là loại khoá của một bảng. Nó quyết định khoá được chuẩn hoá lúc nạp và được khớp thế nào.
type Kind string

// Bốn loại khoá. Giá trị là thứ ghi vào tệp khai, cột kind của PostgreSQL và cờ -kind.
const (
	// KindIP: khoá là địa chỉ hay dải CIDR; giá trị khớp dải hẹp nhất chứa nó.
	KindIP Kind = "ip"
	// KindDomain: tên miền hay tên máy; chữ thường ASCII, không dấu chấm cuối.
	KindDomain Kind = "domain"
	// KindHash: băm của tệp, viết bằng hex; chữ thường.
	KindHash Kind = "hash"
	// KindText: chữ khác (tên tài khoản, mã…), không phân biệt hoa thường ASCII, được cất ở dạng chữ thường.
	KindText Kind = "text"
)

// ParseKind đổi chữ người vận hành gõ thành Kind. Lỗi khi chữ đó không phải một trong bốn loại.
func ParseKind(s string) (Kind, error) {
	switch k := Kind(s); k {
	case KindIP, KindDomain, KindHash, KindText:
		return k, nil
	}
	return "", fmt.Errorf("unknown kind %q: use ip, domain, hash or text", s)
}

// nameForm là dạng của tên bảng và tên cột. Tên đi vào câu truy vấn (`lookup <bảng>`, `<tên>.<cột>`) và sau này vào tên
// dictionary của ClickHouse, nên chỉ nhận thứ an toàn ở mọi nơi đó mà không cần thoát.
var nameForm = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// ValidName báo s dùng được làm tên bảng hay tên cột.
func ValidName(s string) bool { return nameForm.MatchString(s) }

// reservedPrefix là đầu tên của các bảng first_seen trong câu truy vấn (ADR-0061). lookup không được import query
// (depguard), nên tiền tố khai lại ở đây; test của internal/app so nó với query.SeenPrefix.
const reservedPrefix = "first_seen_"

// ReservedName báo s không đặt được cho bảng của người dùng vì "lookup first_seen_…" đọc lịch sử lần đầu thấy chứ không
// đọc bảng tra: bảng mang tên đó nạp được mà không câu nào đọc tới. Chỉ áp cho tên bảng, không áp cho tên cột. Hàm thuần.
func ReservedName(s string) bool { return strings.HasPrefix(s, reservedPrefix) }

// mapped là khối IPv6 chứa mọi địa chỉ IPv4 ở dạng bọc (::ffff:0:0/96).
var mapped = netip.MustParsePrefix("::ffff:0.0.0.0/96")

// parsePrefix đọc một khoá của bảng IP: một địa chỉ, hay một dải CIDR. Địa chỉ đơn thành dải dài hết cỡ. IPv4 viết ở
// dạng bọc IPv6 được gỡ về IPv4, để một địa chỉ chỉ có một cách viết và hai dòng trùng nhau bị bắt.
//
// Hai thứ bị từ chối thay vì sửa lặng lẽ: bit còn bật sau độ dài dải ("10.0.0.1/8" gần như chắc là gõ nhầm), và dải
// IPv6 trùm lên cả khối IPv4 bọc (như "::/0"), vì ở ClickHouse lẫn ở đây nó khớp mọi địa chỉ IPv4.
func parsePrefix(s string) (netip.Prefix, error) {
	var p netip.Prefix
	if strings.Contains(s, "/") {
		parsed, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, errors.New("this is not an address or a CIDR range")
		}
		p = parsed
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, errors.New("this is not an address or a CIDR range")
		}
		if a.Zone() != "" {
			return netip.Prefix{}, errors.New("an address with a zone cannot be a key")
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("bits are set after the prefix length; write %s", p.Masked())
	}
	// Đã che bit thừa, nên địa chỉ còn ở dạng bọc thì dải dài ít nhất 96 bit.
	if p.Addr().Is4In6() {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-mapped.Bits()), nil
	}
	if p.Addr().Is6() && p.Bits() < mapped.Bits() && p.Contains(mapped.Addr()) {
		return netip.Prefix{}, errors.New("this IPv6 range covers every IPv4 address; write IPv4 ranges as IPv4")
	}
	return p, nil
}

// normalizeKey đưa khoá của một dòng về dạng được lưu. Hai khoá cho cùng một kết quả là một khoá. Lỗi là lời nói với
// người đưa tệp vào.
func (k Kind) normalizeKey(s string) (string, error) {
	switch k {
	case KindIP:
		p, err := parsePrefix(strings.TrimSpace(s))
		if err != nil {
			return "", err
		}
		if p.IsSingleIP() {
			return p.Addr().String(), nil
		}
		return p.String(), nil
	case KindDomain:
		key := foldDomain(strings.TrimSpace(s))
		for i := range len(key) {
			switch c := key[i]; {
			case c >= 0x80:
				return "", errors.New("write an internationalised name in its punycode form (xn--)")
			case c <= ' ' || c == 0x7f:
				return "", errors.New("a name cannot hold a space")
			}
		}
		switch {
		case key == "":
			return "", errors.New("the key is empty")
		// Ba dạng dưới được cất thì không bao giờ khớp gì, mà người viết lại tưởng là đang chặn cả tên miền con.
		case strings.Contains(key, "*"):
			return "", errors.New("wildcards are not supported; list each name")
		case key[0] == '.' || key[len(key)-1] == '.':
			return "", errors.New("write the full name, without a leading or a doubled trailing dot")
		}
		return key, nil
	case KindHash:
		key := lowerASCII(strings.TrimSpace(s))
		notHex := func(r rune) bool { return (r < '0' || r > '9') && (r < 'a' || r > 'f') }
		if key == "" || strings.ContainsFunc(key, notHex) {
			return "", errors.New("a hash is written in hex digits")
		}
		return key, nil
	case KindText:
		if s == "" {
			return "", errors.New("the key is empty")
		}
		return lowerASCII(s), nil
	}
	return "", fmt.Errorf("unknown kind %q", k)
}

// probe đưa một giá trị lấy từ sự kiện về dạng so được với khoá đã lưu của tên miền, băm và chữ. Phải gập chữ đúng như
// normalizeKey, và chỉ ASCII: sau này ClickHouse dùng lower(), không gập chữ ngoài ASCII (INV-08). Với ba loại đó, một
// khoá đã lưu đúng dạng thì probe trả chính nó; build dựa vào điều này.
//
// Chữ gập như phép "=" của ô tìm: tên tài khoản Windows không phân biệt hoa thường, nên danh sách ghi "Administrator"
// phải khớp "administrator" trong log (ddevtk, 30/12/2026).
func (k Kind) probe(s string) string {
	switch k {
	case KindDomain:
		return foldDomain(s)
	case KindHash, KindText:
		return lowerASCII(s)
	case KindIP: // địa chỉ được so theo số
	}
	return s
}

// foldDomain hạ chữ ASCII và bỏ một dấu chấm cuối: "Evil.Example." và "evil.example" là một tên.
func foldDomain(s string) string { return lowerASCII(strings.TrimSuffix(s, ".")) }

// lowerASCII hạ A–Z, giữ nguyên mọi byte khác.
func lowerASCII(s string) string {
	for i := range len(s) {
		if c := s[i]; 'A' <= c && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if 'A' <= b[j] && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}
