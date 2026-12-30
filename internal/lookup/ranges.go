package lookup

import (
	"encoding/binary"
	"math"
	"net/netip"
	"slices"
)

// Tra dải địa chỉ (LLD 12 mục 3.10). Mọi địa chỉ nằm trong một không gian 128 bit, IPv4 ở dạng bọc ::ffff:a.b.c.d, nên
// chỉ có một đường mã cho cả hai.
//
// Hai dải CIDR không bao giờ chồng nhau một phần: hoặc rời nhau, hoặc dải này nằm trọn trong dải kia. Vì vậy cả bảng
// trải phẳng được thành các đoạn rời nhau, mỗi đoạn mang dòng của dải hẹp nhất phủ nó, và một lần tra là một lần tìm
// nhị phân trên mảng điểm đầu đoạn. Cách này gọn hơn cây tiền tố (nhiều nhất 2n+1 đoạn, 20 byte mỗi đoạn) và không có
// con trỏ nào cho bộ dọn rác phải đi theo.

// u128 là một địa chỉ viết thành hai số 64 bit, nửa cao trước.
type u128 struct{ hi, lo uint64 }

// toU128 đổi một địa chỉ thành số 128 bit; IPv4 nằm ở dạng bọc.
func toU128(a netip.Addr) u128 {
	b := a.As16()
	return u128{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}

// compare trả -1, 0 hay 1 khi a nhỏ hơn, bằng hay lớn hơn b.
func (a u128) compare(b u128) int {
	switch {
	case a.hi < b.hi, a.hi == b.hi && a.lo < b.lo:
		return -1
	case a == b:
		return 0
	}
	return 1
}

// next trả địa chỉ liền sau a. Sai khi a là địa chỉ cuối cùng, vì không còn gì sau nó.
func (a u128) next() (u128, bool) {
	if a.lo < math.MaxUint64 {
		return u128{a.hi, a.lo + 1}, true
	}
	if a.hi < math.MaxUint64 {
		return u128{a.hi + 1, 0}, true
	}
	return u128{}, false
}

// span là một dải của bảng: từ start tới end, gồm cả hai đầu, thuộc dòng owner-1.
type span struct {
	start, end u128
	owner      uint32
}

// spanOf trả dải 128 bit của một tiền tố đã che bit thừa, của dòng thứ row.
func spanOf(p netip.Prefix, row int) span {
	bits := p.Bits()
	if p.Addr().Is4() {
		bits += mapped.Bits()
	}
	start := toU128(p.Addr())
	end := start
	// Bật mọi bit sau độ dài dải. Dịch một uint64 đi 64 bit cho 0 trong Go, nên hai đầu mút không cần nhánh riêng.
	if bits < 64 {
		end.hi |= math.MaxUint64 >> bits
		end.lo = math.MaxUint64
	} else {
		end.lo |= math.MaxUint64 >> (bits - 64)
	}
	// row < MaxRows nên row+1 vừa uint32.
	return span{start: start, end: end, owner: uint32(row + 1)} //nolint:gosec // G115: bị MaxRows chặn
}

// ranges là các đoạn rời nhau, xếp tăng dần. Đoạn thứ i chạy từ starts[i] tới ngay trước starts[i+1] và thuộc dòng
// owners[i]-1; owners[i] == 0 là khoảng trống. Không sửa sau khi dựng, nên nhiều goroutine tra cùng lúc được.
type ranges struct {
	starts []u128
	owners []uint32
}

// buildRanges trải các dải thành đoạn rời nhau. spans không được có hai dải trùng nhau; hàm xếp lại chính slice đó.
//
// Đi theo điểm đầu, dải rộng trước dải hẹp, giữ một ngăn xếp các dải đang mở: dải mới mở một đoạn của nó, và khi một
// dải hết thì đoạn sau đó trả lại cho dải bao ngoài (đỉnh ngăn xếp còn lại).
func buildRanges(spans []span) ranges {
	slices.SortFunc(spans, func(a, b span) int {
		if c := a.start.compare(b.start); c != 0 {
			return c
		}
		return b.end.compare(a.end) // cùng điểm đầu thì dải rộng (điểm cuối lớn) đứng trước
	})
	// n dải cho nhiều nhất 2n+1 đoạn; cấp một lần để không chép mảng giữa chừng.
	r := ranges{starts: make([]u128, 0, 2*len(spans)+1), owners: make([]uint32, 0, 2*len(spans)+1)}
	var open []span // ngăn xếp: mỗi dải nằm trong dải ngay dưới nó
	closeBefore := func(limit *u128) {
		for len(open) > 0 {
			top := open[len(open)-1]
			if limit != nil && top.end.compare(*limit) >= 0 {
				return
			}
			open = open[:len(open)-1]
			after, ok := top.end.next()
			if !ok {
				continue
			}
			var outer uint32
			if len(open) > 0 {
				outer = open[len(open)-1].owner
			}
			r.begin(after, outer)
		}
	}
	for _, s := range spans {
		closeBefore(&s.start)
		r.begin(s.start, s.owner)
		open = append(open, s)
	}
	closeBefore(nil)
	return r
}

// begin mở một đoạn tại start. Đoạn trước mở ở cùng điểm thì bị thay, vì nó rỗng. Hai đoạn liền nhau cùng chủ được gộp.
func (r *ranges) begin(start u128, owner uint32) {
	n := len(r.starts)
	if n > 0 && r.starts[n-1] == start {
		r.owners[n-1] = owner
		if n > 1 && r.owners[n-2] == owner {
			r.starts, r.owners = r.starts[:n-1], r.owners[:n-1]
		}
		return
	}
	if n > 0 && r.owners[n-1] == owner {
		return
	}
	r.starts, r.owners = append(r.starts, start), append(r.owners, owner)
}

// find trả dòng của dải hẹp nhất chứa a; sai khi không dải nào chứa.
func (r ranges) find(a u128) (row int, ok bool) {
	i, exact := slices.BinarySearchFunc(r.starts, a, u128.compare)
	if !exact {
		i-- // đoạn chứa a mở ở điểm đầu lớn nhất không quá a
	}
	if i < 0 || r.owners[i] == 0 {
		return 0, false
	}
	return int(r.owners[i] - 1), true
}
