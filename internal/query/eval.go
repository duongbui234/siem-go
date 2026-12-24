package query

import (
	"cmp"
	"net/netip"
	"strconv"
	"strings"
)

// match báo dòng r có thoả điều kiện e không; e nil là mọi dòng. Đây là định nghĩa nghĩa của một
// câu (LLD 04 mục 3.1): đường ClickHouse chỉ được đẩy xuống những phần cho đúng cùng câu trả lời.
// Không cấp phát, vì chạy trên từng dòng Go quét (tới một triệu dòng mỗi câu).
func match(e Expr, r *Row) bool {
	switch n := e.(type) {
	case nil:
		return true
	case *And:
		for _, a := range n.Args {
			if !match(a, r) {
				return false
			}
		}
		return true
	case *Or:
		for _, a := range n.Args {
			if match(a, r) {
				return true
			}
		}
		return false
	case *Not:
		return !match(n.X, r)
	case *Compare:
		return holds(n, r.Values[n.Field])
	}
	return false // không xảy ra: Expr chỉ có bốn loại ở trên
}

// holds báo phép so c đúng với giá trị v của sự kiện; v rỗng nghĩa là sự kiện không có trường đó.
// "!=" là phủ định của "=", nên thiếu trường vẫn khớp "!=". So thứ tự cần cả hai vế là số.
func holds(c *Compare, v string) bool {
	if c.Op == OpEq || c.Op == OpNe {
		return equal(c.Value, v) == (c.Op == OpEq)
	}
	if !c.Value.IsNumber || !isNumber(v) {
		return false
	}
	n, want := number(v), c.Value.Number
	switch c.Op {
	case OpGt:
		return n > want
	case OpGe:
		return n >= want
	case OpLt:
		return n < want
	case OpLe:
		return n <= want
	case OpEq, OpNe: // đã trả ở trên
	}
	return false // không xảy ra: Compile chỉ tạo sáu phép so
}

// equal là "=": hai vế đều là số thì so theo giá trị ("007" bằng "7"), còn lại so chữ, gập A–Z.
func equal(want Value, v string) bool {
	if want.IsNumber && isNumber(v) {
		return number(v) == want.Number
	}
	return equalFoldASCII(want.Text, v)
}

// number đọc một chuỗi đã qua isNumber. Tối đa 15 chữ số nên float64 giữ đúng từng giá trị.
func number(s string) float64 {
	n, _ := strconv.ParseFloat(s, 64) // isNumber đã kiểm dạng, không lỗi được
	return n
}

// equalFoldASCII so hai chuỗi, coi A–Z bằng a–z, mọi byte khác phải giống hệt. Không dùng
// strings.EqualFold vì nó gập cả chữ ngoài ASCII, còn lower() của ClickHouse thì không: gập thêm ở
// Go là hai đường tính ra hai kết quả (ADR-0017).
func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if lowerByte(a[i]) != lowerByte(b[i]) {
			return false
		}
	}
	return true
}

// lowerByte hạ một byte A–Z, giữ nguyên byte khác.
func lowerByte(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// compareValues xếp hai giá trị của cột by: số theo giá trị, địa chỉ theo địa chỉ, còn lại theo
// byte; giá trị thiếu ("") đứng đầu. Chỉ dùng để thứ tự kết quả ổn định và giống nhau ở cả hai
// đường, không phải nghĩa của "<".
func compareValues(f Field, a, b string) int {
	switch f.Kind() {
	case KindNumber:
		if isNumber(a) && isNumber(b) {
			if c := cmp.Compare(number(a), number(b)); c != 0 {
				return c
			}
		}
	case KindIP:
		x, errX := netip.ParseAddr(a)
		y, errY := netip.ParseAddr(b)
		if errX == nil && errY == nil {
			if c := x.Compare(y); c != 0 {
				return c
			}
		}
	case KindString, KindEventID:
	}
	return strings.Compare(a, b)
}
