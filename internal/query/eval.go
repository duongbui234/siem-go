package query

import (
	"bytes"
	"cmp"
	"net/netip"
	"slices"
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
		// "!=" trên trường danh sách là "không phần tử nào bằng", nên phải phủ định ngoài cả vòng.
		if n.Op == OpNe {
			return !anyValue(n.Field, r, func(v string) bool { return equal(n.Value, v) })
		}
		return anyValue(n.Field, r, func(v string) bool { return holds(n, v) })
	case *Has:
		return anyValue(n.Field, r, func(v string) bool { return v != "" })
	case *In:
		return anyValue(n.Field, r, n.has)
	case *Like:
		return anyFolded(n.Field, r, n.matches)
	case *CIDR:
		return anyValue(n.Field, r, func(v string) bool {
			a, err := netip.ParseAddr(v) // "" là thiếu: ParseAddr từ chối
			return err == nil && n.Prefix.Contains(a)
		})
	case *Regex:
		return anyFolded(n.Field, r, n.re.MatchString)
	case *Substr:
		return anyFolded(n.Field, r, func(v string) bool { return substrHolds(n, v) })
	case *Text:
		return containsWord(r.rawLower(), n.folded)
	case *Test:
		return n.holds(r)
	case *IOC:
		if n.addr {
			return r.Values[FieldSrcIP] == n.Value || r.Values[FieldDstIP] == n.Value
		}
		return equalFoldASCII(r.Values[FieldDNSQuery], n.Value) || containsWord(r.rawLower(), n.folded)
	}
	return false // không xảy ra: Expr chỉ có các loại ở trên
}

// anyValue báo pred đúng với một giá trị của trường f. Trường thiếu là đúng một giá trị ""; chỉ trường
// động mới có nhiều giá trị (mảng JSON trong unmapped).
func anyValue(f Field, r *Row, pred func(string) bool) bool {
	if f < FieldExtra {
		return pred(r.Values[f])
	}
	list := r.extra[f-FieldExtra]
	if len(list) == 0 {
		return pred("")
	}
	return slices.ContainsFunc(list, pred)
}

// anyFolded báo pred đúng với bản hạ A–Z của một giá trị khác rỗng của trường f. Dòng mà MatchRow chuẩn bị thì giữ
// bản hạ của cột kho, nên nghìn luật hỏi cùng một dòng lệnh chỉ hạ chữ một lần.
func anyFolded(f Field, r *Row, pred func(string) bool) bool {
	if f < NumFields && r.fold != nil {
		v := r.fold.of(f, r.Values[f])
		return v != "" && pred(v)
	}
	return anyValue(f, r, func(v string) bool { return v != "" && pred(lowerASCII(v)) })
}

// foldCache giữ bản hạ A–Z của những cột đã được hỏi trên một dòng.
type foldCache struct {
	have uint64 // bit f bật khi text[f] đã tính
	text [NumFields]string
}

// Mỗi cột một bit trong foldCache.have: thêm quá 64 cột thì dòng này không biên dịch.
var _ [64 - NumFields]struct{}

// of trả bản hạ A–Z của v, giá trị của cột f, tính ở lần hỏi đầu.
func (c *foldCache) of(f Field, v string) string {
	if c.have&(1<<f) == 0 {
		c.text[f], c.have = lowerASCII(v), c.have|1<<f
	}
	return c.text[f]
}

// substrHolds làm phép so một phần chữ trên giá trị đã hạ A–Z.
func substrHolds(n *Substr, v string) bool {
	switch n.Op {
	case OpContains:
		return strings.Contains(v, n.folded)
	case OpStartsWith:
		return strings.HasPrefix(v, n.folded)
	case OpEndsWith:
		return strings.HasSuffix(v, n.folded)
	}
	return false // không xảy ra: Compile chỉ tạo ba phép
}

// holds tính lời gọi hàm của where trên dòng r.
func (t *Test) holds(r *Row) bool {
	v := t.Call.fn.eval(r.environment(), r, t.Call)
	switch t.Op {
	case 0:
		return v == trueText
	case OpNe:
		return !equal(t.Value, v)
	case OpEq, OpGt, OpGe, OpLt, OpLe:
	}
	return holdsValue(t.Op, t.Value, v)
}

// holds báo phép so c, trừ "!=" (match lo), đúng với một giá trị v; v rỗng nghĩa là sự kiện không có
// trường đó.
func holds(c *Compare, v string) bool { return holdsValue(c.Op, c.Value, v) }

// holdsValue là "v op want", trừ "!=". So thứ tự cần cả hai vế là số.
func holdsValue(op Op, want Value, v string) bool {
	if op == OpEq {
		return equal(want, v)
	}
	if !want.IsNumber || !isNumber(v) {
		return false
	}
	n, limit := number(v), want.Number
	switch op {
	case OpGt:
		return n > limit
	case OpGe:
		return n >= limit
	case OpLt:
		return n < limit
	case OpLe:
		return n <= limit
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

// compareValues xếp hai giá trị của một khoá: thiếu ("") đứng đầu; số theo giá trị; địa chỉ theo 16 byte (IPv4 ở dạng
// bọc IPv6, như cột của kho); chữ theo byte. Cột do câu tạo có cả số lẫn chữ thì số đứng trước. Đây là thứ tự toàn phần,
// dùng cho thứ tự kết quả, cho nhóm nào được giữ khi quá trần, cho min, max, values; nó phải giống ORDER BY của kho với
// cột của kho. Không phải nghĩa của "<".
func compareValues(f Field, a, b string) int {
	if a == "" || b == "" {
		return cmp.Compare(min(len(a), 1), min(len(b), 1))
	}
	switch {
	case f.Kind() == KindIP:
		x, errX := netip.ParseAddr(a)
		y, errY := netip.ParseAddr(b)
		if errX == nil && errY == nil {
			xb, yb := x.As16(), y.As16()
			return cmp.Or(bytes.Compare(xb[:], yb[:]), strings.Compare(a, b))
		}
	case f.Kind() == KindNumber || f >= FieldExtra:
		switch na, nb := isNumber(a), isNumber(b); {
		case na && nb:
			return cmp.Or(cmp.Compare(number(a), number(b)), strings.Compare(a, b))
		case na:
			return -1
		case nb:
			return 1
		}
	}
	return strings.Compare(a, b)
}
