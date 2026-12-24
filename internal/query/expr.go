package query

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Expr là một nút của bộ lọc: *And, *Or, *Not hay *Compare. Interface "đóng": phương thức expr không
// xuất, nên gói ngoài không tạo được loại nút mới, và type switch trên bốn loại này là đủ.
type Expr interface{ expr() }

// And đúng khi mọi toán hạng đúng. Luôn có ít nhất hai toán hạng, và không toán hạng nào là And.
type And struct{ Args []Expr }

// Or đúng khi một toán hạng đúng. Luôn có ít nhất hai toán hạng, và không toán hạng nào là Or.
type Or struct{ Args []Expr }

// Not đúng khi X sai.
type Not struct{ X Expr }

// Compare là một phép so "trường op hằng".
type Compare struct {
	Field Field
	Op    Op
	Value Value
}

func (*And) expr()     {}
func (*Or) expr()      {}
func (*Not) expr()     {}
func (*Compare) expr() {}

// Op là phép so.
type Op uint8

// Sáu phép so. "!=" là phủ định của "=", nên dòng thiếu trường vẫn khớp "!=".
const (
	OpEq Op = iota + 1
	OpNe
	OpGt
	OpGe
	OpLt
	OpLe
)

var opText = [...]string{OpEq: "=", OpNe: "!=", OpGt: ">", OpGe: ">=", OpLt: "<", OpLe: "<="}

// String trả ký hiệu của phép so như người viết câu gõ.
func (o Op) String() string {
	if o == 0 || int(o) >= len(opText) {
		return "?"
	}
	return opText[o]
}

// Ordered báo phép so thứ tự (<, <=, >, >=), chỉ đúng được khi cả hai vế là số.
func (o Op) Ordered() bool { return o == OpGt || o == OpGe || o == OpLt || o == OpLe }

// Value là hằng ở vế phải, đã đưa về dạng chuẩn của kiểu trường: địa chỉ IP theo cách netip viết
// (IPv4-mapped đã gỡ), event_id chữ thường. Chữ của trường chữ giữ nguyên hoa thường.
type Value struct {
	Text     string
	Number   float64 // giá trị số của Text khi IsNumber
	IsNumber bool    // Text là số: -?[0-9]+(\.[0-9]+)?, tối đa 15 chữ số
}

// measure trả số nút và độ sâu của cây e. Đệ quy được vì bộ phân tích đã chặn số "(" và NOT lồng
// nhau ở maxDepth; một mức ngoặc thêm nhiều nhất hai mức cây (And rồi Or), nên cây sâu nhất cũng
// chỉ quá hai lần con số đó một chút.
func measure(e Expr) (nodes, depth int) {
	var args []Expr
	switch n := e.(type) {
	case *And:
		args = n.Args
	case *Or:
		args = n.Args
	case *Not:
		args = []Expr{n.X}
	case *Compare:
	}
	nodes, depth = 1, 0
	for _, a := range args {
		n, d := measure(a)
		nodes += n
		depth = max(depth, d)
	}
	return nodes, depth + 1
}

// Nút cha khi in, để biết lúc nào cần ngoặc.
const (
	parentNone = iota
	parentAnd
	parentOr
	parentNot
)

// writeExpr in e vào b. name đổi một Field thành tên viết trong câu (cột đếm mang tên do câu đặt).
// Ngoặc chỉ viết khi cần: AND bên trong OR hay NOT, OR bên trong AND hay NOT.
func writeExpr(b *strings.Builder, e Expr, parent int, name func(Field) string) {
	list := func(args []Expr, sep string, self, wrapUnder int) {
		wrap := parent == wrapUnder || parent == parentNot
		if wrap {
			b.WriteByte('(')
		}
		for i, a := range args {
			if i > 0 {
				b.WriteString(sep)
			}
			writeExpr(b, a, self, name)
		}
		if wrap {
			b.WriteByte(')')
		}
	}
	switch n := e.(type) {
	case *And:
		list(n.Args, " ", parentAnd, parentOr)
	case *Or:
		list(n.Args, " OR ", parentOr, parentAnd)
	case *Not:
		b.WriteString("NOT ")
		writeExpr(b, n.X, parentNot, name)
	case *Compare:
		b.WriteString(name(n.Field))
		b.WriteString(n.Op.String())
		writeValue(b, n.Value.Text)
	}
}

// writeValue in một hằng: trần khi bộ tách từ đọc lại được đúng như vậy, còn lại trong ngoặc kép với
// hai dãy thoát \" và \\. Mọi byte khác giữ nguyên, kể cả byte không phải UTF-8.
func writeValue(b *strings.Builder, s string) {
	if isBareword(s) {
		b.WriteString(s)
		return
	}
	b.WriteByte('"')
	for i := range len(s) {
		if s[i] == '"' || s[i] == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	b.WriteByte('"')
}

// isBareword báo s viết được không cần ngoặc: chữ và số Unicode cùng _ . : / @ -, mở đầu bằng chữ,
// số hay ":" (địa chỉ IPv6 viết gọn như ::1), hoặc là một số (kể cả số âm).
func isBareword(s string) bool {
	if isNumber(s) {
		return true
	}
	first, _ := utf8.DecodeRuneInString(s)
	if !unicode.IsLetter(first) && !unicode.IsDigit(first) && first != ':' {
		return false
	}
	for _, r := range s {
		if !isWordRune(r) || r == '*' {
			return false
		}
	}
	return true
}

// isNumber báo s là số theo ADR-0017: -?[0-9]+(\.[0-9]+)? với tối đa 15 chữ số. Dài hơn thì so như
// chữ, để hai mã tài khoản 18 chữ số không bị làm tròn thành bằng nhau.
func isNumber(s string) bool {
	s = strings.TrimPrefix(s, "-")
	whole, frac, dot := strings.Cut(s, ".")
	if !allDigits(whole) || (dot && !allDigits(frac)) {
		return false
	}
	return len(whole)+len(frac) <= 15
}

// allDigits báo s khác rỗng và chỉ gồm chữ số ASCII.
func allDigits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// lowerASCII hạ riêng A–Z. Dùng thay strings.ToLower vì nó gập cả chữ ngoài ASCII, còn lower() của
// ClickHouse thì không: gập thêm ở Go là hai đường tính ra hai kết quả (ADR-0017).
func lowerASCII(s string) string {
	i := 0
	for ; i < len(s); i++ {
		if 'A' <= s[i] && s[i] <= 'Z' {
			break
		}
	}
	if i == len(s) {
		return s // không có chữ hoa: không cấp phát
	}
	b := []byte(s)
	for ; i < len(b); i++ {
		if 'A' <= b[i] && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}
