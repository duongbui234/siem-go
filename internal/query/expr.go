package query

import (
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Expr là một nút của bộ lọc: *And, *Or, *Not, *Compare, *Test (lời gọi hàm trong where), hay một phép so của
// compare.go (*Has, *In, *Like, *CIDR, *Regex, *Substr, *Text, *IOC). Interface "đóng": phương thức expr không xuất,
// nên gói ngoài không tạo được loại nút mới. Thêm loại nút thì sửa measure, writeExpr, match, fieldsOf; bộ dịch sang
// kho coi nút lạ là "không đẩy được", nên quên nó thì chậm chứ không sai.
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

// Test là một lời gọi hàm đứng làm vế trong where: "is_private_ip(ip)" khi Op = 0, hay "len(user.name) > 8".
type Test struct {
	Call  *Call
	Op    Op
	Value Value // chỉ khi Op khác 0
}

// expr đánh dấu *And là một Expr; không làm gì.
func (*And) expr() {}

// expr đánh dấu *Or là một Expr; không làm gì.
func (*Or) expr() {}

// expr đánh dấu *Not là một Expr; không làm gì.
func (*Not) expr() {}

// expr đánh dấu *Compare là một Expr; không làm gì.
func (*Compare) expr() {}

// expr đánh dấu *Test là một Expr; không làm gì.
func (*Test) expr() {}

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

// Names cho biết bộ lọc của p có nêu đích danh value cho trường f không: một phép "f=value" hay "f IN (…, value, …)" ở
// bất cứ đâu, kể cả trong OR. Ký tự đại diện, biểu thức chính quy và điều kiện sau stats không tính. Nằm dưới NOT cũng
// tính là nêu: câu hỏi ở đây là người viết có nghĩ tới giá trị đó không, còn chọn hay loại là việc của bộ lọc.
func (p *Plan) Names(f Field, value string) bool { return mentions(p.Filter, f, value) }

// mentions là thân đệ quy của Plan.Names; e nil là câu "*". So như phép "=": gập A–Z.
func mentions(e Expr, f Field, value string) bool {
	same := func(v Value) bool { return equalFoldASCII(v.Text, value) }
	switch n := e.(type) {
	case *And:
		return slices.ContainsFunc(n.Args, func(a Expr) bool { return mentions(a, f, value) })
	case *Or:
		return slices.ContainsFunc(n.Args, func(a Expr) bool { return mentions(a, f, value) })
	case *Not:
		return mentions(n.X, f, value)
	case *Compare:
		return n.Field == f && n.Op == OpEq && same(n.Value)
	case *In:
		return n.Field == f && slices.ContainsFunc(n.Values, same)
	}
	return false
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
	case *Test:
		count, deep := measureNode(n.Call)
		return count + 1, deep + 1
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

// measureNode là measure cho cây biểu thức. Độ sâu của nó bị bộ đọc chặn ở số ngoặc và số phép nối lồng nhau, nên đệ
// quy được.
func measureNode(n Node) (nodes, depth int) {
	var args []Node
	switch n := n.(type) {
	case *Neg:
		args = []Node{n.X}
	case *Math:
		args = []Node{n.L, n.R}
	case *Cmp:
		args = []Node{n.L, n.R}
	case *Logic:
		args = n.Args
	case *Negation:
		args = []Node{n.X}
	case *Call:
		args = n.Args
	}
	nodes, depth = 1, 0
	for _, a := range args {
		x, d := measureNode(a)
		nodes += x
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
	case *Has:
		b.WriteString(name(n.Field))
		b.WriteString("=*")
	case *In:
		b.WriteString(name(n.Field))
		b.WriteString(" IN (")
		for i, v := range n.Values {
			if i > 0 {
				b.WriteString(", ")
			}
			writeValue(b, v.Text)
		}
		b.WriteByte(')')
	case *Like:
		// Mẫu đại diện chỉ đến từ một chữ trần, nên in trần thì đọc lại đúng mẫu đó.
		b.WriteString(name(n.Field))
		b.WriteByte('=')
		b.WriteString(n.Pattern)
	case *CIDR:
		b.WriteString(name(n.Field))
		b.WriteByte('=')
		b.WriteString(n.Prefix.String())
	case *Regex:
		b.WriteString(name(n.Field))
		b.WriteString(`=~"`)
		b.WriteString(strings.ReplaceAll(n.Pattern, `"`, `\"`)) // trong regex chỉ \" được gỡ (lexString)
		b.WriteByte('"')
	case *Substr:
		b.WriteString(name(n.Field))
		b.WriteByte(' ')
		b.WriteString(n.Op.String())
		b.WriteByte(' ')
		writeValue(b, n.Text)
	case *Text:
		// Luôn trong ngoặc kép: một từ trần đứng cạnh chữ khác có thể đọc thành từ khoá hay thành vế trái.
		writeQuoted(b, n.Phrase)
	case *IOC:
		b.WriteString("ioc=")
		writeValue(b, n.Value)
	case *Test:
		writeNode(b, n.Call, precOr, name)
		if n.Op != 0 {
			b.WriteString(n.Op.String())
			writeValue(b, n.Value.Text)
		}
	}
}

// writeValue in một hằng: trần khi bộ tách từ đọc lại được đúng như vậy, còn lại trong ngoặc kép. Chữ
// trông như dải IP cũng phải trong ngoặc: trần thì đọc lại thành CIDR, bị từ chối trên trường chữ.
func writeValue(b *strings.Builder, s string) {
	if _, err := netip.ParsePrefix(s); err != nil && isBareword(s) {
		b.WriteString(s)
		return
	}
	writeQuoted(b, s)
}

// writeQuoted in s trong ngoặc kép với hai dãy thoát \" và \\. Mọi byte khác giữ nguyên, kể cả byte
// không phải UTF-8.
func writeQuoted(b *strings.Builder, s string) {
	b.WriteByte('"')
	for i := range len(s) {
		if s[i] == '"' || s[i] == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	b.WriteByte('"')
}

// isBareword báo s viết được không cần ngoặc: chữ và số Unicode cùng _ . : / @ - +, mở đầu bằng chữ,
// số hay ":" (địa chỉ IPv6 viết gọn như ::1), hoặc là một số (kể cả số âm). "*" và "?" thì không: trần
// là ký tự đại diện.
func isBareword(s string) bool {
	if isNumber(s) {
		return true
	}
	first, _ := utf8.DecodeRuneInString(s)
	if !unicode.IsLetter(first) && !unicode.IsDigit(first) && first != ':' {
		return false
	}
	for _, r := range s {
		if !isWordRune(r) || r == '*' || r == '?' {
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
