package sigma

import (
	"slices"
	"strings"
)

// Tệp này là cây điều kiện trung gian của bộ dịch: luật Sigma dựng cây, cây được rút gọn (gộp IN, bỏ điều kiện hằng), rồi
// mới viết thành chữ của ngôn ngữ truy vấn. Dựng cây trước chứ không nối chuỗi ngay, vì hai việc rút gọn đó không làm được
// trên chuỗi, và ngoặc được thêm ở đúng một chỗ.

// expr là một nút của cây. Interface đóng: chỉ các kiểu trong tệp này thoả, nên mỗi switch theo kiểu liệt kê được hết.
type expr interface{ isExpr() }

// andExpr đúng khi mọi toán hạng đúng.
type andExpr []expr

// orExpr đúng khi một toán hạng đúng.
type orExpr []expr

// notExpr đúng khi x sai.
type notExpr struct{ x expr }

// leaf là một phép so của ngôn ngữ truy vấn trên một trường. Chỉ opEq được mang nhiều giá trị (viết thành IN).
type leaf struct {
	field  string
	op     leafOp
	values []string // giá trị chưa thoát; rỗng với opHas
}

// constant là điều kiện đã biết đúng hay sai với mọi sự kiện, do một phép không diễn đạt được trên một trường, như so
// cổng với chữ. simplify bỏ nó khỏi cây.
type constant bool

// snippet là một đoạn câu viết sẵn lấy từ bảng nguồn log; nó tự mang ngoặc khi cần.
type snippet string

// isExpr đánh dấu andExpr là một expr; không làm gì.
func (andExpr) isExpr() {}

// isExpr đánh dấu orExpr là một expr; không làm gì.
func (orExpr) isExpr() {}

// isExpr đánh dấu notExpr là một expr; không làm gì.
func (notExpr) isExpr() {}

// isExpr đánh dấu leaf là một expr; không làm gì.
func (leaf) isExpr() {}

// isExpr đánh dấu constant là một expr; không làm gì.
func (constant) isExpr() {}

// isExpr đánh dấu snippet là một expr; không làm gì.
func (snippet) isExpr() {}

// leafOp là phép so của một leaf.
type leafOp uint8

// Các phép so mà bộ dịch dùng.
const (
	opEq       leafOp = iota + 1 // f=v, hay f IN (…) khi nhiều giá trị
	opHas                        // f=*
	opContains                   // f CONTAINS v
	opStarts                     // f STARTSWITH v
	opEnds                       // f ENDSWITH v
	opRegex                      // f =~ v
	opCIDR                       // f="dải", chỉ trên trường IP
	opGt                         // f>v
	opGe                         // f>=v
	opLt                         // f<v
	opLe                         // f<=v
)

// simplify trả cây cùng nghĩa gọn hơn: gỡ AND lồng trong AND và OR lồng trong OR, bỏ toán hạng hằng, và gộp các phép "="
// cùng trường trong một OR thành một phép mang nhiều giá trị (IN). Gộp đáng làm vì trần 256 nút của một câu: một danh
// sách 300 giá trị trơn chỉ tốn một nút. Kết quả là constant khi cả cây là hằng. Đệ quy được vì cây sinh từ condition đã
// bị chặn độ sâu.
func simplify(e expr) expr {
	switch n := e.(type) {
	case andExpr:
		var out andExpr
		for _, x := range n {
			switch x := simplify(x).(type) {
			case constant:
				if !x {
					return constant(false)
				}
			case andExpr:
				out = append(out, x...)
			default:
				out = append(out, x)
			}
		}
		switch len(out) {
		case 0:
			return constant(true)
		case 1:
			return out[0]
		}
		return out
	case orExpr:
		var out orExpr
		equals := map[string]int{} // trường → chỗ của phép "=" đã gộp trong out
		// add thêm một toán hạng đã rút gọn, gộp nó vào phép "=" cùng trường nếu có.
		add := func(x expr) {
			l, ok := x.(leaf)
			if !ok || l.op != opEq {
				out = append(out, x)
				return
			}
			i, seen := equals[l.field]
			if !seen {
				equals[l.field] = len(out)
				l.values = slices.Clone(l.values)
				out = append(out, l)
				return
			}
			merged, _ := out[i].(leaf) // equals chỉ trỏ vào leaf
			merged.values = append(merged.values, l.values...)
			out[i] = merged
		}
		for _, x := range n {
			switch x := simplify(x).(type) {
			case constant:
				if x {
					return constant(true)
				}
			case orExpr:
				for _, y := range x {
					add(y)
				}
			default:
				add(x)
			}
		}
		switch len(out) {
		case 0:
			return constant(false)
		case 1:
			return out[0]
		}
		return out
	case notExpr:
		switch x := simplify(n.x).(type) {
		case constant:
			return !x
		case notExpr:
			return x.x
		default:
			return notExpr{x}
		}
	case leaf, constant, snippet:
	}
	return e
}

// render viết cây thành chữ của ngôn ngữ truy vấn. Mọi AND hay OR nằm trong một nút khác đều có ngoặc: ADR-0039 từ chối
// AND và OR cùng mức, và ngoặc tường minh thì người đọc luật khỏi phải nhớ phép nào buộc chặt hơn. nested báo nút đang
// đứng trong nút khác. Người gọi phải simplify trước: constant không viết được thành chữ.
func render(b *strings.Builder, e expr, nested bool) {
	// join viết các toán hạng nối bằng word, bọc ngoặc khi cả nhóm đứng trong nút khác.
	join := func(args []expr, word string) {
		if nested {
			b.WriteByte('(')
		}
		for i, a := range args {
			if i > 0 {
				b.WriteString(word)
			}
			render(b, a, true)
		}
		if nested {
			b.WriteByte(')')
		}
	}
	switch n := e.(type) {
	case andExpr:
		join(n, " AND ")
	case orExpr:
		join(n, " OR ")
	case notExpr:
		b.WriteString("NOT ")
		render(b, n.x, true)
	case leaf:
		renderLeaf(b, n)
	case snippet:
		b.WriteString(string(n))
	case constant:
		// Không xảy ra: simplify đã bỏ. Viết ra một câu không biên dịch được, để lỗi lộ ra thay vì khớp mọi thứ.
		b.WriteString("()")
	}
}

// renderLeaf viết một phép so. Mọi giá trị đặt trong ngoặc kép, nên "*", "?" và khoảng trắng trong đó là chữ thường.
func renderLeaf(b *strings.Builder, l leaf) {
	b.WriteString(l.field)
	words := map[leafOp]string{
		opContains: " CONTAINS ", opStarts: " STARTSWITH ", opEnds: " ENDSWITH ", opCIDR: "=",
		opGt: ">", opGe: ">=", opLt: "<", opLe: "<=",
	}
	switch l.op {
	case opHas:
		b.WriteString("=*")
	case opEq:
		if len(l.values) == 1 {
			b.WriteByte('=')
			quote(b, l.values[0])
			return
		}
		b.WriteString(" IN (")
		for i, v := range l.values {
			if i > 0 {
				b.WriteString(", ")
			}
			quote(b, v)
		}
		b.WriteByte(')')
	case opRegex:
		b.WriteString(" =~ ")
		quoteRegex(b, l.values[0])
	case opContains, opStarts, opEnds, opCIDR:
		b.WriteString(words[l.op])
		quote(b, l.values[0])
	case opGt, opGe, opLt, opLe:
		b.WriteString(words[l.op])
		b.WriteString(l.values[0]) // số viết trần: đã kiểm là số trước khi dựng leaf
	}
}

// quote viết s thành chuỗi thường của ngôn ngữ truy vấn: chỉ "\" và ngoặc kép phải thoát. Byte khác, kể cả xuống dòng, đi
// nguyên.
func quote(b *strings.Builder, s string) {
	b.WriteByte('"')
	for i := range len(s) {
		if s[i] == '\\' || s[i] == '"' {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	b.WriteByte('"')
}

// quoteRegex viết mẫu thành chuỗi đứng sau "=~". Cách trích này khác chuỗi thường: bộ đọc chỉ gỡ \" và giữ nguyên mọi "\"
// khác, nên nhân đôi "\" ở đây làm sai nghĩa mẫu mà câu vẫn biên dịch được (phép thử 5 đã dính).
//
// Hệ quả: chuỗi sau "=~" không chứa được một ngoặc kép đứng sau số lẻ dấu "\". Trong regex đó là \" (thoát một ký tự vốn
// không cần thoát), nên bỏ đúng một "\" trước khi thêm "\" của cách trích: nghĩa giữ nguyên.
func quoteRegex(b *strings.Builder, pattern string) {
	b.WriteByte('"')
	slashes := 0 // số dấu "\" liền nhau vừa viết
	for i := range len(pattern) {
		switch c := pattern[i]; c {
		case '\\':
			slashes++
			b.WriteByte(c)
		case '"':
			if slashes%2 == 0 {
				b.WriteByte('\\')
			}
			b.WriteByte(c) // số lẻ: "\" vừa viết thành "\" của cách trích
			slashes = 0
		default:
			slashes = 0
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
}
