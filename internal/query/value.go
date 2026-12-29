package query

import (
	"math"
	"strconv"
	"strings"
	"time"
)

// Tệp này là biểu thức của "eval" và của lời gọi hàm trong "where" (LLD 08 mục 3.6): các nút của cây và cách tính trên
// một dòng. Mọi giá trị là chuỗi và thiếu là "", đúng như trường của sự kiện, nên một cột do eval đặt ra dùng được ở
// mọi chỗ một trường dùng được.

// Node là một nút của biểu thức: *Lit, *Ref, *Neg, *Math, *Cmp, *Logic, *Negation hay *Call. Interface đóng như Expr.
type Node interface{ node() }

// Lit là một hằng. Number nghĩa là viết trần thành số, để in lại không thêm ngoặc kép.
type Lit struct {
	Value  string
	Number bool
}

// Ref đọc giá trị của một trường hay một cột.
type Ref struct{ Field Field }

// Neg là dấu trừ đứng trước một biểu thức.
type Neg struct{ X Node }

// Math là một phép tính hai vế: '+', '-', '*', '/' hay '%'.
type Math struct {
	Op   byte
	L, R Node
}

// Cmp là một phép so trong biểu thức; kết quả là "true" hay "false".
type Cmp struct {
	Op   Op
	L, R Node
}

// Logic nối các điều kiện bằng AND (Or = false) hay OR. Luôn có ít nhất hai toán hạng.
type Logic struct {
	Or   bool
	Args []Node
}

// Negation là "NOT x".
type Negation struct{ X Node }

// node đánh dấu *Lit là một Node; không làm gì.
func (*Lit) node() {}

// node đánh dấu *Ref là một Node; không làm gì.
func (*Ref) node() {}

// node đánh dấu *Neg là một Node; không làm gì.
func (*Neg) node() {}

// node đánh dấu *Math là một Node; không làm gì.
func (*Math) node() {}

// node đánh dấu *Cmp là một Node; không làm gì.
func (*Cmp) node() {}

// node đánh dấu *Logic là một Node; không làm gì.
func (*Logic) node() {}

// node đánh dấu *Negation là một Node; không làm gì.
func (*Negation) node() {}

// node đánh dấu *Call là một Node; không làm gì.
func (*Call) node() {}

// env là thứ một lần chạy cần để tính biểu thức ngoài chính dòng sự kiện.
type env struct {
	now  time.Time
	zone *time.Location
	cut  bool // một hàm đã cắt bớt chữ nó sinh ra (INV-10)
}

// Hai giá trị của một điều kiện.
const (
	trueText  = "true"
	falseText = "false"
)

// boolean đổi một điều kiện thành giá trị.
func boolean(v bool) string {
	if v {
		return trueText
	}
	return falseText
}

// eval tính n trên dòng r. Không lỗi: phép không làm được thì ra thiếu (""), để một dòng dữ liệu lạ không làm cả câu
// hỏng. Đệ quy được vì Compile đã chặn độ sâu của cây.
func (e *env) eval(n Node, r *Row) string {
	switch n := n.(type) {
	case *Lit:
		return n.Value
	case *Ref:
		return r.text(n.Field)
	case *Neg:
		if v := e.eval(n.X, r); isNumber(v) {
			return formatNumber(-number(v))
		}
		return ""
	case *Math:
		return arithmetic(n.Op, e.eval(n.L, r), e.eval(n.R, r))
	case *Cmp:
		return boolean(e.compare(n, r))
	case *Logic:
		for _, a := range n.Args {
			if (e.eval(a, r) == trueText) == n.Or {
				return boolean(n.Or)
			}
		}
		return boolean(!n.Or)
	case *Negation:
		return boolean(e.eval(n.X, r) != trueText)
	case *Call:
		return n.fn.eval(e, r, n)
	}
	return "" // không xảy ra: Node chỉ có các loại ở trên
}

// compare làm phép so của một biểu thức theo đúng nghĩa của bộ lọc: bằng gập A–Z (số so theo giá trị), so thứ tự chỉ
// đúng khi cả hai là số, và vế trái là trường danh sách thì đúng khi một phần tử khớp ("!=": không phần tử nào bằng).
func (e *env) compare(n *Cmp, r *Row) bool {
	right := e.eval(n.R, r)
	op := n.Op
	if op == OpNe {
		op = OpEq
	}
	holdsFor := func(left string) bool { return compareText(op, left, right) }
	var ok bool
	if ref, isRef := n.L.(*Ref); isRef && ref.Field >= FieldExtra {
		ok = anyValue(ref.Field, r, holdsFor)
	} else {
		ok = holdsFor(e.eval(n.L, r))
	}
	return ok != (n.Op == OpNe)
}

// compareText so hai giá trị bằng op, trừ "!=" (người gọi phủ định "=").
func compareText(op Op, left, right string) bool {
	if isNumber(left) && isNumber(right) {
		a, b := number(left), number(right)
		switch op {
		case OpEq:
			return a == b
		case OpGt:
			return a > b
		case OpGe:
			return a >= b
		case OpLt:
			return a < b
		case OpLe:
			return a <= b
		case OpNe:
		}
		return false
	}
	return op == OpEq && equalFoldASCII(left, right)
}

// arithmetic làm một phép tính trên hai giá trị. Một vế không phải số, hay chia cho 0, thì ra thiếu.
func arithmetic(op byte, left, right string) string {
	if !isNumber(left) || !isNumber(right) {
		return ""
	}
	a, b := number(left), number(right)
	switch op {
	case '+':
		return formatNumber(a + b)
	case '-':
		return formatNumber(a - b)
	case '*':
		return formatNumber(a * b)
	case '/':
		if b == 0 {
			return ""
		}
		return formatNumber(a / b)
	case '%':
		if b == 0 {
			return ""
		}
		return formatNumber(math.Mod(a, b))
	}
	return "" // không xảy ra: bộ phân tích chỉ tạo năm phép
}

// FormatNumber viết x đúng như mọi kết quả số của query, để kho gom hộ ra cùng chữ với đường Go.
func FormatNumber(x float64) string { return formatNumber(x) }

// formatNumber viết một kết quả số: làm tròn 15 chữ số có nghĩa và không dùng dạng mũ, nên 0.1+0.2 ra "0.3" và vẫn đọc
// lại được thành số. Vô cùng hay không phải số thì ra thiếu.
func formatNumber(x float64) string {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return ""
	}
	rounded, _ := strconv.ParseFloat(strconv.FormatFloat(x, 'g', 15, 64), 64) // vừa in ra, đọc lại được
	if rounded == 0 {
		return "0" // không in "-0"
	}
	return strconv.FormatFloat(rounded, 'f', -1, 64)
}

// text trả giá trị của trường hay cột f trên dòng r. Trường danh sách (mảng trong unmapped) viết các phần tử nối bằng
// dấu phẩy.
func (r *Row) text(f Field) string {
	switch {
	case f == FieldTime:
		return r.Time.UTC().Format(timeLayout)
	case f >= FieldExtra:
		if i := int(f - FieldExtra); i < len(r.extra) {
			return strings.Join(r.extra[i], ",")
		}
		return ""
	}
	return r.Values[f]
}

// environment trả giờ, múi giờ và cờ của lần chạy đang đọc dòng này. Dòng dựng ngoài Run có một env riêng, trống.
func (r *Row) environment() *env {
	if r.env == nil {
		r.env = &env{}
	}
	return r.env
}

// put đặt giá trị của trường hay cột f: cột của kho vào Values, cột động vào ô riêng.
func (r *Row) put(f Field, v string) {
	if f >= FieldExtra {
		r.set(f, v)
		return
	}
	r.Values[f] = v
	if r.fold != nil {
		r.fold.have &^= 1 << f
	}
}

// set đặt giá trị của cột động f; "" là thiếu.
func (r *Row) set(f Field, v string) {
	i := int(f - FieldExtra)
	if v == "" {
		r.extra[i] = nil
		return
	}
	r.extra[i] = []string{v}
}
