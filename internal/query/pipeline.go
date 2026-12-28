package query

import (
	"slices"
	"strings"
)

// Tệp này là các lệnh trên từng dòng đứng sau bộ lọc (LLD 08 mục 3.7): nút của chúng, cách chạy trên một dòng, cách in
// lại, và hai bộ duyệt cây mà những chỗ cần "câu này đọc gì" dùng chung.

// Stage là một lệnh trên từng dòng: *Eval hay *Where. Interface đóng như Expr.
type Stage interface{ stage() }

// Eval đặt giá trị cho các cột do câu tạo, lần lượt từ trái sang phải, nên phép sau dùng được cột của phép trước.
type Eval struct{ Assigns []Assign }

// Assign là một "tên = biểu thức" của eval. Field là ô của cột, luôn từ FieldExtra trở lên.
type Assign struct {
	Name  string
	Field Field
	Value Node
}

// Where bỏ những dòng không thoả Cond. Chỉ còn là một Stage riêng khi đứng sau một lệnh tạo cột; where đứng ngay sau
// bộ lọc được gộp vào bộ lọc, ngay sau stats được gộp vào Having.
type Where struct{ Cond Expr }

func (*Eval) stage()  {}
func (*Where) stage() {}

// column là một cột câu nhắc tới được bằng tên: do eval tạo, hay, sau stats, là một cột của bảng.
type column struct {
	name string
	f    Field
}

// apply chạy stages trên dòng r, ghi các cột mới vào r; false khi một where loại dòng đó. r.extra phải đủ ô cho mọi
// trường động của câu.
func apply(stages []Stage, r *Row) bool {
	for _, s := range stages {
		switch s := s.(type) {
		case *Eval:
			for _, a := range s.Assigns {
				r.set(a.Field, r.environment().eval(a.Value, r))
			}
		case *Where:
			if !match(s.Cond, r) {
				return false
			}
		}
	}
	return true
}

// walkExpr gọi visit cho e và mọi điều kiện con của nó. Lời gọi hàm trong *Test là cây Node: người gọi tự đi tiếp bằng
// walkNode.
func walkExpr(e Expr, visit func(Expr)) {
	if e == nil {
		return
	}
	visit(e)
	switch n := e.(type) {
	case *And:
		for _, a := range n.Args {
			walkExpr(a, visit)
		}
	case *Or:
		for _, a := range n.Args {
			walkExpr(a, visit)
		}
	case *Not:
		walkExpr(n.X, visit)
	}
}

// walkNode gọi visit cho n và mọi nút con của nó.
func walkNode(n Node, visit func(Node)) {
	visit(n)
	switch n := n.(type) {
	case *Neg:
		walkNode(n.X, visit)
	case *Math:
		walkNode(n.L, visit)
		walkNode(n.R, visit)
	case *Cmp:
		walkNode(n.L, visit)
		walkNode(n.R, visit)
	case *Logic:
		for _, a := range n.Args {
			walkNode(a, visit)
		}
	case *Negation:
		walkNode(n.X, visit)
	case *Call:
		for _, a := range n.Args {
			walkNode(a, visit)
		}
	}
}

// walk đi qua mọi phần của câu: expr nhận từng điều kiện, node nhận từng nút biểu thức, kể cả trong lời gọi hàm của một
// điều kiện.
func (p *Plan) walk(expr func(Expr), node func(Node)) {
	both := func(e Expr) {
		expr(e)
		if t, ok := e.(*Test); ok {
			walkNode(t.Call, node)
		}
	}
	walkExpr(p.Filter, both)
	walkExpr(p.Having, both)
	for _, s := range slices.Concat(p.Pre, p.Post) {
		switch s := s.(type) {
		case *Eval:
			for _, a := range s.Assigns {
				walkNode(a.Value, node)
			}
		case *Where:
			walkExpr(s.Cond, both)
		}
	}
}

// UsesClock báo câu gọi một hàm đọc giờ hay múi giờ của lần chạy (now, hour, weekday, strftime).
func (p *Plan) UsesClock() bool {
	uses := false
	p.walk(func(Expr) {}, func(n Node) {
		if c, ok := n.(*Call); ok && c.fn.clock {
			uses = true
		}
	})
	return uses
}

// writeStages in các lệnh trên từng dòng, mỗi lệnh sau một "|".
func writeStages(b *strings.Builder, stages []Stage, name func(Field) string) {
	for _, s := range stages {
		switch s := s.(type) {
		case *Eval:
			b.WriteString(" | eval ")
			for i, a := range s.Assigns {
				if i > 0 {
					b.WriteString(", ")
				}
				b.WriteString(a.Name)
				b.WriteString("=")
				writeNode(b, a.Value, precOr, name)
			}
		case *Where:
			b.WriteString(" | where ")
			writeExpr(b, s.Cond, parentNone, name)
		}
	}
}

// Độ buộc của các phép trong biểu thức, lỏng nhất trước. Khi in, nút buộc lỏng hơn mức cha đòi thì được bọc ngoặc.
const (
	precOr = iota + 1
	precAnd
	precNot
	precCompare
	precSum
	precProduct
	precUnary
)

// precOf là độ buộc của một nút; hằng, trường và lời gọi hàm không bao giờ cần ngoặc.
func precOf(n Node) int {
	switch n := n.(type) {
	case *Logic:
		if n.Or {
			return precOr
		}
		return precAnd
	case *Negation:
		return precNot
	case *Cmp:
		return precCompare
	case *Math:
		if n.Op == '+' || n.Op == '-' {
			return precSum
		}
		return precProduct
	}
	return precUnary
}

// writeNode in n để đọc lại ra đúng cây đó; least là độ buộc tối thiểu chỗ này đòi.
func writeNode(b *strings.Builder, n Node, least int, name func(Field) string) {
	wrap := precOf(n) < least
	if wrap {
		b.WriteByte('(')
	}
	switch n := n.(type) {
	case *Lit:
		if n.Number {
			b.WriteString(n.Value)
		} else {
			writeQuoted(b, n.Value)
		}
	case *Ref:
		b.WriteString(name(n.Field))
	case *Neg:
		b.WriteByte('-')
		// "-5" đọc lại là hằng âm chứ không phải Neg quanh hằng 5, nên trường hợp đó viết ngoặc.
		if l, ok := n.X.(*Lit); ok && l.Number && !strings.HasPrefix(l.Value, "-") {
			b.WriteByte('(')
			b.WriteString(l.Value)
			b.WriteByte(')')
		} else {
			writeNode(b, n.X, precUnary, name)
		}
	case *Math:
		// Trái sang phải: vế phải cùng độ buộc phải có ngoặc để không bị đọc dồn sang trái.
		writeNode(b, n.L, precOf(n), name)
		b.WriteByte(' ')
		b.WriteByte(n.Op)
		b.WriteByte(' ')
		writeNode(b, n.R, precOf(n)+1, name)
	case *Cmp:
		writeNode(b, n.L, precSum, name)
		b.WriteString(n.Op.String())
		writeNode(b, n.R, precSum, name)
	case *Logic:
		sep := " AND "
		if n.Or {
			sep = " OR "
		}
		for i, a := range n.Args {
			if i > 0 {
				b.WriteString(sep)
			}
			writeNode(b, a, precNot, name)
		}
	case *Negation:
		b.WriteString("NOT ")
		writeNode(b, n.X, precNot, name)
	case *Call:
		b.WriteString(n.fn.name)
		b.WriteByte('(')
		for i, a := range n.Args {
			if i > 0 {
				b.WriteString(", ")
			}
			// Mẫu regex đọc theo cách của "=~": chỉ \" được gỡ, nên chỉ thoát dấu ngoặc kép.
			if l, ok := a.(*Lit); ok && n.fn.isPattern(i) {
				b.WriteByte('"')
				b.WriteString(strings.ReplaceAll(l.Value, `"`, `\"`))
				b.WriteByte('"')
				continue
			}
			writeNode(b, a, precOr, name)
		}
		b.WriteByte(')')
	}
	if wrap {
		b.WriteByte(')')
	}
}

// Command là một lệnh như trang tra cứu hiện.
type Command struct{ Name, Signature, Meaning string }

// commandTable là các lệnh đang chạy được, theo thứ tự hiện. TestQueryDocs_MatchCode so nó với tài liệu.
var commandTable = []Command{
	{"where", "where điều_kiện", "giữ những dòng thoả điều kiện; viết như bộ lọc, thêm lời gọi hàm"},
	{"eval", "eval tên = biểu_thức, …", "tạo hay đặt lại cột; trong biểu thức chữ trần là tên trường, chuỗi để trong ngoặc kép"},
	{"stats", "stats count() [as tên] [by trường, …]", "đếm sự kiện, gom theo tối đa 4 trường"},
}

// Commands trả các lệnh đang chạy được, cho trang tra cứu.
func Commands() []Command { return slices.Clone(commandTable) }

// commandNames là danh sách tên lệnh cho câu gợi ý khi gõ sai.
func commandNames() string {
	names := make([]string, len(commandTable))
	for i, c := range commandTable {
		names[i] = c.Name
	}
	return "the commands are " + strings.Join(names, ", ")
}
