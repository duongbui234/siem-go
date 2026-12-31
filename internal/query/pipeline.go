package query

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Tệp này là các lệnh trên từng dòng đứng sau bộ lọc (LLD 08 mục 3.7): nút của chúng, cách in lại, và những bộ duyệt
// cây mà chỗ nào cần "câu này đọc gì" dùng chung. Cách chạy chúng ở operators.go, cách đọc ở commands.go.

// Stage là một lệnh trên từng dòng: *Eval, *Where, *Project, *Rename, *Rex, *Sort, *Head, *Tail, *Dedup, *Bin hay
// *Lookup. Interface đóng như Expr.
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

// Project là "table" hay "fields": chọn cột của bảng kết quả. Nó xong việc lúc biên dịch (cột nào còn, cột nào in ra),
// lúc chạy không làm gì; giữ trong cây để in lại được và để luật biết câu có lệnh.
type Project struct {
	Table bool // true: "table"; false: "fields"
	Drop  bool // "fields -": bỏ các tên thay vì giữ
	Names []string
}

// RenamePair là một "from as to" của rename. Field là ô của cột; đổi tên không đổi ô.
type RenamePair struct {
	From, To string
	Field    Field
}

// Rename đổi tên cột. Như Project, nó chỉ có việc lúc biên dịch.
type Rename struct{ Pairs []RenamePair }

// RexColumn là một nhóm có tên của mẫu rex: nhóm số Group ghi vào ô Field.
type RexColumn struct {
	Name  string
	Group int
	Field Field
}

// Rex tách các nhóm có tên của Pattern khỏi Source thành cột; không khớp thì các cột đó thiếu. re gập A–Z như "=~" và
// khớp trên chuỗi đã hạ, còn chữ lấy ra cắt từ chuỗi gốc.
type Rex struct {
	Source  Field
	Pattern string
	Columns []RexColumn
	re      *regexp.Regexp
}

// SortKey là một khoá của sort.
type SortKey struct {
	Field Field
	Desc  bool
}

// Sort xếp các dòng theo Keys và giữ N dòng đầu. Explicit = false: câu không nêu N, N là trần và chạm thì có cờ.
type Sort struct {
	N        int
	Explicit bool
	Keys     []SortKey
}

// Head giữ N dòng đầu theo thứ tự đang có.
type Head struct{ N int }

// Tail giữ N dòng cuối theo thứ tự đang có.
type Tail struct{ N int }

// Dedup giữ dòng đầu của mỗi bộ giá trị của By, theo thứ tự đang có; thiếu là một giá trị như mọi giá trị.
type Dedup struct{ By []Field }

// Bin ghi vào ô Field đầu ô chứa giá trị của Source: ô giờ rộng Span khi Source là FieldTime, ô số rộng Width khi không.
type Bin struct {
	Source Field
	Field  Field
	Span   time.Duration
	Width  float64
	Text   string // span như câu viết, để in lại
}

// stage đánh dấu *Eval là một Stage; không làm gì.
func (*Eval) stage() {}

// stage đánh dấu *Where là một Stage; không làm gì.
func (*Where) stage() {}

// stage đánh dấu *Project là một Stage; không làm gì.
func (*Project) stage() {}

// stage đánh dấu *Rename là một Stage; không làm gì.
func (*Rename) stage() {}

// stage đánh dấu *Rex là một Stage; không làm gì.
func (*Rex) stage() {}

// stage đánh dấu *Sort là một Stage; không làm gì.
func (*Sort) stage() {}

// stage đánh dấu *Head là một Stage; không làm gì.
func (*Head) stage() {}

// stage đánh dấu *Tail là một Stage; không làm gì.
func (*Tail) stage() {}

// stage đánh dấu *Dedup là một Stage; không làm gì.
func (*Dedup) stage() {}

// stage đánh dấu *Bin là một Stage; không làm gì.
func (*Bin) stage() {}

// column là một cột của bảng: tên câu gọi nó và ô giá trị của nó.
type column struct {
	name string
	f    Field
}

// reads gọi mark cho mọi trường mà lệnh đọc thẳng (không qua biểu thức, vì biểu thức đi bằng walk).
func reads(s Stage, mark func(Field)) {
	switch s := s.(type) {
	case *Rex:
		mark(s.Source)
	case *Sort:
		for _, k := range s.Keys {
			mark(k.Field)
		}
	case *Dedup:
		for _, f := range s.By {
			mark(f)
		}
	case *Bin:
		mark(s.Source)
	case *Lookup:
		mark(s.Source)
		if s.Seen != 0 {
			for _, f := range s.Seen.Fields() {
				mark(f)
			}
		}
	}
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
	if p.Stats != nil {
		for _, a := range p.Stats.Aggs {
			if a.Cond != nil {
				walkNode(a.Cond, node)
			}
		}
	}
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

// namer viết tên một trường như câu gọi nó ở đúng chỗ đang in: rename đổi tên giữa chừng, nên bảng tên đổi theo.
type namer struct {
	stats   *Stats
	extra   []string
	renamed map[Field]string
}

// name trả tên đang dùng của f.
func (n *namer) name(f Field) string {
	if to, ok := n.renamed[f]; ok {
		return to
	}
	return fieldName(f, n.stats, n.extra)
}

// writeStages in các lệnh trên từng dòng, mỗi lệnh sau một "|", và cập nhật bảng tên sau mỗi rename.
func writeStages(b *strings.Builder, stages []Stage, n *namer) {
	for _, s := range stages {
		b.WriteString(" | ")
		switch s := s.(type) {
		case *Eval:
			b.WriteString("eval ")
			for i, a := range s.Assigns {
				if i > 0 {
					b.WriteString(", ")
				}
				b.WriteString(a.Name)
				b.WriteString("=")
				writeNode(b, a.Value, precOr, n.name)
			}
		case *Where:
			b.WriteString("where ")
			writeExpr(b, s.Cond, parentNone, n.name)
		case *Project:
			switch {
			case s.Table:
				b.WriteString("table ")
			case s.Drop:
				b.WriteString("fields - ")
			default:
				b.WriteString("fields ")
			}
			b.WriteString(strings.Join(s.Names, ", "))
		case *Rename:
			b.WriteString("rename ")
			for i, p := range s.Pairs {
				if i > 0 {
					b.WriteString(", ")
				}
				b.WriteString(p.From + " as " + p.To)
				if n.renamed == nil {
					n.renamed = make(map[Field]string)
				}
				n.renamed[p.Field] = p.To
			}
		case *Rex:
			b.WriteString("rex ")
			if s.Source != FieldRawData {
				b.WriteString("field=" + n.name(s.Source) + " ")
			}
			writePattern(b, s.Pattern)
		case *Sort:
			b.WriteString("sort ")
			if s.Explicit {
				b.WriteString(strconv.Itoa(s.N) + " ")
			}
			for i, k := range s.Keys {
				if i > 0 {
					b.WriteString(", ")
				}
				if k.Desc {
					b.WriteByte('-')
				}
				b.WriteString(n.name(k.Field))
			}
		case *Head:
			b.WriteString("head " + strconv.Itoa(s.N))
		case *Tail:
			b.WriteString("tail " + strconv.Itoa(s.N))
		case *Dedup:
			b.WriteString("dedup ")
			for i, f := range s.By {
				if i > 0 {
					b.WriteString(", ")
				}
				b.WriteString(n.name(f))
			}
		case *Bin:
			b.WriteString("bin span=" + s.Text + " " + n.name(s.Source))
		case *Lookup:
			b.WriteString("lookup " + s.Table + " " + n.name(s.Source))
			if s.Seen != 0 {
				// Loại có hai trường khoá thì in đủ, để câu in ra đọc lại được.
				for _, f := range s.Seen.Fields()[1:] {
					b.WriteString(", " + n.name(f))
				}
			}
			b.WriteString(" as " + s.As)
		}
	}
}

// writePattern in một mẫu regex theo cách đọc của "=~": chỉ \" được gỡ, nên chỉ thoát dấu ngoặc kép.
func writePattern(b *strings.Builder, pattern string) {
	b.WriteByte('"')
	b.WriteString(strings.ReplaceAll(pattern, `"`, `\"`))
	b.WriteByte('"')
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
			if l, ok := a.(*Lit); ok && n.fn.isPattern(i) {
				writePattern(b, l.Value)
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
	{"stats", "stats phép [as tên], … [by trường, …]", "gộp, gom theo tối đa 4 trường: count, count(f), count(eval(đk)), dc, sum, avg, min, max, first, last, values, p50, p95, p99"},
	{"table", "table trường, …", "chỉ giữ các cột này, đúng thứ tự viết"},
	{"fields", "fields trường, …  |  fields - trường, …", "giữ, hay bỏ, các cột"},
	{"rename", "rename cũ as mới, …", "đổi tên cột; tên cũ không còn"},
	{"rex", `rex [field=trường] "mẫu (?P<tên>…)"`, "mỗi nhóm có tên thành một cột; không khớp thì thiếu; không phân biệt A–Z"},
	{"sort", "sort [N] [-]trường, …", "xếp và giữ N dòng đầu (mặc định 10000); thiếu cuối, số trước chữ"},
	{"head", "head [N]", "N dòng đầu theo thứ tự đang có (mặc định 10)"},
	{"tail", "tail [N]", "N dòng cuối theo thứ tự đang có (mặc định 10)"},
	{"dedup", "dedup trường, …", "giữ dòng đầu của mỗi giá trị theo thứ tự đang có"},
	{"bin", "bin span=5m time  |  bin span=100 trường", "thay giá trị bằng đầu ô chứa nó; ngày và tuần theo múi giờ của bản cài"},
	{"top", "top [N] trường [by trường]", "N giá trị nhiều sự kiện nhất (mặc định 10), kèm count và percent"},
	{"rare", "rare [N] trường [by trường]", "N giá trị ít sự kiện nhất (mặc định 10)"},
	{"timechart", "timechart [span=…] phép [by trường] [limit=12]", "gộp theo từng ô thời gian; mỗi giá trị của trường by một cột, ngoài 12 cột đầu gộp vào \"khác\""},
	{"chart", "chart phép over trường [by trường]", "bảng chéo: mỗi giá trị của trường over một dòng, mỗi giá trị của trường by một cột"},
	{"lookup", "lookup bảng trường as tên", "tra giá trị của trường trong bảng tra, thêm cột tên.<cột>; không khớp thì thiếu (cần quyền xem luật)"},
	{"inputlookup", "inputlookup bảng", "lấy các dòng của một bảng tra làm kết quả; đứng đầu câu, viết | inputlookup bảng (cần quyền xem luật)"},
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
