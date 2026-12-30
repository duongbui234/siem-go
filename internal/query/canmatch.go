package query

import (
	"slices"
	"strconv"
)

// Tệp này trả lời "có sự kiện nào của nhóm này khớp bộ lọc được không" mà không cần sự kiện nào (LLD 13 mục 3.3). Bộ dịch
// Sigma dùng nó để không sinh một luật không bao giờ kêu; trang độ phủ (ticket 46) dùng nó để nói luật nào thiếu dữ liệu.

// Group mô tả một nhóm sự kiện mà người gọi biết trước một phần: cùng lớp OCSF, cùng parser, và biết trường nào không
// sự kiện nào của nhóm có.
type Group struct {
	Class  uint32
	Parser string // rỗng là chưa biết parser nào
	// Has báo sự kiện của nhóm có thể mang trường tên name ("process.cmd_line", "unmapped.EventID"). Trả false là lời
	// khẳng định "không bao giờ có". nil là mọi trường đều có thể có.
	Has func(name string) bool
	// Value trả giá trị mà mọi sự kiện của nhóm đều mang ở trường name; ok false là không biết. Dùng khi nhóm được chia theo
	// giá trị của một trường, như loại bản ghi (unmapped.type) của auditd: "type=EXECVE" đúng với nhóm EXECVE và sai với mọi
	// nhóm khác. nil là không trường nào biết trước.
	Value func(name string) (value string, ok bool)
	// Excluded trả những giá trị mà không sự kiện nào của nhóm mang ở trường name, cho nhóm không nói được một giá trị duy
	// nhất bằng Value (nhóm "mọi loại bản ghi còn lại"). Chỉ "=", "!=" và IN dùng được nó: CONTAINS, mẫu hay regex có thể
	// khớp một giá trị ngoài danh sách. nil là không loại giá trị nào.
	Excluded func(name string) []string
}

// truth là kết quả ba trị của một điều kiện trên cả một nhóm. Thứ tự có nghĩa: AND lấy nhỏ nhất, OR lấy lớn nhất, NOT
// lật hai đầu và giữ giữa.
type truth uint8

const (
	never  truth = iota // sai với mọi sự kiện của nhóm
	maybe               // chưa biết
	always              // đúng với mọi sự kiện của nhóm
)

// CanMatch báo có thể có một sự kiện của nhóm g qua được bộ lọc của p. false là chắc chắn không; true chỉ là "không
// loại được": nó không xét hai điều kiện trên cùng một trường có trái nhau hay không. Chỉ xét bộ lọc: các lệnh sau "|"
// chỉ loại thêm dòng, nên bỏ qua chúng vẫn đúng chiều. Không sửa p hay g, dùng đồng thời được (Has phải chịu được thế).
func (p *Plan) CanMatch(g Group) bool { return p.truthOf(p.Filter, g) != never }

// truthOf là thân đệ quy của CanMatch; e nil là câu "*". Đệ quy có trần vì Compile đã chặn độ sâu của cây.
func (p *Plan) truthOf(e Expr, g Group) truth {
	var field Field
	switch n := e.(type) {
	case nil:
		return always
	case *And:
		out := always
		for _, a := range n.Args {
			out = min(out, p.truthOf(a, g))
		}
		return out
	case *Or:
		out := never
		for _, a := range n.Args {
			out = max(out, p.truthOf(a, g))
		}
		return out
	case *Not:
		return always - p.truthOf(n.X, g)
	case *Compare:
		field = n.Field
	case *Has:
		field = n.Field
	case *In:
		field = n.Field
	case *Like:
		field = n.Field
	case *CIDR:
		field = n.Field
	case *Regex:
		field = n.Field
	case *Substr:
		field = n.Field
	case *Text, *Test, *IOC:
		return maybe // đọc log gốc hay nhiều trường cùng lúc: nhóm không nói được gì
	}
	return p.leafTruth(e, field, g)
}

// leafTruth tính một phép so trên trường f. Phép so chỉ biết trước được ở năm chỗ: lớp và parser của nhóm, một trường
// mà cả nhóm mang cùng giá trị (Group.Value), một trường nhóm không bao giờ mang những giá trị câu hỏi tới
// (Group.Excluded), hay một trường nhóm không có. Trừ Excluded (so hằng của câu với danh sách), cả bốn tính bằng chính
// hàm match trên một dòng dựng đúng như thế, nên câu trả lời không lệch khỏi đường chạy thật (kể cả những góc như "f!=x"
// đúng khi thiếu f).
func (p *Plan) leafTruth(e Expr, f Field, g Group) truth {
	row := &Row{extra: make([][]string, len(p.Extra))}
	if v, ok := p.known(f, g); ok {
		row.put(f, v)
	} else {
		if f == FieldParser {
			return maybe // nhóm không nói parser nào
		}
		if g.Excluded != nil {
			if t := againstExcluded(e, g.Excluded(p.fieldText(f))); t != maybe {
				return t
			}
		}
		if presentAlways(f) || g.Has == nil || g.Has(p.fieldText(f)) {
			return maybe
		}
	}
	if match(e, row) {
		return always
	}
	return never
}

// known trả giá trị mà mọi sự kiện của nhóm g mang ở trường f, khi nhóm nói được: lớp (luôn biết), parser (khi khác rỗng),
// hay một trường mà Group.Value kể. ok false là không biết, không phải "không có".
func (p *Plan) known(f Field, g Group) (value string, ok bool) {
	if f == FieldClassUID {
		return strconv.FormatUint(uint64(g.Class), 10), true
	}
	if f == FieldParser {
		return g.Parser, g.Parser != ""
	}
	if g.Value == nil {
		return "", false
	}
	return g.Value(p.fieldText(f))
}

// againstExcluded trả lời một phép so khi nhóm không mang giá trị nào trong values ở trường của phép đó: "f=v" và "f IN
// (…)" sai khi mọi hằng nằm trong values, "f!=v" đúng khi v nằm trong đó. Mọi phép khác, và hằng ngoài danh sách, là
// "chưa biết". So hằng như phép "=" (gập A–Z, số so theo số).
func againstExcluded(e Expr, values []string) truth {
	listed := func(want Value) bool {
		return slices.ContainsFunc(values, func(v string) bool { return equal(want, v) })
	}
	switch n := e.(type) {
	case *Compare:
		if n.Op == OpEq && listed(n.Value) {
			return never
		}
		if n.Op == OpNe && listed(n.Value) {
			return always
		}
	case *In:
		if len(n.Values) > 0 && !slices.ContainsFunc(n.Values, func(v Value) bool { return !listed(v) }) {
			return never
		}
	}
	return maybe
}

// Equals trả các hằng mà bộ lọc của p đòi trường name bằng (qua "=" hay IN), ở những nhánh không nằm dưới NOT, theo thứ tự
// viết; rỗng khi bộ lọc không nêu hằng nào. Trang độ phủ dùng nó để liệt kê kênh Windows mà luật đang chạy đọc. Nó chỉ
// liệt kê, không quyết luật có khớp được không: việc đó là của CanMatch. Không sửa p, dùng đồng thời được.
func (p *Plan) Equals(name string) []string {
	var out []string
	var walk func(Expr)
	// Đệ quy có trần vì Compile đã chặn độ sâu của cây.
	walk = func(e Expr) {
		switch n := e.(type) {
		case *And:
			for _, a := range n.Args {
				walk(a)
			}
		case *Or:
			for _, a := range n.Args {
				walk(a)
			}
		case *Compare:
			if n.Op == OpEq && p.fieldText(n.Field) == name && n.Value.Text != "" {
				out = append(out, n.Value.Text)
			}
		case *In:
			if p.fieldText(n.Field) != name {
				return
			}
			for _, v := range n.Values {
				if v.Text != "" {
					out = append(out, v.Text)
				}
			}
		}
	}
	walk(p.Filter)
	return out
}

// fieldText trả tên trường f như người viết câu gõ, kể cả trường động "unmapped.<khoá>".
func (p *Plan) fieldText(f Field) string {
	if f >= FieldExtra {
		if i := int(f - FieldExtra); i < len(p.Extra) {
			return p.Extra[i]
		}
		return ""
	}
	return f.String()
}

// MayBeMissing báo có sự kiện không mang trường f, tức f là một trường mà CanMatch sẽ hỏi Group.Has. Trang độ phủ chỉ
// cần ghi lại việc đã thấy những trường này (LLD 13 mục 3.6). Trường động và cột đếm trả false. Hàm thuần.
func (f Field) MayBeMissing() bool { return f > 0 && f < FieldCount && !presentAlways(f) }

// presentAlways báo mọi sự kiện đều mang trường f, nên không hỏi Group.Has về nó: các cột số mà 0 là một giá trị thật,
// và những cột kho luôn ghi. Không có danh sách này thì một Has viết thiếu "source_id" làm câu source_id="x" thành
// không bao giờ khớp.
func presentAlways(f Field) bool {
	if f == FieldSourceID || f == FieldRawData || f == FieldEventID {
		return true
	}
	return f.Kind() == KindNumber && f < NumFields && !f.ZeroIsMissing()
}
