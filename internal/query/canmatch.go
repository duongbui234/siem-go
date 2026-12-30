package query

import "strconv"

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

// leafTruth tính một phép so trên trường f. Phép so chỉ biết trước được ở ba chỗ: lớp và parser của nhóm, hay một trường
// nhóm không có. Cả ba đều tính bằng chính hàm match trên một dòng dựng đúng như thế, nên câu trả lời không lệch khỏi
// đường chạy thật (kể cả những góc như "f!=x" đúng khi thiếu f).
func (p *Plan) leafTruth(e Expr, f Field, g Group) truth {
	row := &Row{extra: make([][]string, len(p.Extra))}
	switch {
	case f == FieldClassUID:
		row.Values[f] = strconv.FormatUint(uint64(g.Class), 10)
	case f == FieldParser:
		if g.Parser == "" {
			return maybe
		}
		row.Values[f] = g.Parser
	case presentAlways(f) || g.Has == nil || g.Has(p.fieldText(f)):
		return maybe
	}
	if match(e, row) {
		return always
	}
	return never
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

// presentAlways báo mọi sự kiện đều mang trường f, nên không hỏi Group.Has về nó: các cột số mà 0 là một giá trị thật,
// và những cột kho luôn ghi. Không có danh sách này thì một Has viết thiếu "source_id" làm câu source_id="x" thành
// không bao giờ khớp.
func presentAlways(f Field) bool {
	if f == FieldSourceID || f == FieldRawData || f == FieldEventID {
		return true
	}
	return f.Kind() == KindNumber && f < NumFields && !f.ZeroIsMissing()
}
