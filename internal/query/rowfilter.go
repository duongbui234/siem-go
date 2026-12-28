package query

import (
	"slices"
	"strings"
)

// Bộ lọc chạy trên một dòng kết quả chứ không trên sự kiện, cho ngoại lệ của luật (LLD 09 mục 3.5). Cùng bộ phân tích
// và cùng hàm match với câu tìm, nên "user.name=root" trong ngoại lệ nghĩa đúng như trong ô tìm; khác ở tập trường được
// nhắc và ở chỗ trường thiếu.

// RowFilter là một điều kiện đã biên dịch. Không đổi sau khi tạo, dùng đồng thời được.
type RowFilter struct {
	cond   Expr
	fields []Field  // các trường điều kiện nhắc, không trùng
	names  []string // tên của chúng như người viết gõ, cùng thứ tự với fields
}

// CompileRowFilter biên dịch cond, một bộ lọc không có "|". Với p có stats, cond chỉ được nhắc các cột của bảng mà p trả
// ra: trường sau "by" và cột đếm, mang tên p đặt. p nil hay không gom thì cond nhắc trường của sự kiện; tìm chữ trong log
// gốc, ioc và unmapped.* bị từ chối, vì một lần khớp không mang chúng theo.
//
// Lỗi luôn là *SyntaxError. "*" đứng một mình không biên dịch được: điều kiện khớp mọi thứ là tắt luật, và đó là việc
// của chế độ tạm dừng.
func CompileRowFilter(p *Plan, cond string) (*RowFilter, error) {
	if len(cond) > maxLength {
		return nil, &SyntaxError{Pos: maxLength, Msg: "condition is too long"}
	}
	ps := &parser{src: cond, cols: defaultColumns()}
	var stats *Stats
	if p != nil && p.Stats != nil {
		stats = p.Stats
		ps.stats, ps.cols, ps.closedBy, ps.extra = stats, slices.Clone(p.cols), "stats", slices.Clone(p.Extra)
	}
	expr, err := ps.andExpr()
	switch {
	case ps.lexErr != nil:
		return nil, ps.lexErr
	case err != nil:
		return nil, err
	}
	if t := ps.peek(); t.kind != tokEOF {
		return nil, errorf(t.pos, "a condition is a filter only: commands after | are not allowed")
	}
	if nodes, depth := measure(expr); nodes > maxNodes || depth > maxDepth {
		return nil, &SyntaxError{Msg: "condition is too complex"}
	}
	f := &RowFilter{cond: expr}
	var refused error
	walkExpr(expr, func(e Expr) {
		var field Field
		switch n := e.(type) {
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
		case *And, *Or, *Not:
			return
		case *Text, *IOC, *Test:
			refused = &SyntaxError{Msg: "only field comparisons are allowed here", Hint: `write field=value, such as user.name="root"`}
			return
		default:
			return
		}
		if stats == nil && field >= FieldExtra {
			refused = &SyntaxError{Msg: "unmapped fields are not available here"}
			return
		}
		if !slices.Contains(f.fields, field) {
			f.fields = append(f.fields, field)
			f.names = append(f.names, fieldName(field, stats, ps.extra))
		}
	})
	if refused != nil {
		return nil, refused
	}
	return f, nil
}

// Fields trả tên các trường điều kiện nhắc.
func (f *RowFilter) Fields() []string { return slices.Clone(f.names) }

// Columns trả các trường điều kiện nhắc, để luật khớp từng sự kiện đọc đúng chúng từ kho.
func (f *RowFilter) Columns() []Field { return slices.Clone(f.fields) }

// MatchEvent báo sự kiện có giá trị values (đánh chỉ số bằng Field) qua điều kiện không. Chỉ dùng cho điều kiện biên
// dịch không kèm stats: khi đó mọi trường nó nhắc là trường của sự kiện, và trường sự kiện không có giá trị là chuỗi
// rỗng, không phải cột thiếu. Người gọi phải đã đọc mọi trường trong Columns.
func (f *RowFilter) MatchEvent(values *[NumFields]string) bool {
	row := Row{Values: *values, env: &env{}}
	return match(f.cond, &row)
}

// String in điều kiện ở dạng chuẩn.
func (f *RowFilter) String() string {
	var b strings.Builder
	namer := func(field Field) string { return f.names[slices.Index(f.fields, field)] }
	writeExpr(&b, f.cond, parentNone, namer)
	return b.String()
}

// Match báo dòng có qua điều kiện không. value trả chữ của một trường theo tên, và false khi dòng không có cột đó. Thiếu
// bất kỳ cột nào điều kiện nhắc thì dòng không khớp, kể cả với NOT: "không phải máy quét" không được đúng chỉ vì dòng
// không nói địa chỉ. Chữ rỗng là có cột mà không có giá trị, khác với không có cột.
func (f *RowFilter) Match(value func(name string) (string, bool)) bool {
	row := Row{env: &env{}}
	for i, field := range f.fields {
		v, ok := value(f.names[i])
		if !ok {
			return false
		}
		if field < NumFields {
			row.Values[field] = v
			continue
		}
		// Cột unmapped đứng sau "by": giá trị của nó nằm ở extra, và anyValue đọc theo số thứ tự nên chỗ phải có sẵn.
		slot := int(field - FieldExtra)
		for len(row.extra) <= slot {
			row.extra = append(row.extra, nil)
		}
		row.extra[slot] = []string{v}
	}
	return match(f.cond, &row)
}

// CountName trả tên cột đếm của p, chữ sau "as" trong "stats count() as n"; rỗng khi p không gom.
func (p *Plan) CountName() string {
	if p.Stats == nil {
		return ""
	}
	return p.Stats.countName()
}
