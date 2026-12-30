package query

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Câu do máy viết hộ người dùng (LLD 08 mục 3.10): từ một cảnh báo ra đúng những sự kiện đã làm nó kêu, và từ một
// giá trị trên trang sự kiện ra câu lọc theo giá trị đó. Giá trị ở đây do người gửi log đặt, nên câu không bao giờ
// được ghép bằng chuỗi: dựng cây rồi để writeExpr in, và biên dịch lại chính chuỗi in ra trước khi đưa đi.

// Condition là một điều kiện thêm vào bộ lọc của một luật: trường bằng giá trị, hay bắt đầu bằng giá trị khi Prefix.
type Condition struct {
	Field  string // tên một trường sự kiện của kho; unmapped.* không được nhận vì luật chưa gom theo nó
	Value  string
	Prefix bool // giá trị đã bị cắt bớt đuôi nên chỉ so được phần đầu
}

// ComparesAsNumber báo phép "=" trên một trường chữ sẽ so value theo số, không theo byte: "007" khớp cả "7". Người dựng
// câu từ một giá trị có sẵn (liên kết từ cảnh báo) dùng nó để nói trước rằng câu có thể ra nhiều hơn; đặt giá trị trong
// ngoặc kép không đổi điều đó.
func ComparesAsNumber(value string) bool { return isNumber(value) }

// Narrow dựng câu tìm lại sự kiện của một lần luật kêu: bộ lọc của rule (bỏ stats và mọi thứ sau nó), thêm conds, bỏ tín hiệu, và
// hai mốc from, to viết ngay trong câu theo múi giờ mà hai giá trị đó mang, để câu chép đi đâu cũng tự đủ.
//
// Lỗi khi rule không còn biên dịch được (luật viết ở bản cũ), khi một trường không có, hay khi câu kết quả vượt trần
// của ngôn ngữ. Không bao giờ bỏ bớt điều kiện để câu vừa: câu đó sẽ ra nhiều sự kiện hơn cảnh báo mà không ai biết.
func Narrow(rule string, conds []Condition, from, to time.Time) (string, error) {
	plan, err := Compile(rule)
	if err != nil {
		return "", err
	}
	filter := plan.Filter
	for _, c := range conds {
		f, ok := fieldByName(c.Field)
		if !ok {
			return "", fmt.Errorf("query: %q is not an event field", c.Field)
		}
		var x Expr = &Compare{Field: f, Op: OpEq, Value: Value{Text: c.Value}}
		if c.Prefix {
			x = newSubstr(f, OpStartsWith, c.Value)
		}
		filter = and(filter, x)
	}
	// Luật không đọc tín hiệu, nên câu của cảnh báo cũng không: thiếu điều kiện này thì một luật lọc rộng dẫn người xem
	// tới cả tín hiệu của chính nó, và câu đếm nhiều hơn số trên cảnh báo.
	filter = and(filter, &Compare{Field: FieldSourceID, Op: OpNe, Value: Value{Text: FindingsSource}})
	// Cũng vậy với nhật ký kiểm toán, thứ luật chỉ đọc khi nêu đích danh (detect.readable).
	if !plan.Names(FieldSourceID, AuditSource) {
		filter = and(filter, &Compare{Field: FieldSourceID, Op: OpNe, Value: Value{Text: AuditSource}})
	}
	out := Plan{
		Filter: filter, Extra: plan.Extra,
		Earliest: &Bound{Text: from.Format(time.RFC3339Nano)}, Latest: &Bound{Text: to.Format(time.RFC3339Nano)},
	}
	s := out.String()
	if _, err := Compile(s); err != nil {
		return "", fmt.Errorf("query: the narrowed query does not compile: %w", err)
	}
	return s, nil
}

// RowCondition dựng điều kiện của một ngoại lệ từ thực thể của một cảnh báo (LLD 09 mục 3.10): mỗi điều kiện trong conds
// một phép bằng, hay "bắt đầu bằng" khi Prefix, nối bằng khoảng trắng (AND). p là câu của luật mà ngoại lệ thuộc về, nên
// tên nào được nhắc là do p: với luật có stats là các cột sau "by".
//
// Câu in ra được biên dịch lại và đòi đúng từng điều kiện, theo thứ tự, với đúng trường và đúng giá trị. Lỗi khi không
// viết được như vậy. Không bao giờ bỏ bớt hay nới một điều kiện để viết được: ngoại lệ khi đó chặn nhiều hơn người tạo
// tưởng, và thứ bị chặn thì không kêu.
func RowCondition(p *Plan, conds []Condition) (string, error) {
	if len(conds) == 0 {
		return "", errors.New("query: there is nothing to write a condition on")
	}
	var b strings.Builder
	for i, c := range conds {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(c.Field)
		if c.Prefix {
			b.WriteString(" " + OpStartsWith.String() + " ")
		} else {
			b.WriteByte('=')
		}
		writeValue(&b, c.Value)
	}
	s := b.String()
	filter, err := CompileRowFilter(p, s)
	if err != nil {
		return "", fmt.Errorf("query: the condition does not compile: %w", err)
	}
	leaves := []Expr{filter.cond}
	if all, ok := filter.cond.(*And); ok {
		leaves = all.Args
	}
	// Tên trường cũng là chữ đi vào câu (khoá unmapped của luật), nên một tên như "a OR b" phải ra lỗi chứ không ra một
	// điều kiện khác.
	if len(leaves) != len(conds) {
		return "", errNotExact
	}
	for i, leaf := range leaves {
		var (
			field  Field
			value  string
			prefix bool
		)
		switch n := leaf.(type) {
		case *Compare:
			if n.Op != OpEq {
				return "", errNotExact
			}
			field, value = n.Field, n.Value.Text
		case *Substr:
			if n.Op != OpStartsWith {
				return "", errNotExact
			}
			field, value, prefix = n.Field, n.Text, true
		default:
			return "", errNotExact
		}
		got := Condition{Field: filter.names[slices.Index(filter.fields, field)], Value: value, Prefix: prefix}
		if got != conds[i] {
			return "", errNotExact
		}
	}
	return s, nil
}

// Drill dựng câu liệt kê các sự kiện của một nhóm trong kết quả của p, cho liên kết "bấm vào một cột" của dashboard:
// bộ lọc của p, thêm column = value, và hai mốc from, to là đúng khoảng p đã đếm. column là tên cột khoá như bảng kết
// quả in ra. Khác Narrow, câu không thêm điều kiện nguồn nào: ô dashboard đếm đúng những nguồn người xem được đọc, câu
// tìm mở ra cũng vậy.
//
// ok = false, tức không có liên kết, khi không chắc câu mới ra đúng sự kiện của nhóm: p không gom bằng stats, top hay
// rare; column không phải khoá gom; có lệnh trước stats (nó lọc hay sửa dòng mà bộ lọc không nói được); sau stats có
// lệnh đổi giá trị (eval, rex, rename); value rỗng (nhóm của sự kiện thiếu trường); hay câu in ra đọc lại khác đi.
// Giá trị do người gửi log đặt, nên câu được dựng bằng cây rồi biên dịch lại như Narrow.
func Drill(p *Plan, column, value string, from, to time.Time) (string, bool) {
	if p == nil || p.Input != nil || p.Stats == nil || value == "" || len(p.Pre) > 0 {
		return "", false
	}
	switch p.Stats.Cmd {
	case GatherStats, GatherTop, GatherRare:
	case GatherTimechart, GatherChart:
		return "", false
	}
	for _, s := range p.Post {
		switch s.(type) {
		case *Sort, *Head, *Tail, *Where, *Project, *Dedup:
		default:
			return "", false
		}
	}
	i := slices.IndexFunc(p.Stats.By, func(f Field) bool { return fieldName(f, p.Stats, p.Extra) == column })
	if i < 0 {
		return "", false
	}
	cond := &Compare{Field: p.Stats.By[i], Op: OpEq, Value: Value{Text: value}}
	out := Plan{
		Filter: and(p.Filter, cond), Extra: p.Extra,
		Earliest: &Bound{Text: from.Format(time.RFC3339Nano)}, Latest: &Bound{Text: to.Format(time.RFC3339Nano)},
	}
	q := out.String()
	again, err := Compile(q)
	if err != nil || again.String() != q {
		return "", false
	}
	// Điều kiện vừa thêm phải đứng cuối, đúng trường và đúng giá trị: một giá trị mà đọc lại thành thứ khác là câu khác.
	last := again.Filter
	if all, ok := again.Filter.(*And); ok {
		last = all.Args[len(all.Args)-1]
	}
	c, ok := last.(*Compare)
	if !ok || c.Op != OpEq || c.Value.Text != value || fieldName(c.Field, nil, again.Extra) != column {
		return "", false
	}
	return q, true
}

// errNotExact là câu in ra mà đọc lại thành điều kiện khác.
var errNotExact = errors.New("query: the values cannot be written as an exact condition")

// Equals trả câu "field=value" khi câu đó đúng là một phép bằng của trường field với đúng giá trị value; ok = false
// khi không viết được (khoá unmapped có dấu cách, giá trị rỗng, câu quá dài). field là tên như viết trong câu, gồm cả
// unmapped.<khoá>. Kiểm bằng cách biên dịch chính câu vừa in: tên khoá unmapped do người gửi log đặt, và một khoá
// như "a OR user.name" phải ra "không có liên kết" chứ không ra một câu khác.
func Equals(field, value string) (string, bool) {
	if value == "" {
		return "", false
	}
	var b strings.Builder
	b.WriteString(field)
	b.WriteByte('=')
	writeValue(&b, value)
	plan, err := Compile(b.String())
	if err != nil {
		return "", false
	}
	c, ok := plan.Filter.(*Compare)
	if !ok || c.Op != OpEq || c.Value.Text != value || fieldName(c.Field, plan.Stats, plan.Extra) != field {
		return "", false
	}
	return b.String(), true
}
