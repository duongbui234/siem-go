package query

import (
	"fmt"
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
