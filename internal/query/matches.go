package query

import (
	"context"
	"errors"
)

// Matches đưa cho yield mọi sự kiện khớp bộ lọc của p, trong r và thuộc nguồn src cho đọc: mới nhất trước (cùng giờ thì
// event_id lớn trước), mỗi event_id một lần, đúng bản mà câu tìm đọc. Luật khớp từng sự kiện dùng nó; p phải là PerRow:
// bộ lọc chạy ở kho, "eval" và "where" sau đó chạy ở đây bằng chính hàm mà matcher dùng. want là các trường người gọi
// cần ngoài event_id và source_id, trường khác để trống. yield không được giữ con trỏ dòng sau khi trả về.
//
// Đọc tối đa maxRows dòng của kho, kể cả bản trùng; cut = true khi còn nữa, và phần chưa đọc là phần cũ nhất. Lỗi của
// kho trả nguyên, và khi đó những gì đã đưa cho yield là phần dở. Chặn tới khi đọc xong hay ctx bị huỷ.
func Matches(ctx context.Context, s Scanner, p *Plan, r TimeRange, src Sources, want []Field, maxRows int, yield func(*Row)) (cut bool, err error) {
	if !p.PerRow() {
		return false, errors.New("query: Matches needs a plan of filters, eval and where only")
	}
	if p.unbound {
		return false, errUnbound
	}
	base := append([]Field{FieldEventID, FieldSourceID}, want...)
	plan := ScanPlan{Filter: p.Filter, Range: r.millis(), Sources: src, Fields: fieldsOf(p, base), Extra: p.Extra, Max: maxRows + 1}
	source := &feed{ctx: ctx, s: s, plan: plan, e: &env{}, max: maxRows, unique: true}
	source.rows(func(row *Row) bool {
		if keeps(p.Pre, row, nil) {
			yield(row)
		}
		return true
	})
	return source.cut, source.err
}
