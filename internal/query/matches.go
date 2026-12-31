package query

import (
	"context"
	"errors"
	"slices"
)

// Matches đưa cho yield mọi sự kiện khớp bộ lọc của p, trong r và thuộc nguồn src cho đọc: mới nhất trước (cùng giờ thì
// event_id lớn trước), mỗi event_id một lần, đúng bản mà câu tìm đọc. Luật khớp từng sự kiện dùng nó; p phải là PerRow:
// bộ lọc chạy ở kho, "eval" và "where" sau đó chạy ở đây bằng chính hàm mà matcher dùng. want là các trường người gọi
// cần ngoài event_id và source_id, trường khác để trống. yield không được giữ con trỏ dòng sau khi trả về.
//
// Đọc tối đa maxRows dòng của kho, kể cả bản trùng; cut = true khi còn nữa, và phần chưa đọc là phần cũ nhất. Lỗi của
// kho trả nguyên, và khi đó những gì đã đưa cho yield là phần dở. Chặn tới khi đọc xong hay ctx bị huỷ.
func Matches(ctx context.Context, s Scanner, p *Plan, r TimeRange, src Sources, want []Field, maxRows int, yield func(*Row)) (cut bool, err error) {
	if err := p.matchable(); err != nil {
		return false, err
	}
	if p.ReadsSeen() && !src.CoversEverySource() {
		return false, ErrNeedAllSources
	}
	source := p.matchFeed(ctx, s, r, src, want, maxRows)
	source.rows(func(row *Row) bool {
		if keeps(p.Pre, row, nil) {
			yield(row)
		}
		return true
	})
	return source.cut, source.err
}

// MatchesExcept đưa cho yield những sự kiện khớp planV mà không khớp planW, theo cùng thứ tự và cùng cách bỏ bản trùng
// như Matches. Dò lùi dùng nó (ADR-0062, LLD 14 mục 3.6): planV là luật gắn vào bản danh sách mới, planW là đúng câu đó
// gắn vào bản đã dò, nên kết quả là phần mà bản mới thêm vào. Sự kiện đã khớp từ trước không tới tay người gọi.
//
// Cả hai phải PerRow và đã Bind. Kho được lọc sớm theo lệnh lookup và where của planV (tra ngay trong kho bằng dictionary
// của bản đó), rồi Go chạy lại trên từng dòng nên kho lọc rộng hơn vẫn đúng. planW chỉ chạy trong Go, trên bản chép của
// dòng lấy trước khi planV ghi cột của nó: hai bản cùng tên cột nên chạy chung một dòng thì planW đọc nhầm giá trị của
// planV.
//
// maxRows, cut, want và lỗi như ở Matches; maxRows đếm dòng kho đưa lên cho planV, kể cả dòng rồi bị planW loại. Dòng
// đưa cho yield mang cột của planV, nên planV.Hits đọc được nó; yield không được giữ con trỏ sau khi trả về. Chặn tới khi
// đọc xong hay ctx bị huỷ.
func MatchesExcept(ctx context.Context, s Scanner, planV, planW *Plan, r TimeRange, src Sources, want []Field, maxRows int,
	yield func(*Row),
) (cut bool, err error) {
	if err := errors.Join(planV.matchable(), planW.matchable()); err != nil {
		return false, err
	}
	// planW chạy trên bản chép của dòng, nơi cột seen của kho đã được điền theo planV: hai câu không chung cách điền đó.
	if planV.ReadsSeen() || planW.ReadsSeen() {
		return false, errors.New("query: MatchesExcept cannot run a plan that reads first_seen_…")
	}
	source := planV.matchFeed(ctx, s, r, src, slices.Concat(want, fieldsOf(planW, nil)), maxRows)
	push, _ := pushdown(planV.Pre)
	source.plan.Lookups, source.plan.Where = tableLookups(push.lookups), push.where
	source.rows(func(row *Row) bool {
		before := *row
		if !keeps(planV.Pre, row, nil) {
			return true
		}
		// Bản chép còn trỏ vào bộ nhớ chữ thường của dòng gốc; MatchRow tự dựng cái mới và các cột động mới.
		before.fold = nil
		if !planW.MatchRow(&before) {
			yield(row)
		}
		return true
	})
	return source.cut, source.err
}

// matchable báo câu chạy được trên từng sự kiện: chỉ bộ lọc, eval, where, lookup, và bảng tra đã gắn.
func (p *Plan) matchable() error {
	if !p.PerRow() {
		return errors.New("query: Matches needs a plan of filters, eval and where only")
	}
	if p.unbound {
		return errUnbound
	}
	return nil
}

// matchFeed dựng nguồn dòng mà Matches và MatchesExcept cùng đọc: bộ lọc của p, đọc tối đa maxRows dòng, mỗi event_id
// một lần.
func (p *Plan) matchFeed(ctx context.Context, s Scanner, r TimeRange, src Sources, want []Field, maxRows int) *feed {
	base := append([]Field{FieldEventID, FieldSourceID}, want...)
	plan := ScanPlan{
		Filter: p.Filter, Range: r.millis(), Sources: src, Fields: fieldsOf(p, base), Extra: p.Extra, Seen: p.seenLookups(),
		Max: maxRows + 1, IngestBefore: p.ingestBefore,
	}
	return &feed{ctx: ctx, s: s, plan: plan, e: &env{}, max: maxRows, unique: true}
}
