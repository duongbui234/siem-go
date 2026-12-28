package query

import "slices"

// OnlyGrows báo điều kiện sau stats của p, đã đúng cho một nhóm, thì vẫn đúng khi nhóm có thêm sự kiện. Bộ chạy luật
// dựa vào nó để chọn lúc báo: đúng thì báo ngay trên cửa sổ đang mở, sai thì chỉ tính cửa sổ đã đóng (TD-16). Câu
// không có stats hay không lọc sau stats là đúng.
//
// Hỏi ở đây vì câu trả lời tuỳ cách gói này gộp và so: cái gì chỉ tăng, giá trị nào đứng trước giá trị nào. Trả false
// khi không chắc, vì nhầm về phía đó chỉ làm luật kêu muộn, còn nhầm phía kia là báo động giả.
func (p *Plan) OnlyGrows() bool {
	return p.Stats == nil || p.Having == nil || p.grows(p.Having)
}

// grows là OnlyGrows cho một nút e của Having. Biểu thức chỉ đọc trường của by thì không đổi theo sự kiện mới, kể cả
// có NOT, nên đúng ngay. Còn lại chỉ AND, OR của các phép so cột gộp được xét; NOT trên cột gộp là false.
func (p *Plan) grows(e Expr) bool {
	if p.readsOnlyBy(e) {
		return true
	}
	switch n := e.(type) {
	case *And:
		return !slices.ContainsFunc(n.Args, func(a Expr) bool { return !p.grows(a) })
	case *Or:
		return !slices.ContainsFunc(n.Args, func(a Expr) bool { return !p.grows(a) })
	case *Compare:
		i := slices.IndexFunc(p.Stats.Aggs, func(a Agg) bool { return a.Out == n.Field })
		return i >= 0 && aggGrows(p.Stats.Aggs[i], n.Op)
	default:
		return false
	}
}

// aggGrows báo "kết quả của phép a op hằng", đã đúng, thì thêm sự kiện vẫn đúng. Số đếm và dc chỉ tăng, min chỉ giảm.
// max chỉ tăng theo thứ tự của compareValues, mà thứ tự đó đặt mọi số trước mọi chữ: với trường không phải kiểu số,
// một giá trị chữ tới sau thành max và phép so số thôi đúng. min thì không sao, vì chữ không bao giờ thay được một số.
func aggGrows(a Agg, op Op) bool {
	above := op == OpGt || op == OpGe
	switch a.Fn {
	case AggCount, AggCountField, AggCountIf, AggDistinct:
		return above
	case AggMax:
		return above && a.Field.Kind() == KindNumber
	case AggMin:
		return op == OpLt || op == OpLe
	case AggSum, AggAvg, AggFirst, AggLast, AggValues, AggP50, AggP95, AggP99:
		return false
	}
	return false
}

// readsOnlyBy báo e chỉ đọc trường của by. Loại nút không biết thì coi là đọc thứ khác.
func (p *Plan) readsOnlyBy(e Expr) bool {
	ok := true
	read := func(f Field) { ok = ok && slices.Contains(p.Stats.By, f) }
	walkExpr(e, func(e Expr) {
		switch n := e.(type) {
		case *And, *Or, *Not:
		case *Compare:
			read(n.Field)
		case *Has:
			read(n.Field)
		case *In:
			read(n.Field)
		case *Like:
			read(n.Field)
		case *CIDR:
			read(n.Field)
		case *Regex:
			read(n.Field)
		case *Substr:
			read(n.Field)
		case *Test:
			walkNode(n.Call, func(x Node) {
				if r, isRef := x.(*Ref); isRef {
					read(r.Field)
				}
			})
		default:
			ok = false
		}
	})
	return ok
}
