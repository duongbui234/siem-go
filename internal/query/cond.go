package query

// FilterOf đổi điều kiện của một biểu thức, như trong count(eval(…)), thành điều kiện lọc cùng nghĩa, để kho đếm hộ
// bằng đúng bộ dịch của bộ lọc. ok = false khi hai nghĩa có thể khác nhau: hàm, phép tính, so cột với cột, so chữ với
// hằng là số, so IP (biểu thức so chữ, bộ lọc so địa chỉ). Danh sách này cố ý hẹp: thứ không đổi được thì Go tính.
func FilterOf(n Node) (Expr, bool) {
	switch n := n.(type) {
	case *Cmp:
		ref, isRef := n.L.(*Ref)
		lit, isLit := n.R.(*Lit)
		if !isRef || !isLit || ref.Field >= NumFields || ref.Field == FieldCount {
			return nil, false
		}
		numeric := isNumber(lit.Value)
		switch ref.Field.Kind() {
		case KindNumber:
			if !numeric {
				return nil, false
			}
		case KindString:
			if numeric || n.Op != OpEq && n.Op != OpNe {
				return nil, false
			}
		case KindIP, KindEventID:
			return nil, false
		}
		v := Value{Text: lit.Value, IsNumber: numeric}
		if numeric {
			v.Number = number(lit.Value)
		}
		return &Compare{Field: ref.Field, Op: n.Op, Value: v}, true
	case *Logic:
		args := make([]Expr, len(n.Args))
		for i, a := range n.Args {
			x, ok := FilterOf(a)
			if !ok {
				return nil, false
			}
			args[i] = x
		}
		if n.Or {
			return &Or{Args: args}, true
		}
		return &And{Args: args}, true
	case *Negation:
		x, ok := FilterOf(n.X)
		if !ok {
			return nil, false
		}
		return &Not{X: x}, true
	case *Lit, *Ref, *Neg, *Math, *Call:
	}
	return nil, false
}
