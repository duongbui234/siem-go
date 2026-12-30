package storage

import (
	"regexp"

	"github.com/duongbui234/siem-go/internal/query"
)

// Tệp này dịch lệnh lookup thành biểu thức tra dictionary (LLD 12 mục 3.10.3). Câu SQL chỉ mang tên dictionary và tên
// cột, không bao giờ mang dữ liệu của bảng, nên bảng một triệu dòng không làm câu dài ra. Một biểu thức chỉ được dựng khi
// nó cho đúng cùng giá trị với đường Go (INV-08); thứ gì không chắc thì ô đó không có trong translator.slots, và điều kiện
// gọi tới nó bị coi là không dịch được.

var (
	// dictionaryName là dạng tên dictionary của bảng tra. Tên được ghép thẳng vào SQL, nên kiểm lại ở đây dù nó do mã
	// trong repo dựng ra.
	dictionaryName = regexp.MustCompile(`^lk_[a-z0-9_]+$`)
	// columnName là dạng tên cột bảng tra, cũng được ghép vào SQL.
	columnName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
)

// lookups ghi vào t.slots biểu thức của mọi cột tra dịch được. Lệnh sau tra được cột của lệnh trước, nên phải duyệt theo
// thứ tự của câu.
func (t *translator) lookups(ls []query.StoreLookup) {
	for _, l := range ls {
		for _, c := range l.Columns {
			expr, ok := t.lookupExpr(l, c.Name)
			if !ok {
				continue
			}
			if t.slots == nil {
				t.slots = map[query.Field]string{}
			}
			t.slots[c.Field] = expr
		}
	}
}

// lookupExpr dựng biểu thức cho cột column của lệnh l: chữ của ô trong dòng khớp, "" khi không khớp. ok = false khi kho
// không đưa được giá trị nguồn về đúng dạng khoá như Go làm:
//
//   - khoá địa chỉ chỉ lấy từ cột địa chỉ của bảng events: chữ phải qua netip.ParseAddr, ClickHouse đọc địa chỉ khác Go;
//   - khoá chữ chỉ lấy từ cột chữ hay từ cột của một lệnh lookup trước: địa chỉ và số viết thành chữ ở Go;
//   - trường unmapped, cột của eval và rex không có trong kho.
func (t *translator) lookupExpr(l query.StoreLookup, column string) (string, bool) {
	var source string
	isAddress := false
	switch {
	case l.Source >= query.FieldExtra:
		expr, ok := t.slots[l.Source]
		if !ok || l.Form == query.KeyIP {
			return "", false
		}
		source = expr
	case !stored(l.Source):
		return "", false
	case l.Form == query.KeyIP && l.Source.Kind() == query.KindIP:
		source, isAddress = columns[l.Source], true
	case l.Form != query.KeyIP && l.Source.Kind() == query.KindString:
		source = columns[l.Source]
	default:
		return "", false
	}
	if l.Dictionary == "" {
		return "''", true // bản không có dòng nào: mọi cột đều thiếu
	}
	if !dictionaryName.MatchString(l.Dictionary) || !columnName.MatchString(column) {
		return "", false
	}
	get := func(key string) string {
		return "dictGetOrDefault('" + l.Dictionary + "', '" + column + "', tuple(" + key + "), '')"
	}
	switch {
	case isAddress:
		// "::" là địa chỉ thiếu; không chặn thì một dải rộng của bảng khớp cả sự kiện không có địa chỉ.
		return "if(" + source + " != toIPv6('::'), " + get(source) + ", '')", true
	case l.Form == query.KeyDomain:
		// Bỏ đúng một dấu chấm cuối, theo byte, rồi hạ A–Z, như internal/lookup.
		return get("lower(if(endsWith(" + source + ", '.'), substring(" + source + ", 1, length(" + source + ") - 1), " +
			source + "))"), true
	case l.Form == query.KeyFold:
		return get("lower(" + source + ")"), true
	}
	return "", false
}

// exprFields gọi use với mỗi trường mà điều kiện e đọc, để câu gom đưa đủ cột lên tầng ngoài.
func exprFields(e query.Expr, use func(query.Field)) {
	switch n := e.(type) {
	case *query.And:
		for _, a := range n.Args {
			exprFields(a, use)
		}
	case *query.Or:
		for _, a := range n.Args {
			exprFields(a, use)
		}
	case *query.Not:
		exprFields(n.X, use)
	case *query.Compare:
		use(n.Field)
	case *query.Has:
		use(n.Field)
	case *query.In:
		use(n.Field)
	case *query.Like:
		use(n.Field)
	case *query.CIDR:
		use(n.Field)
	case *query.Regex:
		use(n.Field)
	case *query.Substr:
		use(n.Field)
	case *query.Text:
		use(query.FieldRawData)
	case *query.IOC:
		if n.IsIP() {
			use(query.FieldSrcIP)
			use(query.FieldDstIP)
		} else {
			use(query.FieldDNSQuery)
			use(query.FieldRawData)
		}
	}
}
