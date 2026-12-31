// Package storage là phần đọc của kho sự kiện: dịch điều kiện của một câu sang ClickHouse, quét, và
// giao phép gom (LLD 04 mục 3.2). Nó import query và cài các interface của query; nghĩa của câu chỉ
// định nghĩa ở query. Luật của gói: SQL được lọc RỘNG hơn câu, không bao giờ hẹp hơn, và phải biết
// rõ khi nào hai bên đúng bằng nhau (INV-08).
package storage

import (
	"net/netip"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"

	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// columns là cột của bảng events ứng với mỗi trường của câu truy vấn, kể cả hai cột ẩn.
var columns = [query.NumFields]string{
	query.FieldClassUID:       "class_uid",
	query.FieldCategoryUID:    "category_uid",
	query.FieldActivityID:     "activity_id",
	query.FieldTypeUID:        "type_uid",
	query.FieldSeverityID:     "severity_id",
	query.FieldStatusID:       "status_id",
	query.FieldTruncated:      "truncated",
	query.FieldTimeSuspect:    "time_suspect",
	query.FieldOriginalSize:   "original_size",
	query.FieldSrcPort:        "src_port",
	query.FieldDstPort:        "dst_port",
	query.FieldSrcIP:          "src_ip",
	query.FieldDstIP:          "dst_ip",
	query.FieldSrcCountry:     "src_country",
	query.FieldSrcCity:        "src_city",
	query.FieldSrcASN:         "src_asn",
	query.FieldSrcASName:      "src_as_org",
	query.FieldDstCountry:     "dst_country",
	query.FieldDstCity:        "dst_city",
	query.FieldDstASN:         "dst_asn",
	query.FieldDstASName:      "dst_as_org",
	query.FieldUserName:       "user_name",
	query.FieldDeviceHostname: "device_hostname",
	query.FieldProcessName:    "process_name",
	query.FieldProcessCmdLine: "process_cmd_line",
	query.FieldSourceID:       "source_id",
	query.FieldParser:         "parser",
	query.FieldParseError:     "parse_error",
	query.FieldRawData:        "raw_data",
	query.FieldEventID:        "event_id",
	query.FieldHTTPURL:        "http_url",
	query.FieldHTTPStatus:     "http_status",
	query.FieldDNSQuery:       "dns_query",
	query.FieldFileSHA256:     "file_sha256",
	query.FieldUnmapped:       "unmapped_json",
}

// translator dựng điều kiện WHERE của một câu cùng tham số của nó. Dùng một lần cho một câu SQL:
// tên tham số đánh số p0, p1, … theo thứ tự tạo.
type translator struct {
	params chquery.Params
	n      int
	// utf8 là các cột chữ mà một điều kiện exactUTF8 đọc: dòng có byte hỏng ở đó phải để Go xét.
	utf8 []query.Field
	// slots là biểu thức của những cột tra bảng dịch được (lookups), theo ô của chúng trên dòng.
	slots map[query.Field]string
	// numbers là biểu thức số (NULL khi thiếu) của những cột trong slots mà bản chất là số: cột age của first_seen_*.
	numbers map[query.Field]string
	// seen là các lệnh first_seen_* đã addSeen, theo thứ tự đánh số của phần nối.
	seen []query.SeenLookup
}

// slot đặt biểu thức của cột ở ô f, cho các điều kiện và khoá gom gọi tới nó.
func (t *translator) slot(f query.Field, expr string) {
	if t.slots == nil {
		t.slots = map[query.Field]string{}
	}
	t.slots[f] = expr
}

// str thêm một tham số chuỗi và trả chỗ giữ của nó trong SQL. Mọi hằng của người dùng đi qua đây hay
// qua num, không bao giờ được ghép vào câu.
func (t *translator) str(v string) string {
	name := "p" + strconv.Itoa(t.n)
	t.n++
	t.params.String(name, v)
	return "{" + name + ":String}"
}

// num thêm một tham số số.
func (t *translator) num(v float64) string {
	name := "p" + strconv.Itoa(t.n)
	t.n++
	t.params.Float(name, v)
	return "{" + name + ":Float64}"
}

// ints thêm một tham số mảng số nguyên.
func (t *translator) ints(v []int64) string {
	name := "p" + strconv.Itoa(t.n)
	t.n++
	t.params.Ints(name, v)
	return "{" + name + ":Array(Int64)}"
}

// sources dịch tập nguồn được đọc thành điều kiện SQL, đúng hẳn; "" khi không giới hạn gì. IN, NOT IN, hasAll và hasAny
// so từng byte, như query.Sources.Allows mà câu này phải nói y hệt. Tập rỗng thành IN [] và không dòng nào khớp.
//
// Tín hiệu (nguồn "findings") xét theo origin_source_ids: được xem mọi nguồn gốc mới thấy, và không ghi nguồn gốc thì
// ẩn. notEmpty đứng trước vì hasAll và NOT hasAny đều đúng trên mảng rỗng. Câu được đóng ngoặc: người gọi nối nó bằng
// AND.
func (t *translator) sources(s query.Sources) string {
	if !s.Restricted() {
		return ""
	}
	ids, only := s.Only()
	if !only {
		ids = s.Except()
	}
	name := "p" + strconv.Itoa(t.n)
	t.n++
	t.params.Strings(name, ids)
	list := "{" + name + ":Array(String)}"
	const finding = "source_id = '" + query.FindingsSource + "'"
	const other = "source_id != '" + query.FindingsSource + "'"
	if only {
		if s.SkipsFindings() {
			return "(source_id IN " + list + " AND " + other + ")"
		}
		return "((source_id IN " + list + " AND " + other + ") OR (" + finding +
			" AND notEmpty(origin_source_ids) AND hasAll(" + list + ", origin_source_ids)))"
	}
	return "(source_id NOT IN " + list + " AND (" + other +
		" OR (notEmpty(origin_source_ids) AND NOT hasAny(origin_source_ids, " + list + "))))"
}

// precision là mức đúng của một điều kiện SQL so với bộ tính Go. Giá trị nhỏ hơn yếu hơn, nên nối nhiều điều kiện thì
// lấy mức nhỏ nhất.
type precision uint8

const (
	// wider: SQL giữ nhiều dòng hơn, Go phải lọc lại.
	wider precision = iota
	// exactUTF8: đúng hẳn trên dòng mà cột chữ được so là UTF-8 đúng; dòng có byte hỏng thì SQL luôn giữ, vì ClickHouse
	// không hứa gì về chúng (LLD 08 mục 3.0).
	exactUTF8
	// exact: SQL giữ đúng những dòng Go giữ.
	exact
)

// condition dịch e thành điều kiện SQL và mức đúng của nó; sql rỗng nghĩa là không đẩy được gì (giữ mọi dòng). Đây là
// bảng duy nhất của những gì kho được lọc hộ (LLD 08 mục 3.8): một phép chỉ vào bảng khi có ca so hai đường xanh, còn
// lại rơi xuống "không đẩy". Trường động (unmapped.*) và lời gọi hàm trong where chưa được đẩy.
//
// AND đẩy những nhánh đẩy được: bỏ một nhánh của AND chỉ làm tập rộng ra. OR chỉ đẩy khi mọi nhánh đẩy được: bỏ một
// nhánh của OR là mất dòng. NOT chỉ đẩy quanh một nhánh đúng hẳn: phủ định của "thừa" là "thiếu". Riêng "!~" có dạng
// của nó, giữ mọi dòng có byte hỏng.
func (t *translator) condition(e query.Expr) (string, precision) {
	switch n := e.(type) {
	case nil:
		return "", exact
	case *query.And:
		level := exact
		var parts []string
		for _, a := range n.Args {
			s, x := t.condition(a)
			level = min(level, x)
			if s != "" {
				parts = append(parts, s)
			}
		}
		if len(parts) == 0 {
			return "", wider
		}
		return "(" + strings.Join(parts, " AND ") + ")", level
	case *query.Or:
		level := exact
		parts := make([]string, 0, len(n.Args))
		for _, a := range n.Args {
			s, x := t.condition(a)
			if s == "" {
				return "", wider
			}
			level = min(level, x)
			parts = append(parts, s)
		}
		return "(" + strings.Join(parts, " OR ") + ")", level
	case *query.Not:
		if re, ok := n.X.(*query.Regex); ok {
			return t.regex(re, true)
		}
		s, x := t.condition(n.X)
		if x != exact || s == "" {
			return "", wider
		}
		return "NOT (" + s + ")", exact
	case *query.Compare:
		return t.compare(n)
	case *query.Has:
		return t.has(n)
	case *query.In:
		return t.in(n)
	case *query.CIDR:
		return t.cidr(n)
	case *query.Substr:
		return t.substr(n)
	case *query.Like:
		return t.like(n)
	case *query.Regex:
		return t.regex(n, false)
	case *query.Text:
		return t.text(n.Phrase)
	case *query.IOC:
		return t.ioc(n)
	}
	return "", wider // phép so chưa được đẩy; không đẩy gì là câu trả lời an toàn
}

// column trả cột của trường f khi nó thuộc loại kind; trường động và loại khác thì ok = false.
func column(f query.Field, kind query.Kind) (string, bool) {
	if f >= query.FieldExtra || f.Kind() != kind {
		return "", false
	}
	return columns[f], true
}

// has dịch "f=*". Số mà 0 không phải "thiếu" thì sự kiện nào cũng có.
func (t *translator) has(n *query.Has) (string, precision) {
	if n.Field >= query.FieldExtra {
		if expr, ok := t.slots[n.Field]; ok {
			return expr + " != ''", exact
		}
		return "", wider
	}
	col := columns[n.Field]
	switch n.Field.Kind() {
	case query.KindString:
		return col + " != ''", exact
	case query.KindIP:
		return col + " != toIPv6('::')", exact
	case query.KindNumber:
		if n.Field.ZeroIsMissing() {
			return col + " != 0", exact
		}
	case query.KindEventID:
	}
	return "1", exact
}

// in dịch "f IN (…)" đúng như nhiều phép "=" nối bằng OR, là nghĩa của nó.
func (t *translator) in(n *query.In) (string, precision) {
	level := exact
	parts := make([]string, 0, len(n.Values))
	for _, v := range n.Values {
		s, x := t.compare(&query.Compare{Field: n.Field, Op: query.OpEq, Value: v})
		if s == "" {
			return "", wider
		}
		level = min(level, x)
		parts = append(parts, s)
	}
	return "(" + strings.Join(parts, " OR ") + ")", level
}

// cidr dịch dải địa chỉ thành khoảng trên 16 byte của cột. Kho ghi IPv4 ở dạng bọc ::ffff:a.b.c.d, nên một dải IPv6
// rộng (như ::/0) phải trừ vùng bọc đó ra: với query địa chỉ IPv4 không nằm trong dải IPv6 nào. "::" là thiếu.
func (t *translator) cidr(n *query.CIDR) (string, precision) {
	col, ok := column(n.Field, query.KindIP)
	if !ok {
		return "", wider
	}
	low := n.Prefix.Masked().Addr()
	bytes := low.As16()
	bits := n.Prefix.Bits()
	if low.Is4() {
		bits += 96
	}
	for i := bits; i < 128; i++ {
		bytes[i/8] |= 0x80 >> (i % 8)
	}
	from, to := netip.AddrFrom16(low.As16()), netip.AddrFrom16(bytes)
	sql := col + " BETWEEN toIPv6(" + t.str(from.String()) + ") AND toIPv6(" + t.str(to.String()) + ")" +
		" AND " + col + " != toIPv6('::')"
	if !low.Is4() {
		sql += " AND NOT (" + col + " BETWEEN toIPv6('::ffff:0.0.0.0') AND toIPv6('::ffff:255.255.255.255'))"
	}
	return "(" + sql + ")", exact
}

// substr dịch CONTAINS, STARTSWITH, ENDSWITH trên cột chữ. lower() của ClickHouse chỉ gập A–Z, từng byte, nên đúng hẳn
// cả với byte hỏng.
func (t *translator) substr(n *query.Substr) (string, precision) {
	col, ok := column(n.Field, query.KindString)
	if !ok {
		col, ok = t.slots[n.Field]
	}
	if !ok {
		return "", wider
	}
	want := "lower(" + t.str(n.Text) + ")"
	var sql string
	switch n.Op {
	case query.OpContains:
		sql = "position(lower(" + col + "), " + want + ") > 0"
	case query.OpStartsWith:
		sql = "startsWith(lower(" + col + "), " + want + ")"
	case query.OpEndsWith:
		sql = "endsWith(lower(" + col + "), " + want + ")"
	default:
		return "", wider
	}
	return "(" + col + " != '' AND " + sql + ")", exact
}

// likeEscape đổi mẫu đại diện của câu thành mẫu LIKE: "*" là "%", "?" là "_", còn "%", "_" và "\" của người viết là chữ
// thường.
var likeEscape = strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`, "*", "%", "?", "_")

// like dịch ký tự đại diện trên cột chữ. "_" của ClickHouse khớp một code point, nhưng không khớp byte hỏng như bộ tính
// Go, nên dòng có byte hỏng được giữ lại cho Go xét.
func (t *translator) like(n *query.Like) (string, precision) {
	col, ok := column(n.Field, query.KindString)
	if !ok {
		return "", wider
	}
	t.utf8 = append(t.utf8, n.Field)
	sql := "lower(" + col + ") LIKE lower(" + t.str(likeEscape.Replace(n.Pattern)) + ")"
	return "(" + col + " != '' AND (" + sql + " OR NOT isValidUTF8(" + col + ")))", exactUTF8
}

// regex dịch "=~" (negated: "!~") trên cột chữ, dùng đúng mẫu Folded mà bộ tính Go khớp trên chuỗi đã hạ A–Z.
// ClickHouse mặc định cho "." khớp cả xuống dòng, Go thì không: Folded đã tự viết "(?-s:.)" (Regexp.String của Go), tiền
// tố "(?-s)" giữ điều đó kể cả khi sau này mẫu được dựng cách khác. Nhánh "[^\x00-\x{10FFFF}]" không khớp gì mà tắt bộ
// tối ưu của ClickHouse, thứ trả thiếu với vài mẫu (LLD 08 mục 3.0). "\B" hai bên hiểu khác nhau nên không đẩy.
func (t *translator) regex(n *query.Regex, negated bool) (string, precision) {
	col, ok := column(n.Field, query.KindString)
	if !ok || noWordBoundary(n.Folded) {
		return "", wider
	}
	t.utf8 = append(t.utf8, n.Field)
	match := "match(lower(" + col + "), " + t.str(`(?-s)(?:`+n.Folded+`)|[^\x00-\x{10FFFF}]`) + ")"
	if negated {
		return "(" + col + " = '' OR NOT " + match + " OR NOT isValidUTF8(" + col + "))", exactUTF8
	}
	return "(" + col + " != '' AND (" + match + " OR NOT isValidUTF8(" + col + ")))", exactUTF8
}

// noWordBoundary báo mẫu có "\B". Mẫu đến từ query đã biên dịch được, nên phân tích lại không lỗi; lỗi thì cũng coi như
// có, để không đẩy.
func noWordBoundary(pattern string) bool {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return true
	}
	var has func(*syntax.Regexp) bool
	has = func(r *syntax.Regexp) bool {
		return r.Op == syntax.OpNoWordBoundary || slices.ContainsFunc(r.Sub, has)
	}
	return has(re)
}

// text dịch phép tìm trong log gốc. Một từ là hasToken, đúng hẳn và dùng được chỉ mục chữ idx_raw. Cụm có dấu tách thì
// đòi từng từ (để chỉ mục loại bớt) và cả cụm là chuỗi con; ranh giới từ ở hai đầu do Go xét, nên rộng hơn.
func (t *translator) text(phrase string) (string, precision) {
	col := columns[query.FieldRawData]
	token := func(w string) string { return "hasToken(lower(" + col + "), lower(" + t.str(w) + "))" }
	words := query.Words(phrase)
	if len(words) == 1 && words[0] == phrase {
		return token(phrase), exact
	}
	parts := make([]string, 0, len(words)+1)
	for _, w := range words {
		parts = append(parts, token(w))
	}
	parts = append(parts, "position(lower("+col+"), lower("+t.str(phrase)+")) > 0")
	return "(" + strings.Join(parts, " AND ") + ")", wider
}

// ioc dịch "ioc=v": địa chỉ thì hai cột IP; còn lại là tên miền của câu DNS hay một từ trong log gốc.
func (t *translator) ioc(n *query.IOC) (string, precision) {
	if n.IsIP() {
		return "(src_ip = toIPv6(" + t.str(n.Value) + ") OR dst_ip = toIPv6(" + t.str(n.Value) + "))", exact
	}
	dns := "lower(" + columns[query.FieldDNSQuery] + ") = lower(" + t.str(n.Value) + ")"
	raw, level := t.text(n.Value)
	return "(" + dns + " OR " + raw + ")", level
}

// compare dịch một phép so. "!=" là NOT của "=", đúng như bộ tính Go định nghĩa. Trả ("", wider) cho
// những phép mà ClickHouse không tính giống Go được: so chữ với hằng là số ("007" phải khớp "7") và
// so thứ tự trên trường chữ.
func (t *translator) compare(c *query.Compare) (string, precision) {
	if c.Field >= query.FieldExtra {
		return t.compareSlot(c)
	}
	col := columns[c.Field]
	equality := c.Op == query.OpEq || c.Op == query.OpNe
	var sql string
	switch c.Field.Kind() {
	case query.KindString:
		if !equality || c.Value.IsNumber {
			return "", wider
		}
		// lower() của ClickHouse chỉ gập A–Z, đúng như equalFoldASCII của query.
		sql = "lower(" + col + ") = lower(" + t.str(c.Value.Text) + ")"
	case query.KindNumber:
		if c.Value.Text == "" {
			sql = col + " = 0" // chỉ cổng và original_size so được với "": 0 là thiếu
			break
		}
		op := c.Op.String()
		if c.Op == query.OpNe {
			op = "="
		}
		sql = col + " " + op + " " + t.num(c.Value.Number)
		// Cột UInt64 duy nhất chứa được số quá 15 chữ số. query không coi số dài thế là số (float64
		// không giữ đúng), nên nó không "lớn hơn" gì cả; thiếu chặn này thì hai đường lệch nhau.
		if c.Field == query.FieldTypeUID && (c.Op == query.OpGt || c.Op == query.OpGe) {
			sql = "(" + col + " < 1000000000000000 AND " + sql + ")"
		}
		if c.Field.ZeroIsMissing() {
			sql = "(" + col + " != 0 AND " + sql + ")"
		}
	case query.KindIP:
		if c.Value.Text == "" {
			sql = col + " = toIPv6('::')" // kho ghi địa chỉ thiếu thành "::"
		} else {
			sql = col + " = toIPv6(" + t.str(c.Value.Text) + ")"
		}
	case query.KindEventID:
		sql = col + " = unhex(" + t.str(c.Value.Text) + ")"
	default:
		return "", wider
	}
	if c.Op == query.OpNe {
		sql = "NOT (" + sql + ")"
	}
	return sql, exact
}

// compareSlot dịch "=" và "!=" trên một cột tra với hằng chữ. Ô thiếu là "", nên 'cột = ""' đúng khi không khớp, như Go.
// Hằng là số thì Go so theo giá trị ("007" bằng "7") và phép so thứ tự cần số ở cả hai vế: hai thứ đó để Go, trừ cột kho
// biết là số (numbers). Trường động khác (unmapped, eval) không có biểu thức nên cũng không đẩy.
func (t *translator) compareSlot(c *query.Compare) (string, precision) {
	if number, ok := t.numbers[c.Field]; ok && c.Value.IsNumber {
		// Thiếu (NULL) thì "=" và phép so thứ tự sai, "!=" đúng, như Go so một ô trống với một số.
		op := c.Op.String()
		if c.Op == query.OpNe {
			op = "="
		}
		sql := "ifNull(" + number + " " + op + " " + t.num(c.Value.Number) + ", 0)"
		if c.Op == query.OpNe {
			sql = "NOT " + sql
		}
		return sql, exact
	}
	expr, ok := t.slots[c.Field]
	if !ok || c.Value.IsNumber || (c.Op != query.OpEq && c.Op != query.OpNe) {
		return "", wider
	}
	sql := "lower(" + expr + ") = lower(" + t.str(c.Value.Text) + ")"
	if c.Op == query.OpNe {
		sql = "NOT (" + sql + ")"
	}
	return sql, exact
}
