// Package storage là phần đọc của kho sự kiện: dịch điều kiện của một câu sang ClickHouse, quét, và
// giao phép gom (LLD 04 mục 3.2). Nó import query và cài các interface của query; nghĩa của câu chỉ
// định nghĩa ở query. Luật của gói: SQL được lọc RỘNG hơn câu, không bao giờ hẹp hơn, và phải biết
// rõ khi nào hai bên đúng bằng nhau (INV-08).
package storage

import (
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
	query.FieldUserName:       "user_name",
	query.FieldDeviceHostname: "device_hostname",
	query.FieldProcessName:    "process_name",
	query.FieldProcessCmdLine: "process_cmd_line",
	query.FieldSourceID:       "source_id",
	query.FieldParser:         "parser",
	query.FieldParseError:     "parse_error",
	query.FieldRawData:        "raw_data",
	query.FieldEventID:        "event_id",
	query.FieldDNSQuery:       "dns_query",
	query.FieldUnmapped:       "unmapped_json",
}

// translator dựng điều kiện WHERE của một câu cùng tham số của nó. Dùng một lần cho một câu SQL:
// tên tham số đánh số p0, p1, … theo thứ tự tạo.
type translator struct {
	params chquery.Params
	n      int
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

// sources dịch tập nguồn được đọc thành điều kiện trên source_id, đúng hẳn; "" khi không giới hạn gì. IN và NOT IN so
// từng byte, như query.Sources.Allows. Tập rỗng thành IN [] và không dòng nào khớp.
func (t *translator) sources(s query.Sources) string {
	ids, only := s.Only()
	op := "source_id IN "
	if !only {
		if ids, op = s.Except(), "source_id NOT IN "; len(ids) == 0 {
			return ""
		}
	}
	name := "p" + strconv.Itoa(t.n)
	t.n++
	t.params.Strings(name, ids)
	return op + "{" + name + ":Array(String)}"
}

// condition dịch e thành điều kiện SQL. exact = true: SQL giữ đúng những dòng e giữ. exact = false:
// SQL giữ nhiều hơn, Go phải lọc lại; sql rỗng nghĩa là không đẩy được gì (giữ mọi dòng).
//
// Chỉ *Compare trên cột của kho được dịch. Các phép so của query/compare.go và trường động chưa có
// trong danh sách được đẩy: một phép chỉ vào danh sách khi có ca so hai đường xanh (ticket 22).
//
// AND đẩy những nhánh đẩy được: bỏ một nhánh của AND chỉ làm tập rộng ra. OR chỉ đẩy khi mọi nhánh
// đẩy được: bỏ một nhánh của OR là mất dòng. NOT chỉ đẩy quanh một nhánh đúng hẳn: phủ định của
// "thừa" là "thiếu".
func (t *translator) condition(e query.Expr) (sql string, exact bool) {
	switch n := e.(type) {
	case nil:
		return "", true
	case *query.And:
		exact = true
		var parts []string
		for _, a := range n.Args {
			s, x := t.condition(a)
			exact = exact && x
			if s != "" {
				parts = append(parts, s)
			}
		}
		if len(parts) == 0 {
			return "", false
		}
		return "(" + strings.Join(parts, " AND ") + ")", exact
	case *query.Or:
		exact = true
		parts := make([]string, 0, len(n.Args))
		for _, a := range n.Args {
			s, x := t.condition(a)
			if s == "" {
				return "", false
			}
			exact = exact && x
			parts = append(parts, s)
		}
		return "(" + strings.Join(parts, " OR ") + ")", exact
	case *query.Not:
		s, x := t.condition(n.X)
		if !x || s == "" {
			return "", false
		}
		return "NOT (" + s + ")", true
	case *query.Compare:
		return t.compare(n)
	}
	return "", false // phép so chưa được đẩy; không đẩy gì là câu trả lời an toàn
}

// compare dịch một phép so. "!=" là NOT của "=", đúng như bộ tính Go định nghĩa. Trả ("", false) cho
// những phép mà ClickHouse không tính giống Go được: so chữ với hằng là số ("007" phải khớp "7") và
// so thứ tự trên trường chữ.
func (t *translator) compare(c *query.Compare) (string, bool) {
	if c.Field >= query.FieldExtra {
		return "", false // trường động không có cột
	}
	col := columns[c.Field]
	equality := c.Op == query.OpEq || c.Op == query.OpNe
	var sql string
	switch c.Field.Kind() {
	case query.KindString:
		if !equality || c.Value.IsNumber {
			return "", false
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
		return "", false
	}
	if c.Op == query.OpNe {
		sql = "NOT (" + sql + ")"
	}
	return sql, true
}
