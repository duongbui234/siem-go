package query_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/query"
)

// compile biên dịch src và dừng bài test nếu câu bị từ chối. Dùng cho các ca đòi câu đúng.
func compile(t *testing.T, src string) *query.Plan {
	t.Helper()
	p, err := query.Compile(src)
	if err != nil {
		t.Fatalf("Compile(%q) = %v, muốn biên dịch được", src, err)
	}
	return p
}

// syntaxError biên dịch src, đòi nó bị từ chối bằng *query.SyntaxError và trả lỗi đó. Mọi câu sai
// phải ra đúng kiểu này, vì siemctl dựa vào Pos để vẽ dấu ^.
func syntaxError(t *testing.T, src string) *query.SyntaxError {
	t.Helper()
	p, err := query.Compile(src)
	if err == nil {
		t.Fatalf("Compile(%q) = %q, muốn lỗi", src, p.String())
	}
	var se *query.SyntaxError
	if !errors.As(err, &se) {
		t.Fatalf("Compile(%q) = %T %v, muốn *query.SyntaxError", src, err, err)
	}
	return se
}

// Câu đúng được in lại ở dạng chuẩn. Dạng chuẩn là thứ nói rõ cây đã dựng: ngoặc nào còn thì đúng
// là chỗ cây có nút lồng.
func TestCompile(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, src, want string }{
		{"mọi sự kiện", "*", "*"},
		{"một phép so", "class_uid=3002", "class_uid=3002"},
		{"khoảng trắng và xuống dòng", "  class_uid = 3002\n\tstatus_id=2\r\n", "class_uid=3002 status_id=2"},
		{"AND ngầm và AND viết rõ", "class_uid=3002 status_id=2 AND user.name!=admin", "class_uid=3002 status_id=2 user.name!=admin"},
		{"OR buộc chặt hơn AND ngầm", "class_uid=3002 status_id=2 OR status_id=1", "class_uid=3002 (status_id=2 OR status_id=1)"},
		{"ngoặc đổi độ ưu tiên", "(class_uid=3002 status_id=2) OR user.name=root", "(class_uid=3002 status_id=2) OR user.name=root"},
		{"ngoặc thừa bị bỏ", "((class_uid=3002)) (status_id=2 (severity_id=1))", "class_uid=3002 status_id=2 severity_id=1"},
		{"AND cạnh OR khi mỗi cái ở một mức ngoặc", "class_uid=3002 AND (status_id=2 OR status_id=1)", "class_uid=3002 (status_id=2 OR status_id=1)"},
		{"AND cạnh AND ngầm không có OR", "class_uid=3002 AND status_id=2 severity_id=1", "class_uid=3002 status_id=2 severity_id=1"},
		{"NOT gắn vào toán hạng kế", "not class_uid=1 or class_uid=2", "NOT class_uid=1 OR class_uid=2"},
		{"NOT trước ngoặc", "NOT (user.name=root OR user.name=admin)", "NOT (user.name=root OR user.name=admin)"},
		{"NOT NOT", "NOT NOT class_uid=1", "NOT NOT class_uid=1"},
		{"chữ trần Unicode và IPv6", "user.name=đặng src_endpoint.ip=2001:db8::1", "user.name=đặng src_endpoint.ip=2001:db8::1"},
		{"IPv6 viết gọn mở đầu bằng hai chấm", "src_endpoint.ip=::1", "src_endpoint.ip=::1"},
		{"IPv4-mapped được gỡ", "src_endpoint.ip=::ffff:45.9.1.2", "src_endpoint.ip=45.9.1.2"},
		{"chuỗi có hai dãy thoát", `user.name="a \"b\" \\c"`, `user.name="a \"b\" \\c"`},
		{"chuỗi trông như chữ trần thì in không ngoặc", `user.name="root"`, "user.name=root"},
		{"dấu sao trong ngoặc kép là chữ", `user.name="web*"`, `user.name="web*"`},
		{"chuỗi rỗng", `user.name=""`, `user.name=""`},
		{"từ khoá đứng ở chỗ giá trị là chữ", "user.name=or", "user.name=or"},
		{"số âm", "severity_id>-1", "severity_id>-1"},
		{"số thập phân", "severity_id<=1.5", "severity_id<=1.5"},
		{"event_id viết hoa được hạ chữ", "event_id=ABCDEF0123456789ABCDEF0123456789", "event_id=abcdef0123456789abcdef0123456789"},
		{"where trước stats thành bộ lọc", "class_uid=3002 | where status_id=2", "class_uid=3002 status_id=2"},
		{"where sau bộ lọc *", "* | where status_id=2", "status_id=2"},
		{
			"stats đủ phần",
			"class_uid=3002 | stats count() as lan by src_endpoint.ip | where lan >= 10",
			"class_uid=3002 | stats count() as lan by src_endpoint.ip | where lan>=10",
		},
		{
			"stats không ngoặc, không as, từ khoá viết hoa",
			"* | STATS COUNT BY user.name, src_endpoint.ip",
			"* | stats count() as count by user.name, src_endpoint.ip",
		},
		{"stats không by", "* | stats count()", "* | stats count() as count"},
		{
			"nhiều where sau stats gộp lại",
			"* | stats count by user.name | where count>1 | where user.name!=root",
			"* | stats count() as count by user.name | where count>1 user.name!=root",
		},
		{
			"cột đếm trùng tên một trường ngoài by",
			"* | stats count() as raw_data | where raw_data>1",
			"* | stats count() as raw_data | where raw_data>1",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := compile(t, tc.src).String(); got != tc.want {
				t.Errorf("Compile(%q).String() = %q, muốn %q", tc.src, got, tc.want)
			}
		})
	}
}

// Câu sai: đúng vị trí byte, đúng câu lỗi, và gợi ý cách viết đúng khi có.
func TestCompile_Errors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, src string
		pos       int
		msg, hint string // đoạn phải có trong SyntaxError
	}{
		{"câu rỗng", "", 0, "empty query", "*"},
		{"chỉ khoảng trắng", "  ", 2, "empty query", "*"},
		{"dấu sao đứng cạnh phép so", "* class_uid=1", 2, "expected | or end of query", ""},
		{"viết dấu hai chấm thay dấu bằng", "user.name:root", 0, "looks like a field", "user.name=root"},
		{"time không phải trường lọc", "time>0", 0, "time is not a filter field", "earliest="},
		{"hai dấu bằng", "user.name==root", 10, "unexpected =", "use ="},
		{"chấm than đứng một mình", "!user.name=1", 0, "unexpected !", "NOT"},
		{"thiếu ngoặc đóng", "(class_uid=1", 12, "expected )", ""},
		{"thừa ngoặc đóng", "class_uid=1)", 11, "expected | or end of query", ""},
		{"thiếu giá trị", "class_uid=", 10, "expected a value", ""},
		{"thiếu trường", "=1", 0, "expected a condition", ""},
		{"NOT không có gì theo sau", "NOT", 3, "expected a condition", ""},
		{"ống không có lệnh", "class_uid=1 |", 13, "expected a command", ""},
		{"lệnh lạ", "* | order user.name", 4, "unknown command \"order\"", "use sort"},
		{"dãy thoát lạ", `user.name="a\n"`, 12, `only \" and \\ can be escaped`, ""},
		{"chuỗi không đóng", `user.name="abc`, 10, "unterminated string", ""},
		{"ký tự lạ", "user.name={x}", 10, "unexpected character", ""},
		{"chữ trần mở đầu bằng gạch dưới", "user.name=_x", 10, "quote it", ""},
		{"IP chưa đặt phải viết bằng chuỗi rỗng", "src_endpoint.ip=::", 16, "never matches", `""`},
		{"IP có zone", `src_endpoint.ip="fe80::1%eth0"`, 16, "is not an IP address", ""},
		{"trường số 16 chữ số", "class_uid=1234567890123456", 10, "is a number field", ""},
		{"trường luôn có so với rỗng", `class_uid=""`, 10, "never missing", ""},
		{"so thứ tự chữ", "user.name>abc", 10, "never true", ""},
		{"so thứ tự event_id", "event_id>1", 8, "cannot be ordered", ""},
		{"hai lệnh gom", "* | stats count | stats count", 18, "only one of stats", ""},
		{"stats hàm lạ", "* | stats median(severity_id)", 10, `unknown stats function "median"`, "p50"},
		{"tên cột đếm có dấu chấm", "* | stats count as user.name", 19, "not a valid column name", ""},
		{"OR đứng đầu câu", "or class_uid=1", 0, "expected a condition", ""},
		{"AND hai lần", "class_uid=1 AND AND status_id=1", 16, "expected a condition", ""},
		{"tên cột đếm là từ khoá", "* | stats count as by", 19, "not a valid column name", ""},
		{"cột đếm trùng trường by", "* | stats count as parser by parser", 19, "clashes", ""},
		{"cột đếm mặc định trùng trường by", "* | stats count by count", 19, "unknown field", ""},
		{"by trùng nhau", "* | stats count by user.name, user.name", 30, "listed twice", ""},
		{"by trường lạ", "* | stats count by user.nmae", 19, "unknown field", "user.name"},
		{"sau stats chỉ thấy by và cột đếm", "* | stats count by user.name | where raw_data=1", 37, "not available after stats", "user.name"},
		{"cột đếm so với chữ", "* | stats count | where count=abc", 30, "is a number field", ""},
		{"cột đếm so với rỗng", "* | stats count | where count=\"\"", 30, "never missing", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			se := syntaxError(t, tc.src)
			if se.Pos != tc.pos {
				t.Errorf("Compile(%q): Pos = %d, muốn %d (%v)", tc.src, se.Pos, tc.pos, se)
			}
			if !strings.Contains(se.Msg, tc.msg) {
				t.Errorf("Compile(%q): Msg = %q, muốn chứa %q", tc.src, se.Msg, tc.msg)
			}
			if !strings.Contains(se.Hint, tc.hint) {
				t.Errorf("Compile(%q): Hint = %q, muốn chứa %q", tc.src, se.Hint, tc.hint)
			}
		})
	}
}

// Câu có chữ AND cạnh OR: lỗi chỉ vào OR, và hai cách viết gợi ý đều chạy được, ra hai nghĩa
// khác nhau (ADR-0039). level là đoạn cùng một mức ngoặc mà lỗi nói tới: thay nó bằng từng cách
// viết thì phải được một câu đúng.
func TestCompile_AndNextToOr_INV08(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ src, level string }{
		{"class_uid=3002 AND status_id=2 OR status_id=1", "class_uid=3002 AND status_id=2 OR status_id=1"},
		{"class_uid=3002 OR status_id=2 AND status_id=1", "class_uid=3002 OR status_id=2 AND status_id=1"},
		{"severity_id=1 (class_uid=3002 AND status_id=2 OR status_id=1)", "class_uid=3002 AND status_id=2 OR status_id=1"},
		{"class_uid=3002 status_id=2 OR status_id=1 and user.name=root", "class_uid=3002 status_id=2 OR status_id=1 and user.name=root"},
		{"* | stats count by user.name | where count>1 AND count<9 OR count=0", "count>1 AND count<9 OR count=0"},
	} {
		t.Run(tc.src, func(t *testing.T) {
			t.Parallel()
			se := syntaxError(t, tc.src)
			if !strings.Contains(se.Msg, "add parentheses") {
				t.Fatalf("Msg = %q, muốn đòi thêm ngoặc", se.Msg)
			}
			if got := strings.ToUpper(tc.src[se.Pos : se.Pos+2]); got != "OR" {
				t.Errorf("Pos = %d chỉ vào %q, muốn chỉ vào OR", se.Pos, got)
			}
			ways := strings.Split(strings.TrimPrefix(se.Hint, "write "), "   or   ")
			if len(ways) != 2 {
				t.Fatalf("Hint = %q, muốn hai cách viết", se.Hint)
			}
			trees := make([]string, len(ways))
			for i, way := range ways {
				trees[i] = compile(t, strings.Replace(tc.src, tc.level, way, 1)).String()
			}
			if cmp.Equal(trees[0], trees[1]) {
				t.Errorf("hai cách viết ra cùng một cây %q, muốn hai nghĩa khác nhau", trees[0])
			}
		})
	}
}

// Mọi dòng "lỗi biên dịch" của bảng ngữ nghĩa ở LLD 04 mục 3.1 là một ca ở đây, viết nguyên văn câu
// trong bảng. a, b, c của bảng thay bằng trường thật. Mỗi ca là một câu mà nếu chạy sẽ cho kết quả
// người viết không ngờ, nên phải dừng ở biên dịch (INV-08).
func TestSemantics_INV08(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ src, msg, hint string }{
		{"class_uid=abc", "is a number field", ""},
		{"src_endpoint.ip=45.9.1", "is not an IP address", ""},
		{"src_endpoint.ip<10.0.0.0", "cannot be ordered", ""},
		{"user.name>abc", "never true", ""},
		{"event_id=abc", "is not an event id", ""},
		{"src_endpoint.pot=22", "unknown field", "src_endpoint.port"},
		{"severity_id=1 AND status_id=2 OR class_uid=3", "add parentheses", "(severity_id=1 AND status_id=2) OR class_uid=3"},
	} {
		t.Run(tc.src, func(t *testing.T) {
			t.Parallel()
			se := syntaxError(t, tc.src)
			if !strings.Contains(se.Msg, tc.msg) || !strings.Contains(se.Hint, tc.hint) {
				t.Errorf("Compile(%q) = %v, muốn Msg chứa %q và Hint chứa %q", tc.src, se, tc.msg, tc.hint)
			}
		})
	}
	// Các dòng đúng/sai của bảng: một sự kiện mang giá trị ở cột giữa ("" là không có trường), câu có
	// khớp nó hay không.
	for _, tc := range []struct {
		src   string
		field query.Field
		value string
		match bool
	}{
		{"user.name=ROOT", query.FieldUserName, "root", true},
		{`user.name="đặng"`, query.FieldUserName, "Đặng", false},
		{"user.name=7", query.FieldUserName, "007", true},
		{"user.name=1234567890123456", query.FieldUserName, "1234567890123457", false},
		{`user.name=""`, query.FieldUserName, "", true},
		{"user.name!=root", query.FieldUserName, "", true},
		{"src_endpoint.port<1024", query.FieldSrcPort, "", false},
		{"src_endpoint.port=0", query.FieldSrcPort, "", false},
		{"src_endpoint.ip=::ffff:45.9.1.2", query.FieldSrcIP, "45.9.1.2", true},
		{`user.name="web*"`, query.FieldUserName, "web*", true},
		// Ngoài bảng: những chỗ dễ hỏng của cùng các quy tắc đó.
		{`src_endpoint.port=""`, query.FieldSrcPort, "", true},
		{`src_endpoint.ip=""`, query.FieldSrcIP, "", true},
		{"event_id=000000000000000000000000000000AB", query.FieldEventID, "000000000000000000000000000000ab", true},
		{"user.name>=10", query.FieldUserName, "9", false},
		{"user.name>=10", query.FieldUserName, "10.5", true},
		{"user.name>=10", query.FieldUserName, "abc", false},
		{"user.name<10", query.FieldUserName, "-1", true},
		{"class_uid=3002", query.FieldClassUID, "3002", true},
		{"NOT class_uid=3002", query.FieldClassUID, "3002", false},
		{"class_uid=1 OR class_uid=3002", query.FieldClassUID, "3002", true},
	} {
		t.Run(tc.src+"/"+tc.value, func(t *testing.T) {
			t.Parallel()
			row := ev(1, 0, nil)
			row.Values[tc.field] = tc.value
			got := len(table(t, tc.src, []query.Row{row}).Rows) == 1
			if got != tc.match {
				t.Errorf("%q với %s=%q: khớp = %v, muốn %v", tc.src, tc.field, tc.value, got, tc.match)
			}
		})
	}
	// Nửa còn lại của dòng ADR-0039: không có chữ AND thì câu chạy, và OR buộc chặt hơn.
	if got, want := compile(t, "severity_id=1 status_id=2 OR class_uid=3").String(), "severity_id=1 (status_id=2 OR class_uid=3)"; got != want {
		t.Errorf("String() = %q, muốn %q", got, want)
	}
}

// Mọi trường trong Fields() đều có tên, kiểu, và viết được trong một câu rồi in lại đúng tên đó. Go
// không bắt khai đủ phần tử của một mảng bảng, nên thiếu một dòng chỉ test này thấy.
func TestFields_EveryFieldUsable(t *testing.T) {
	t.Parallel()
	values := map[query.Kind]string{
		query.KindNumber:  "1",
		query.KindIP:      "10.0.0.1",
		query.KindString:  "a",
		query.KindEventID: strings.Repeat("a", 32),
	}
	for _, f := range query.Fields() {
		v, ok := values[f.Kind()]
		if !ok {
			t.Errorf("trường số %d (%s): kiểu %d lạ", f, f, f.Kind())
			continue
		}
		src := f.String() + "=" + v
		if got := compile(t, src).String(); got != src {
			t.Errorf("Compile(%q).String() = %q", src, got)
		}
	}
}

// TestPlan_ReadsGeo: kế hoạch nói đúng câu có đọc dữ liệu GeoIP hay không, ở điều kiện, sau dấu | hay ở lệnh sau stats.
// Trang kết quả dựa vào đó để ghi công DB-IP.
func TestPlan_ReadsGeo(t *testing.T) {
	t.Parallel()
	for src, want := range map[string]bool{
		"src_endpoint.location.country=VN":                               true,
		"dst_endpoint.location.city=London":                              true,
		"src_endpoint.autonomous_system.number>0":                        true,
		"* | top dst_endpoint.autonomous_system.name":                    true,
		"* | stats count() by src_endpoint.location.country":             true,
		"* | where src_endpoint.location.city=\"Hanoi\"":                 true,
		"* | table user.name, src_endpoint.location.country":             true,
		"* | stats dc(src_endpoint.location.country)":                    true,
		"* | timechart span=1h count() by dst_endpoint.location.country": true,
		"* | eval c=src_endpoint.location.country | table c":             true,
		"user.name=root":                                 false,
		"* | top src_endpoint.ip":                        false,
		"* | stats count() by user.name | where count>1": false,
	} {
		if got := compile(t, src).ReadsGeo(); got != want {
			t.Errorf("ReadsGeo(%q) = %v, muốn %v", src, got, want)
		}
	}
}
