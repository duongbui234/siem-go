package query_test

import (
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	_ "time/tzdata" // America/New_York cho ca đổi giờ mùa hè, kể cả trên máy không có bảng múi giờ
	"unsafe"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/query"
)

// sample là một sự kiện đủ trường cho các bảng ca của hàm: Time là t0, thứ Sáu 25/12/2026 09:00 UTC.
func sample() query.Row {
	return ev(1, 0, values{
		query.FieldClassUID: "3002", query.FieldUserName: "root", query.FieldSrcIP: "45.9.1.2", query.FieldSrcPort: "22",
		query.FieldProcessCmdLine: "powershell -ENC  aGVsbG8=", query.FieldRawData: "Failed password for root port 22",
		query.FieldUnmapped: `{"n":"41","host":"a.b.example.co.uk","x":"json"}`,
	})
}

// evalAll chạy "eval out=expr" trên một sự kiện và trả cột out cùng các cờ của bảng.
func evalAll(t *testing.T, expr string, row query.Row, at func(*query.Plan) *query.Plan) (string, []string) {
	t.Helper()
	plan := compile(t, "* | eval out="+expr)
	if at != nil {
		plan = at(plan)
	}
	got, err := query.Run(t.Context(), query.Store{Scanner: &memStore{rows: []query.Row{row}}}, plan, hour, query.AllSources(), query.DefaultLimits())
	if err != nil {
		t.Fatalf("Run(%q): %v", expr, err)
	}
	if len(got.Rows) != 1 || got.Columns[len(got.Columns)-1] != "out" {
		t.Fatalf("Run(%q) = %v %v, muốn một dòng có cột out", expr, got.Columns, got.Rows)
	}
	return got.Rows[0][len(got.Rows[0])-1], got.Flags
}

// exprCase là một biểu thức và giá trị nó ra trên sample().
type exprCase struct{ expr, want string }

// checkExprs chạy mỗi biểu thức thành một bài con.
func checkExprs(t *testing.T, cases []exprCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.expr, func(t *testing.T) {
			t.Parallel()
			if got, _ := evalAll(t, tc.expr, sample(), nil); got != tc.want {
				t.Errorf("%s = %q, muốn %q", tc.expr, got, tc.want)
			}
		})
	}
}

// Phép tính, so sánh và nối điều kiện: thiếu lan ra, chia cho 0 là thiếu, số in không dạng mũ.
func TestEval_Operators(t *testing.T) {
	t.Parallel()
	checkExprs(t, []exprCase{
		{"0.1 + 0.2", "0.3"},
		{"1 + 2 * 3", "7"},
		{"(1 + 2) * 3", "9"},
		{"10 - 2 - 3", "5"},
		{"10 - (2 - 3)", "11"},
		{"7 / 2", "3.5"},
		{"7 / 0", ""},
		{"7 % 3", "1"},
		{"-7 % 3", "-1"},
		{"7 % 0", ""},
		{"-src_endpoint.port", "-22"},
		{"-user.name", ""},
		{"user.name + 1", ""},
		{"dst_endpoint.ip + 1", ""},
		{`"5" + 1`, "6"},
		{"- 0", "-0"},
		{"0 * -1", "0"},
		{"1000000 * 1000000 * 1000000", "1000000000000000000"},
		{"1 / 3", "0.333333333333333"},
		{`user.name = "ROOT"`, "true"},
		{`user.name != "root"`, "false"},
		{`dst_endpoint.ip != "1.1.1.1"`, "true"},
		{"src_endpoint.port = 022", "true"},
		{"src_endpoint.port > 9", "true"},
		{`user.name > 9`, "false"},
		{`class_uid = 3002 AND user.name = "root"`, "true"},
		{`class_uid = 1 OR user.name = "root"`, "true"},
		{`NOT (class_uid = 1)`, "true"},
		{`NOT class_uid = 3002`, "false"},
		{"unmapped.n + 1", "42"},
		{"unmapped.gone", ""},
		{`time`, "2026-12-25T09:00:00.000Z"},
		{`raw_data = "x"`, "false"},
		{"src_endpoint.port >= 22", "true"},
		{"src_endpoint.port <= 21", "false"},
		{"src_endpoint.port < 23", "true"},
		{"-(1 + 1)", "-2"},
		{"NOT NOT class_uid = 3002", "true"},
		{`1 / 0 = ""`, "true"},
	})
}

// Mỗi hàm một bảng ca: đường thường, tham số thiếu, tham số sai kiểu lúc chạy.
func TestEval_Functions(t *testing.T) {
	t.Parallel()
	checkExprs(t, []exprCase{
		{`if(user.name = "root", "a", "b")`, "a"},
		{`if(user.name = "x", "a", "b")`, "b"},
		{`if("yes", 1, 2)`, "2"},
		{`if(dst_endpoint.ip = "1.1.1.1", 1, dst_endpoint.ip)`, ""},
		{`case(class_uid = 1, "a", class_uid = 3002, "b")`, "b"},
		{`case(class_uid = 1, "a")`, ""},
		{`case(class_uid = 1, "a", "mặc định")`, "mặc định"},
		{`coalesce(dst_endpoint.ip, user.name, "x")`, "root"},
		{`coalesce(dst_endpoint.ip, unmapped.gone)`, ""},
		{`isnull(dst_endpoint.ip)`, "true"},
		{`isnull(user.name)`, "false"},
		{`isnull("")`, "true"},
		{`tonumber("0007")`, "7"},
		{`tonumber("-1.50")`, "-1.5"},
		{`tonumber("abc")`, ""},
		{`tonumber("1e3")`, ""},
		{`tonumber(dst_endpoint.ip)`, ""},
		{`tostring(src_endpoint.port)`, "22"},
		{`tostring(dst_endpoint.ip)`, ""},
		{`lower("RÄ Đ")`, "rÄ Đ"},
		{`upper("rä đ")`, "Rä đ"},
		{`lower(dst_endpoint.ip)`, ""},
		{`len("đặng")`, "4"},
		{"len(dst_endpoint.ip)", ""},
		{"len(user.name)", "4"},
		{`substr("abcdef", 1, 3)`, "bcd"},
		{`substr("abcdef", -2)`, "ef"},
		{`substr("abc", -9, 1)`, "a"},
		{`substr("abc", 5)`, ""},
		{`substr("đặng", 1, 2)`, "ặn"},
		{`substr("abc", 1, 99)`, "bc"},
		{`substr("abc", 1, -1)`, ""},
		{`substr("abc", user.name)`, ""},
		{`substr("abc", 1, user.name)`, ""},
		{`substr(dst_endpoint.ip, 0)`, ""},
		{`replace("a.b.c", ".", "-")`, "a-b-c"},
		{`replace("abc", "", "x")`, "abc"},
		{`replace(dst_endpoint.ip, "a", "b")`, ""},
		{`replace("aaa", "a", "")`, ""},
		{`split("a,b,c", ",", 1)`, "b"},
		{`split("a,b,c", ",", -1)`, "c"},
		{`split("a,b,c", ",", 9)`, ""},
		{`split("a,b,c", ",", user.name)`, ""},
		{`split("abc", "", 0)`, ""},
		{`split(dst_endpoint.ip, ",", 0)`, ""},
		{`concat("a", dst_endpoint.ip, "b", 1)`, "ab1"},
		{`concat(dst_endpoint.ip, unmapped.gone)`, ""},
		{`trim("  x y ")`, "x y"},
		{`trim(dst_endpoint.ip)`, ""},
		{`match(process.cmd_line, "-enc\s+")`, "true"},
		{`match(process.cmd_line, "^enc")`, "false"},
		{`match(dst_endpoint.ip, ".*")`, "false"},
		{`regex_extract(raw_data, "PORT (\d+)")`, "22"},
		{`regex_extract(raw_data, "for (\w+) port (\d+)", 2)`, "22"},
		{`regex_extract(raw_data, "failed \w+")`, "Failed password"},
		{`regex_extract(raw_data, "for (\w+)", 0)`, "for root"},
		{`regex_extract(raw_data, "xyz (\d+)")`, ""},
		{`regex_extract(raw_data, "port (x)?")`, ""},
		{`regex_extract(dst_endpoint.ip, "a*")`, ""},
		{`regex_replace("a1B22", "[0-9]+", "#")`, "a#B#"},
		{`regex_replace("Key=V", "(k\w+)=(\w)", "$2=$1")`, "V=Key"},
		{`regex_replace("abc", "z", "y")`, "abc"},
		{`regex_replace(dst_endpoint.ip, "a", "b")`, ""},
		{`cidr_match("45.0.0.0/8", src_endpoint.ip)`, "true"},
		{`cidr_match("10.0.0.0/8", src_endpoint.ip)`, "false"},
		{`cidr_match("10.0.0.0/8", "::ffff:10.1.1.1")`, "true"},
		{`cidr_match("::ffff:10.0.0.0/104", "10.1.1.1")`, "true"},
		{`cidr_match("10.0.0.0/8", user.name)`, "false"},
		{`cidr_match("10.0.0.0/8", dst_endpoint.ip)`, "false"},
		{`is_private_ip("192.168.1.1")`, "true"},
		{`is_private_ip("127.0.0.1")`, "true"},
		{`is_private_ip("fd00::1")`, "true"},
		{`is_private_ip("fe80::1")`, "true"},
		{`is_private_ip("::ffff:10.0.0.1")`, "true"},
		{`is_private_ip(src_endpoint.ip)`, "false"},
		{`is_private_ip(user.name)`, "false"},
		{`is_private_ip(dst_endpoint.ip)`, "false"},
		{`entropy("aaaa")`, "0"},
		{`entropy("ab")`, "1"},
		{`entropy("abcd")`, "2"},
		{`entropy(dst_endpoint.ip)`, ""},
		{`base64_decode("aGVsbG8=")`, "hello"},
		{`base64_decode("aGVsbG8")`, "hello"},
		{`base64_decode("Pj4-Pw")`, ">>>?"},
		{`base64_decode("Pj4+Pw==")`, ">>>?"},
		{`base64_decode("!!!")`, ""},
		{`base64_decode(dst_endpoint.ip)`, ""},
		{`url_decode("a%20b+c%2F")`, "a b+c/"},
		{`url_decode("%zz")`, ""},
		{`url_decode(dst_endpoint.ip)`, ""},
		{`root_domain(unmapped.host)`, "example.co.uk"},
		{`root_domain("WWW.Google.com.")`, "google.com"},
		{`root_domain("10.0.0.1")`, ""},
		{`root_domain("localhost")`, ""},
		{`root_domain(dst_endpoint.ip)`, ""},
		{`date_diff("hour", "2026-12-28T00:00:00Z", "2026-12-28T05:59:00Z")`, "5"},
		{`date_diff("day", "2026-12-28T00:00:00Z", "2026-12-25T00:00:00Z")`, "-3"},
		{`date_diff("second", 0, 90)`, "90"},
		{`date_diff("minute", time, "2026-12-25T09:02:00+00:00")`, "2"},
		{`date_diff("hour", user.name, time)`, ""},
		{`date_diff("hour", time, dst_endpoint.ip)`, ""},
		{"round(2.5)", "3"},
		{"round(-2.5)", "-3"},
		{"round(3.14159, 2)", "3.14"},
		{"round(user.name)", ""},
		{"floor(-1.5)", "-2"},
		{"floor(1.9)", "1"},
		{"floor(dst_endpoint.ip)", ""},
		{"abs(-3)", "3"},
		{"abs(2 - 5)", "3"},
		{"abs(user.name)", ""},
		{"now()", ""},
		{`strftime("không phải giờ", "%H")`, ""},
		{"hour(user.name)", ""},
		{"weekday(dst_endpoint.ip)", ""},
		{"strftime(time, \"%Y-%m-%d %H:%M:%S %j %a %%\")", "2026-12-25 09:00:00 359 Fri %"},
		{"hour(time)", "9"},
		{"weekday(time)", "5"},
		{"hour(0)", "0"},
	})
}

// hour, weekday, strftime theo múi giờ của lần chạy (ADR-0048), cả hai phía của lúc đổi giờ mùa hè; now() là giờ đặt
// câu, luôn viết theo UTC.
func TestEval_ClockAndZone_ADR0048(t *testing.T) {
	t.Parallel()
	newYork, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	at := func(p *query.Plan) *query.Plan { return p.At(now, newYork) }
	for _, tc := range []exprCase{
		// Đồng hồ New York nhảy từ 02:00 lên 03:00 lúc 07:00 UTC ngày 8/3/2026.
		{`hour("2026-03-08T06:30:00Z")`, "1"},
		{`hour("2026-03-08T07:30:00Z")`, "3"},
		{`strftime("2026-03-08T07:30:00Z", "%H:%M")`, "03:30"},
		{`weekday("2026-03-08T04:59:00Z")`, "6"}, // còn là thứ Bảy ở New York
		{`weekday("2026-03-08T05:00:00Z")`, "7"}, // sang Chủ nhật
		{`hour(time)`, "4"},
		{`strftime(time, "%d/%m %H")`, "25/12 04"},
		{`now()`, "2026-12-28T10:00:00.000Z"},
		{`date_diff("day", time, now())`, "3"},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			t.Parallel()
			if got, _ := evalAll(t, tc.expr, sample(), at); got != tc.want {
				t.Errorf("%s = %q, muốn %q", tc.expr, got, tc.want)
			}
		})
	}
}

// Hàm sinh chữ dài cắt ở 8 KiB đúng ranh giới ký tự và bảng mang cờ (INV-10).
func TestEval_LongStrings_INV10(t *testing.T) {
	t.Parallel()
	long := sample()
	long.Values[query.FieldRawData] = strings.Repeat("a", 9000)
	accented := sample()
	accented.Values[query.FieldRawData] = "x" + strings.Repeat("é", 5000)
	encoded := sample()
	encoded.Values[query.FieldRawData] = strings.Repeat("YWFh", 4000) // 12.000 chữ "a"
	for _, tc := range []struct {
		name, expr string
		row        query.Row
		want       int // số byte
	}{
		{"concat", "concat(raw_data, raw_data)", long, 8192},
		{"replace", `replace(raw_data, "a", "bb")`, long, 8192},
		{"replace nở to", `replace(raw_data, "a", raw_data)`, long, 8192},
		{"regex_replace", `regex_replace(raw_data, "a", "bb")`, long, 8192},
		{"regex_replace một chỗ khớp", `regex_replace(raw_data, "^a", "bb")`, long, 8192},
		{"base64_decode", "base64_decode(raw_data)", encoded, 8192},
		{"cắt ở ranh giới ký tự", "concat(raw_data)", accented, 8191},
		{"vừa đúng trần", `concat(substr(raw_data, 0, 8192))`, long, 8192},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, flags := evalAll(t, tc.expr, tc.row, nil)
			if len(got) != tc.want {
				t.Errorf("%s dài %d byte, muốn %d", tc.expr, len(got), tc.want)
			}
			if wantFlag := tc.name != "vừa đúng trần"; wantFlag != slices.Contains(flags, query.FlagStringLength) {
				t.Errorf("%s cờ = %v, muốn có string-length: %t", tc.expr, flags, wantFlag)
			}
		})
	}
}

// regex_replace dựng chuỗi thay theo từng mảnh của mẫu để có trần; kết quả phải đúng như Regexp.ReplaceAllString
// dựng cả mẫu một lần, kể cả các mẫu viết dở. Chữ vào viết thường để việc gập A–Z không xen vào phép so.
func TestEval_RegexReplaceTemplate_INV10(t *testing.T) {
	t.Parallel()
	const pattern, text = `(?P<name>[a-z]+)-(\d+)`, "ab-12, cd-3; ef"
	row := sample()
	row.Values[query.FieldRawData] = text
	for _, with := range []string{
		"", "x", "$1", "$2$1", "${1}x", "$1x", "${name}=$2", "$name!", "$$", "$$1", "$$$1", "a$", "$", "${", "${name", "${na$1}", "$-$1",
		"$10", "$0$0",
	} {
		t.Run(with, func(t *testing.T) {
			t.Parallel()
			want := regexp.MustCompile(pattern).ReplaceAllString(text, with)
			got, _ := evalAll(t, `regex_replace(raw_data, "`+pattern+`", "`+with+`")`, row, nil)
			if got != want {
				t.Errorf("regex_replace với mẫu thay %q = %q, muốn %q", with, got, want)
			}
		})
	}
}

// Một mẫu thay nhắc nhóm cả nghìn lần không được dựng cả chuỗi khổng lồ rồi mới cắt: bất kỳ ai có quyền tìm đều gõ
// được câu đó, và api hết bộ nhớ thì mọi người mất (INV-10). Không t.Parallel: đo số byte cấp phát của cả tiến trình.
func TestEval_RegexReplaceBounded_INV10(t *testing.T) {
	row := sample()
	row.Values[query.FieldRawData] = strings.Repeat("a", 64<<10)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got, flags := evalAll(t, `regex_replace(raw_data, ".*", "`+strings.Repeat("$0", 2000)+`")`, row, nil)
	runtime.ReadMemStats(&after)
	if len(got) != 8192 || !slices.Contains(flags, query.FlagStringLength) {
		t.Errorf("kết quả dài %d, cờ %v, muốn 8192 và có string-length", len(got), flags)
	}
	// Không giới hạn thì một chỗ khớp này đã là 128 MB.
	if spent := after.TotalAlloc - before.TotalAlloc; spent > 8<<20 {
		t.Errorf("cấp phát %d byte, muốn dưới 8 MiB", spent)
	}
}

// Giá trị mà câu giữ lại không được trỏ vào chuỗi lớn nó cắt ra: bảng kết quả và nhóm của stats tính trần theo độ dài
// giá trị, nên một đoạn 3 byte mà ghim cả dòng log 64 KiB làm trần thành vô nghĩa (INV-10).
func TestEval_ResultsOwnTheirBytes_INV10(t *testing.T) {
	t.Parallel()
	line := "  Failed password for root " + strings.Repeat("x", 9000) + "  "
	row := sample()
	row.Values[query.FieldRawData] = line
	for _, q := range []string{
		`* | eval out=substr(raw_data, 2, 6)`,
		`* | eval out=split(raw_data, " ", 2)`,
		`* | eval out=trim(raw_data)`,
		`* | eval out=regex_extract(raw_data, "failed (\w+)")`,
		`* | eval out=concat(raw_data)`,
		`* | rex field=raw_data "failed (?P<out>\w+)" | table out`,
	} {
		t.Run(q, func(t *testing.T) {
			t.Parallel()
			got := table(t, q, []query.Row{row})
			out := got.Rows[0][len(got.Rows[0])-1]
			if out == "" {
				t.Fatalf("%s ra rỗng", q)
			}
			start := uintptr(unsafe.Pointer(unsafe.StringData(line))) //nolint:gosec // chỉ so địa chỉ để biết hai chuỗi có dùng chung vùng nhớ
			at := uintptr(unsafe.Pointer(unsafe.StringData(out)))     //nolint:gosec // như trên
			if at >= start && at < start+uintptr(len(line)) {
				t.Errorf("%s: giá trị dài %d byte vẫn trỏ vào dòng log %d byte", q, len(out), len(line))
			}
		})
	}
}

// Sai tên hàm, số tham số, kiểu hằng, tên cột hay cú pháp đều là lỗi lúc biên dịch, đúng vị trí byte.
func TestCompile_EvalErrors(t *testing.T) {
	t.Parallel()
	var many strings.Builder
	many.WriteString("* | eval c0=1")
	for i := 1; i <= 50; i++ {
		many.WriteString(", c" + strconv.Itoa(i) + "=1")
	}
	for _, tc := range []struct {
		name, src string
		pos       int
		msg, hint string
	}{
		{"hàm lạ", "* | eval a=nope(1)", 11, `unknown function "nope"`, "help page"},
		{"thiếu tham số", "* | eval a=len()", 11, "len takes 1 argument", "len(s)"},
		{"thừa tham số", "* | eval a=round(1, 2, 3)", 11, "round takes 1 to 2 arguments", ""},
		{"if ba tham số", "* | eval a=if(1, 2)", 11, "if takes 3 arguments", ""},
		{"case ít nhất hai", "* | eval a=case(1)", 11, "case takes at least 2 arguments", ""},
		{"now không tham số", "* | eval a=now(1)", 11, "now takes no arguments", ""},
		{"hằng phải là số", `* | eval a=substr("x", "y")`, 23, "expected a number", "substr("},
		{"hằng số của split", `* | eval a=split("x", ",", "y")`, 27, "expected a number", ""},
		{"round hằng chữ", `* | eval a=round("x")`, 17, "expected a number", ""},
		{"số chữ số thập phân", "* | eval a=round(1, 99)", 20, "0 to 15", ""},
		{"mẫu không phải hằng", "* | eval a=match(user.name, user.name)", 28, "constant string", ""},
		{"mẫu là số", "* | eval a=match(user.name, 1)", 28, "constant string", ""},
		{"mẫu hỏng", `* | eval a=match(user.name, "(")`, 28, "invalid regular expression", ""},
		{"mẫu quá lớn", `* | eval a=match(user.name, "(abcdefghij){300}")`, 28, "too large", ""},
		{"nhóm không có", `* | eval a=regex_extract(user.name, "(a)", 2)`, 43, "group", ""},
		{"thay không phải hằng", `* | eval a=regex_replace(user.name, "a", user.name)`, 41, "replacement must be a constant", ""},
		{"dải hỏng", `* | eval a=cidr_match("10.0.0.0", src_endpoint.ip)`, 22, "CIDR range", ""},
		{"dải không phải hằng", "* | eval a=cidr_match(user.name, src_endpoint.ip)", 22, "CIDR range", ""},
		{"định dạng lạ", `* | eval a=strftime(time, "%q")`, 26, "%Y %m %d", ""},
		{"định dạng cụt", `* | eval a=strftime(time, "%")`, 26, "%Y %m %d", ""},
		{"đơn vị lạ", `* | eval a=date_diff("week", time, time)`, 21, `"second", "minute", "hour" or "day"`, ""},
		{"chữ trong phép tính", `* | eval a="x" * 2`, 15, "* needs numbers", "concat"},
		{"đặt lại trường sự kiện", "* | eval user.name=1", 9, "event field", ""},
		{"đặt lại time", "* | eval time=1", 9, "event field", ""},
		{"tên cột là từ khoá", "* | eval by=1", 9, "not a valid column name", ""},
		{"tên cột chữ hoa", "* | eval Gio=1", 9, "not a valid column name", ""},
		{"thiếu dấu bằng", "* | eval a 1", 11, "expected =", ""},
		{"trường lạ", "* | eval a=usr.name", 11, "unknown field", "user.name"},
		{"cột chưa có", "* | eval a=a", 11, "unknown field", ""},
		{"AND cạnh OR", "* | eval a=1 AND 2 OR 3", 19, "AND and OR mixed", ""},
		{"OR rồi AND", "* | eval a=1 OR 2 AND 3", 13, "AND and OR mixed", ""},
		{"so nối đuôi", "* | eval a=1=2=3", 14, "cannot be chained", ""},
		{"hai biểu thức liền", "* | eval a=1 2", 13, "expected , or | or end", ""},
		{"thiếu vế", "* | eval a=1+", 13, "expected a value", ""},
		{"ngoặc hở", "* | eval a=(1", 13, "expected )", ""},
		{"gọi hở", "* | eval a=len(1", 16, "expected , or )", ""},
		{"thoát lạ trong chuỗi", `* | eval a="x\n"`, 13, `only \" and \\`, ""},
		{"số dính chữ", "* | eval a=1x", 11, "not a number", ""},
		{"ký tự lạ", "* | eval a=#", 11, "unexpected character", ""},
		{"dấu ngã", `* | eval a=user.name =~ "x"`, 21, "not an expression operator", "match("},
		{"hai dấu bằng", "* | eval a=1 == 1", 14, "unexpected =", "="},
		{"quá nhiều cột", many.String(), strings.LastIndex(many.String(), "c50"), "more than 50 columns", ""},
		{"sâu quá", "* | eval a=" + strings.Repeat("(", 65) + "1" + strings.Repeat(")", 65), 75, "nests deeper than 64", ""},
		{"nối quá dài", "* | eval a=1" + strings.Repeat("+1", 65), 140, "nests deeper than 64", ""},
		{"quá nhiều nút", "* | eval a=concat(" + strings.TrimSuffix(strings.Repeat("1,", 256), ",") + ")", 0, "more than 256 nodes", ""},
		{"hàm ngoài where", "len(user.name)>1", 0, "functions work after | where and | eval", `"len("`},
		{"where hàm lạ", "* | where frob(user.name)", 10, `unknown function "frob"`, ""},
		{"where không phải điều kiện", "* | where len(user.name)", 10, "not a condition", "len(s)"},
		{"where hàm với CONTAINS", "* | where lower(user.name) CONTAINS a", 27, "compare a function with", "match()"},
		{"where hàm với đại diện", "* | where lower(user.name)=r*", 27, "wildcards cannot be compared", ""},
		{"where hàm so thứ tự với chữ", "* | where len(user.name)>a", 25, "ordering compares numbers", ""},
		{"where hàm thiếu vế phải", "* | where len(user.name)>", 25, "expected a value after >", ""},
		{"cột đứng một mình", `* | eval ok=1=1 | where ok`, 24, "is a column, not a condition", `ok="true"`},
		{"sau stats không còn time", "* | stats count() as n | eval x=time", 32, "time is not available after stats", "n"},
		{"sau stats không còn trường", "* | stats count() as n | eval x=user.name", 32, "not available after stats", ""},
		{"eval không có ống", "eval x=1", 0, "expected | before eval", ""},
		{"lệnh lạ", "* | frob x", 4, `unknown command "frob"`, "where, eval, stats"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			se := syntaxError(t, tc.src)
			if se.Pos != tc.pos || !strings.Contains(se.Msg, tc.msg) || !strings.Contains(se.Hint, tc.hint) {
				t.Errorf("Compile(%q) = byte %d %q (%q), muốn byte %d chứa %q (%q)", tc.src, se.Pos, se.Msg, se.Hint, tc.pos, tc.msg, tc.hint)
			}
		})
	}
}

// Chữ trước đây vẫn là từ tìm thì nay vẫn thế: chỉ "tên hàm(" viết liền mới đổi.
func TestCompile_WordsStillSearch(t *testing.T) {
	t.Parallel()
	for _, src := range []string{"eval", "len (x)", "frob(x)", "where_x eval=1", "failed eval password"} {
		t.Run(src, func(t *testing.T) {
			t.Parallel()
			if src == "where_x eval=1" {
				if se := syntaxError(t, src); !strings.Contains(se.Msg, "unknown field") {
					t.Errorf("Compile(%q) = %q", src, se.Msg)
				}
				return
			}
			compile(t, src)
		})
	}
}

// Câu có eval chạy từng dòng: where sau eval bỏ dòng, cột do câu tạo đứng cuối bảng, phép sau dùng được cột của phép
// trước, và kho được hỏi theo đợt rộng hơn số dòng của danh sách.
func TestRun_EvalList(t *testing.T) {
	t.Parallel()
	store := &memStore{rows: logins()}
	got, err := query.Run(t.Context(), query.Store{Scanner: store},
		compile(t, `* | eval p=tonumber(src_endpoint.port), big=p > 9 | where big="true" | eval p=p + 1`),
		hour, query.AllSources(), query.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"time", "event_id", "source_id", "class_uid", "user.name", "src_endpoint.ip", "raw_data", "p", "big"}; !slices.Equal(got.Columns, want) {
		t.Errorf("Columns = %v, muốn %v", got.Columns, want)
	}
	if len(got.Rows) != 1 || got.Rows[0][7] != "11" || got.Rows[0][8] != "true" {
		t.Errorf("Rows = %q, muốn đúng sự kiện cổng 10", got.Rows)
	}
	if store.got.Max != 211 {
		t.Errorf("Max = %d, muốn đợt đầu 211", store.got.Max)
	}
	if !slices.Contains(store.got.Fields, query.FieldSrcPort) {
		t.Errorf("Fields = %v, muốn có src_endpoint.port mà eval đọc", store.got.Fields)
	}
}

// Bản mới nhất của một sự kiện quyết định: bản đó bị where bỏ thì bản cũ không được lọt vào thay.
func TestRun_EvalList_NewestCopyDecides(t *testing.T) {
	t.Parallel()
	rows := []query.Row{ev(1, 10, values{query.FieldUserName: "new"}), ev(1, 0, values{query.FieldUserName: "old"})}
	got := table(t, `* | eval u=user.name | where u="old"`, rows)
	if len(got.Rows) != 0 {
		t.Errorf("Rows = %q, muốn rỗng", got.Rows)
	}
}

// Gom cũng để bản mới nhất quyết định, như câu danh sách: bản đó bị where bỏ thì bản cũ không được đếm thay. Không
// thì "where … | stats count()" đếm một sự kiện mà chính câu đó không liệt kê ra.
func TestRun_StatsNewestCopyDecides_INV08_INV11(t *testing.T) {
	t.Parallel()
	rows := []query.Row{
		ev(1, 10, values{query.FieldUserName: "new"}), ev(1, 0, values{query.FieldUserName: "old"}),
		ev(2, 5, values{query.FieldUserName: "other"}),
	}
	for _, tc := range []struct{ name, where, want string }{
		{"bản mới khớp", `u="new"`, "1"},
		{"chỉ bản cũ khớp", `u="old"`, "0"},
		{"cả hai bản khớp", `u="new" OR u="old"`, "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			counted := table(t, `* | eval u=user.name | where `+tc.where+` | stats count()`, rows)
			got := "0"
			if len(counted.Rows) == 1 {
				got = counted.Rows[0][0]
			}
			listed := table(t, `* | eval u=user.name | where `+tc.where, rows)
			if got != tc.want || strconv.Itoa(len(listed.Rows)) != tc.want {
				t.Errorf("where %s: đếm %s, liệt kê %d dòng, muốn cả hai là %s", tc.where, got, len(listed.Rows), tc.want)
			}
		})
	}
}

// Cột do eval gom được bằng stats, số xếp theo giá trị; eval và where sau stats làm trên bảng đã gom; và kho không
// được gom hộ khi có lệnh trước stats.
func TestRun_EvalStats_INV08(t *testing.T) {
	t.Parallel()
	rows := logins()
	for _, tc := range []struct {
		name, src string
		columns   []string
		want      [][]string
	}{
		{
			name: "gom theo cột mới, số xếp theo giá trị", src: "* | eval len=len(user.name) | stats count() as n by len",
			columns: []string{"len", "n"}, want: [][]string{{"4", "3"}, {"", "1"}, {"5", "1"}},
		},
		{
			name: "cổng 9 đứng trước cổng 10", src: "* | eval p=src_endpoint.port | stats count() as n by p",
			columns: []string{"p", "n"}, want: [][]string{{"", "3"}, {"9", "1"}, {"10", "1"}},
		},
		{
			name: "lọc trước gom", src: `* | eval u=lower(user.name) | where u="root" | stats count() as n by u`,
			columns: []string{"u", "n"}, want: [][]string{{"root", "3"}},
		},
		{
			name:    "eval sau stats đặt lại cột đếm",
			src:     "* | stats count() as n by user.name | eval n=n*10, loud=upper(user.name) | where n>10",
			columns: []string{"user.name", "n", "loud"}, want: [][]string{{"root", "20", "ROOT"}},
		},
		{
			name: "where sau stats gộp vào Having", src: "* | stats count() as n by user.name | where len(user.name)=5",
			columns: []string{"user.name", "n"}, want: [][]string{{"admin", "1"}},
		},
		{
			name:    "cột tạo trước stats rồi tạo lại sau",
			src:     `* | eval a=1 | stats count() as n | eval a="x"`,
			columns: []string{"n", "a"}, want: [][]string{{"5", "x"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			agg := &fakeAgg{ok: true}
			got, err := query.Run(t.Context(), query.Store{Scanner: &memStore{rows: rows}, Aggregator: agg}, compile(t, tc.src), hour, query.AllSources(), query.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			if pre := len(compile(t, tc.src).Pre) > 0; pre && agg.calls != 0 {
				t.Errorf("kho được gom %d lần dù có lệnh trước stats", agg.calls)
			}
			if agg.calls != 0 {
				return // kho giả không gom thật; đường kho của ca này kiểm ở test hai đường
			}
			if diff := cmp.Diff(tc.columns, got.Columns); diff != "" {
				t.Errorf("Columns (-muốn +được):\n%s", diff)
			}
			if diff := cmp.Diff(tc.want, got.Rows); diff != "" {
				t.Errorf("Rows (-muốn +được):\n%s", diff)
			}
		})
	}
}

// Cùng các câu đó khi không có kho gom hộ: đường Go.
func TestRun_EvalStats_Go(t *testing.T) {
	t.Parallel()
	got := table(t, "* | stats count() as n by user.name | eval n=n*10, loud=upper(user.name) | where n>10", logins())
	if diff := cmp.Diff([][]string{{"root", "20", "ROOT"}}, got.Rows); diff != "" {
		t.Errorf("Rows (-muốn +được):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"user.name", "n", "loud"}, got.Columns); diff != "" {
		t.Errorf("Columns (-muốn +được):\n%s", diff)
	}
	got = table(t, `* | where is_private_ip(src_endpoint.ip) | stats count() as n by user.name`, logins())
	if diff := cmp.Diff([][]string{{"admin", "1"}}, got.Rows); diff != "" {
		t.Errorf("where hàm: Rows (-muốn +được):\n%s", diff)
	}
}

// Câu chỉ tạo cột không kéo cột unmapped_json; câu nhắc unmapped.* trong eval thì có.
func TestRun_EvalFields(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		src  string
		want bool
	}{
		{"* | eval x=1", false},
		{"* | eval x=unmapped.n", true},
		{"* | where len(unmapped.n)>0", true},
	} {
		t.Run(tc.src, func(t *testing.T) {
			t.Parallel()
			store := &memStore{}
			if _, err := query.Run(t.Context(), query.Store{Scanner: store}, compile(t, tc.src), hour, query.AllSources(), query.DefaultLimits()); err != nil {
				t.Fatal(err)
			}
			if got := slices.Contains(store.got.Fields, query.FieldUnmapped); got != tc.want {
				t.Errorf("đọc unmapped_json = %t, muốn %t", got, tc.want)
			}
		})
	}
}

// FuzzEval: biểu thức bất kỳ trên chữ bất kỳ không panic. Chữ đến từ log do người lạ gửi.
func FuzzEval(f *testing.F) {
	for _, seed := range []struct{ expr, text string }{
		{`concat(substr(raw_data, -3, 2), split(raw_data, user.name, -1))`, "a,b\xff"},
		{`regex_replace(raw_data, "(.)", "$1$1${9}")`, "đ"},
		{`base64_decode(url_decode(raw_data))`, "%41=="},
		{`root_domain(raw_data)`, "..a..b."},
		{`date_diff("second", raw_data, raw_data)`, "999999999999999"},
		{`hour(raw_data)`, "-99999999999999"},
		{`strftime(raw_data, "%Y")`, "99999999999999.9"},
		{`round(raw_data, 15) * floor(raw_data) / abs(raw_data) % raw_data`, "999999999999999"},
		{`case(match(raw_data, "a"), len(raw_data), entropy(raw_data))`, "aaaa"},
		{`is_private_ip(raw_data) = cidr_match("::/0", raw_data)`, "fe80::1%eth0"},
	} {
		f.Add(seed.expr, seed.text)
	}
	zone, err := time.LoadLocation("America/New_York")
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, expr, text string) {
		plan, err := query.Compile("* | eval out=" + expr)
		if err != nil {
			return
		}
		row := ev(1, 0, values{query.FieldRawData: text, query.FieldUserName: text})
		l := query.DefaultLimits()
		if _, err := query.Run(t.Context(), query.Store{Scanner: &memStore{rows: []query.Row{row}}}, plan.At(t0, zone), hour, query.AllSources(), l); err != nil {
			t.Fatalf("Run(%q) trên %q: %v", expr, text, err)
		}
	})
}
