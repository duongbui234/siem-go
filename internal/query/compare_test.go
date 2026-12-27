package query_test

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/query"
)

// Mỗi phép so của LLD 08 mục 3.5 được in lại ở dạng chuẩn. Dạng chuẩn biên dịch lại ra đúng cây đó
// (FuzzRoundTrip), nên bảng này cũng là chỗ đọc xem một câu được hiểu thành gì.
func TestCompile_Comparisons(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, src, want string }{
		{"có giá trị", "user.name=*", "user.name=*"},
		{"thiếu giá trị", "user.name!=*", "NOT user.name=*"},
		{"ký tự đại diện", "device.hostname=web*", "device.hostname=web*"},
		{"một ký tự bất kỳ", "device.hostname!=srv-?", "NOT device.hostname=srv-?"},
		{"dấu sao đầu chữ", "user.name=*admin", "user.name=*admin"},
		{"IN", `user.name IN (root, "Admin ", 7)`, `user.name IN (root, "Admin ", 7)`},
		{"IN viết thường", "class_uid in (3002,1007)", "class_uid IN (3002, 1007)"},
		{"dải IP", "src_endpoint.ip=10.0.0.0/8", "src_endpoint.ip=10.0.0.0/8"},
		{"dải IP trong ngoặc kép", `dst_endpoint.ip!="2001:db8::/32"`, "NOT dst_endpoint.ip=2001:db8::/32"},
		{"dải IP thừa bit máy bị cắt", "src_endpoint.ip=10.1.2.3/8", "src_endpoint.ip=10.0.0.0/8"},
		{"dải IPv4 bọc IPv6 được gỡ", "src_endpoint.ip=::ffff:10.0.0.0/104", "src_endpoint.ip=10.0.0.0/8"},
		{"regex giữ nguyên dấu gạch chéo", `raw_data =~ "port \d+ \"x\" \\"`, `raw_data=~"port \d+ \"x\" \\"`},
		{"regex phủ định", `user.name !~ "^adm"`, `NOT user.name=~"^adm"`},
		{"CONTAINS", "process.cmd_line CONTAINS powershell", "process.cmd_line CONTAINS powershell"},
		{"STARTSWITH viết thường", `process.cmd_line startswith "-enc"`, `process.cmd_line STARTSWITH "-enc"`},
		{"ENDSWITH", "raw_data ENDSWITH ssh2", "raw_data ENDSWITH ssh2"},
		{"từ đứng một mình", "failed password", `"failed" "password"`},
		{"cụm trong ngoặc kép", `"Failed password"`, `"Failed password"`},
		{"từ có dấu câu", "error:denied 10.0.0.1", `"error:denied" "10.0.0.1"`},
		{"từ trông như từ khoá thì đặt trong ngoặc", `"or" "stats"`, `"or" "stats"`},
		{"từ cạnh phép so", "sshd user.name=root OR status_id=2", `"sshd" (user.name=root OR status_id=2)`},
		{"ioc IP", "ioc=::ffff:45.9.1.2", "ioc=45.9.1.2"},
		{"ioc tên miền", "NOT ioc=evil.example", "NOT ioc=evil.example"},
		{"trường unmapped giữ dấu chấm", "unmapped.envelope.host=web*", "unmapped.envelope.host=web*"},
		{"cùng một khoá unmapped hai lần", "unmapped.a=1 unmapped.a!=2", "unmapped.a=1 unmapped.a!=2"},
		{"unmapped sau where", "* | where unmapped.sig.id IN (1, 2)", "unmapped.sig.id IN (1, 2)"},
		{"where trên cột đếm", "* | stats count by user.name | where user.name CONTAINS adm", `* | stats count() as count by user.name | where user.name CONTAINS adm`},
		{"mốc giờ tương đối", "earliest=-24h latest=now user.name=root", "earliest=-24h latest=now user.name=root"},
		{"mốc giờ đảo thứ tự", "latest=-5m earliest=-4w *", "earliest=-4w latest=-5m *"},
		{"mốc giờ tuyệt đối", `EARLIEST=2026-12-28T10:00:00+07:00 latest="2026-12-28T04:00:00Z" failed`, `earliest=2026-12-28T10:00:00+07:00 latest=2026-12-28T04:00:00Z "failed"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := compile(t, tc.src).String()
			if got != tc.want {
				t.Fatalf("Compile(%q).String() = %q, muốn %q", tc.src, got, tc.want)
			}
			if again := compile(t, got).String(); again != got {
				t.Errorf("in lại hai lần ra %q rồi %q", got, again)
			}
		})
	}
}

// Câu sai của các phép so mới: đúng vị trí byte, đúng câu lỗi, gợi ý khi có.
func TestCompile_ComparisonErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, src string
		pos       int
		msg, hint string
	}{
		{"đại diện với so thứ tự", "user.name>web*", 10, "cannot be used with >", ""},
		{"từ trần có dấu sao", "fail*", 0, "wildcards in a bare word", "CONTAINS"},
		{"từ trần có dấu hỏi", "srv-?", 0, "wildcards in a bare word", "CONTAINS"},
		{"chuỗi tìm rỗng", `""`, 0, "empty search text", ""},
		{"dải IP hỏng", "src_endpoint.ip=10.0.0.0/33", 16, "not a CIDR range", ""},
		{"dải IP trên trường chữ", "user.name=10.0.0.0/8", 10, "only apply to IP fields", `"10.0.0.0/8"`},
		{"dải IP với so thứ tự", "src_endpoint.ip>10.0.0.0/8", 15, "cannot be ordered", ""},
		{"regex hỏng", `user.name =~ "(a"`, 13, "invalid regular expression", ""},
		{"regex không ngoặc kép", "user.name=~root", 11, "quote the regular expression", `"root"`},
		{"regex quá dài", `user.name=~"` + strings.Repeat("a", 1025) + `"`, 11, "longer than 1024 bytes", ""},
		{"regex quá lớn", `user.name=~"(abcdefghij){300}"`, 11, "too large", ""},
		{"đại diện quá dài", "user.name=*" + strings.Repeat("a", 1025), 10, "longer than 1024 bytes", ""},
		{"IN rỗng", "user.name IN ()", 14, "expected a value", ""},
		{"IN thiếu ngoặc", "user.name IN root", 13, "expected ( after IN", ""},
		{"IN thiếu phẩy", "user.name IN (a b)", 16, "expected , or )", ""},
		{"IN có đại diện", "user.name IN (web*)", 14, "wildcards are not supported inside IN", "OR"},
		{"IN có dải IP", "src_endpoint.ip IN (10.0.0.0/8)", 20, "CIDR ranges are not supported inside IN", "OR"},
		{"IN sai kiểu", "class_uid IN (abc)", 14, "is a number field", ""},
		{"CONTAINS rỗng", `user.name CONTAINS ""`, 19, "matches every value", "=*"},
		{"CONTAINS thiếu giá trị", "user.name CONTAINS", 18, "expected a value", ""},
		{"CONTAINS đại diện", "user.name CONTAINS web*", 19, "wildcards", ""},
		{"trường lạ đứng trước CONTAINS", "user.nmae CONTAINS x", 0, "unknown field", "user.name"},
		{"unmapped không có khoá", "unmapped.=1", 0, "unknown field", ""},
		{"ioc khác =", "ioc!=1.2.3.4", 3, "ioc only takes =", "NOT ioc="},
		{"ioc là dải IP", "ioc=10.0.0.0/8", 4, "one IP address, domain or hash", "CIDR"},
		{"gom theo unmapped", "* | stats count by unmapped.a", 19, "cannot be grouped yet", ""},
		{"mốc giờ đơn vị lạ", "earliest=-3y *", 9, "unknown time unit", "s, m, h, d or w"},
		{"mốc giờ quá xa", "earliest=-999999w *", 9, "too far back", ""},
		{"mốc giờ không phải giờ", "latest=yesterday *", 7, "not a time", "-24h"},
		{"mốc giờ hai lần", "earliest=-1h earliest=-2h *", 13, "given twice", ""},
		{"mốc giờ so khác", "earliest>-1h *", 8, "write earliest=", ""},
		{"mốc giờ giữa câu", "user.name=a earliest=-1h", 12, "go at the start", ""},
		{"mốc giờ không có bộ lọc", "earliest=-1h", 12, "empty query", "*"},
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

// Số khoá unmapped khác nhau của một câu có trần, vì mỗi khoá là một chỗ cấp thêm trên mọi dòng.
func TestCompile_UnmappedLimit_INV10(t *testing.T) {
	t.Parallel()
	keys := func(n int) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = "unmapped.k" + strconv.Itoa(i) + "=1"
		}
		return strings.Join(parts, " ")
	}
	compile(t, keys(100))
	if se := syntaxError(t, keys(101)); !strings.Contains(se.Msg, "more than 100 unmapped keys") {
		t.Errorf("Msg = %q", se.Msg)
	}
}

// Ca đúng, sai, trường thiếu và trường danh sách của mỗi phép so (tiêu chí của ticket 18). Trường
// danh sách chỉ có ở unmapped: "=" đúng khi một phần tử khớp, "!=" đúng khi không phần tử nào khớp.
func TestCompare_Semantics_INV08(t *testing.T) {
	t.Parallel()
	list := values{query.FieldUnmapped: `{"tags":["Admin","web-01"],"n":3,"ok":true,"o":{"a":1},"e":[],"s":"","a.b":"x","ips":["10.1.1.1","8.8.8.8"]}`}
	raw := func(s string) values { return values{query.FieldRawData: s} }
	for _, tc := range []struct {
		src  string
		set  values
		want bool
	}{
		// f=*, f!=*
		{"user.name=*", values{query.FieldUserName: "a"}, true},
		{"user.name=*", nil, false},
		{"user.name!=*", nil, true},
		{"src_endpoint.port=*", values{query.FieldSrcPort: "22"}, true},
		{"unmapped.tags=*", list, true},
		{"unmapped.e=*", list, false},
		{"unmapped.o=*", list, false},
		{"unmapped.s=*", list, false},
		// ký tự đại diện
		{"device.hostname=web*", values{query.FieldDeviceHostname: "WEB-01"}, true},
		{"device.hostname=web*", values{query.FieldDeviceHostname: "db-web"}, false},
		{"device.hostname=web*", nil, false},
		{"device.hostname!=web*", nil, true},
		{"user.name=?", values{query.FieldUserName: "đ"}, true},
		{"user.name=??", values{query.FieldUserName: "đ"}, false},
		{"user.name=a?c", values{query.FieldUserName: "a\xffc"}, true},
		{"unmapped.tags=web*", list, true},
		{"unmapped.tags!=web*", list, false},
		{"unmapped.tags=db*", list, false},
		// IN
		{"user.name IN (root, admin)", values{query.FieldUserName: "ADMIN"}, true},
		{"user.name IN (root, admin)", values{query.FieldUserName: "guest"}, false},
		{"user.name IN (root, admin)", nil, false},
		{`user.name IN (root, "")`, nil, true},
		{"user.name IN (7, 8)", values{query.FieldUserName: "007"}, true},
		{"unmapped.tags IN (x, admin)", list, true},
		{"unmapped.tags IN (x, y)", list, false},
		{"unmapped.nope IN (x)", list, false},
		// CIDR
		{"src_endpoint.ip=10.0.0.0/8", values{query.FieldSrcIP: "10.9.8.7"}, true},
		{"src_endpoint.ip=10.0.0.0/8", values{query.FieldSrcIP: "11.0.0.1"}, false},
		{"src_endpoint.ip=10.0.0.0/8", nil, false},
		{"src_endpoint.ip!=10.0.0.0/8", nil, true},
		{"src_endpoint.ip=::/0", values{query.FieldSrcIP: "10.0.0.1"}, false}, // IPv4 không thuộc dải IPv6
		{"src_endpoint.ip=2001:db8::/32", values{query.FieldSrcIP: "2001:db8::5"}, true},
		// regex: không neo, gập A–Z, thiếu thì =~ sai và !~ đúng
		{`user.name=~"ADM[A-Z]+"`, values{query.FieldUserName: "xAdmin"}, true},
		{`user.name=~"^adm"`, values{query.FieldUserName: "xadmin"}, false},
		{`user.name=~".*"`, nil, false},
		{`user.name!~".*"`, nil, true},
		{`user.name=~"Đ"`, values{query.FieldUserName: "đ"}, false}, // chỉ gập A–Z
		{`user.name=~"(?i)Đ"`, values{query.FieldUserName: "đ"}, true},
		{`user.name=~"[^A]"`, values{query.FieldUserName: "aA"}, false},
		{`user.name=~"^[^a-z0-9]+$"`, values{query.FieldUserName: "ABC"}, false},
		{`user.name=~"\Bdm"`, values{query.FieldUserName: "ADMIN"}, true},
		{`unmapped.tags=~"^web-\d+$"`, list, true},
		{`unmapped.tags!~"web"`, list, false},
		// CONTAINS, STARTSWITH, ENDSWITH
		{"user.name CONTAINS DMI", values{query.FieldUserName: "admin"}, true},
		{"user.name CONTAINS x", values{query.FieldUserName: "admin"}, false},
		{"user.name CONTAINS a", nil, false},
		{"user.name STARTSWITH adm", values{query.FieldUserName: "Admin"}, true},
		{"user.name STARTSWITH min", values{query.FieldUserName: "admin"}, false},
		{"user.name ENDSWITH MIN", values{query.FieldUserName: "admin"}, true},
		{"user.name ENDSWITH adm", values{query.FieldUserName: "admin"}, false},
		{"unmapped.tags STARTSWITH web", list, true},
		{"unmapped.tags ENDSWITH zz", list, false},
		// từ trong log gốc: nguyên từ, ranh giới là đầu, cuối hay byte ASCII không phải chữ, số
		{"failed", raw("sshd: Failed password"), true},
		{"fail", raw("sshd: Failed password"), false},
		{`"failed password"`, raw("Failed password for root"), true},
		{`"failed password"`, raw("Failed  password"), false},
		{"ng", raw("đặng"), false}, // byte ngoài ASCII là chữ, đúng như ClickHouse tách từ
		{"root", raw("user=root;"), true},
		{"ab", raw("abab ab"), true},
		{"aa", raw("aaaa"), false},
		{"failed", nil, false},
		// ioc
		{"ioc=45.9.1.2", values{query.FieldDstIP: "45.9.1.2"}, true},
		{"ioc=45.9.1.2", values{query.FieldSrcIP: "45.9.1.2"}, true},
		{"ioc=45.9.1.2", raw("from 45.9.1.2"), false},
		{"ioc=45.9.1.2", nil, false},
		{"ioc=Evil.Example", values{query.FieldDNSQuery: "evil.example"}, true},
		{"ioc=evil.example", raw("GET http://EVIL.example/x"), true},
		{"ioc=evil.example", values{query.FieldDNSQuery: "a.evil.example"}, false},
		{"NOT ioc=evil.example", nil, true},
		// unmapped theo kiểu JSON
		{"unmapped.n=3.0", list, true},
		{"unmapped.n>2", list, true},
		{"unmapped.ok=TRUE", list, true},
		{"unmapped.a.b=x", list, true},
		{`unmapped.nope=""`, list, true},
		{`unmapped.o=""`, list, true},
		{"unmapped.tags=admin", list, true},
		{"unmapped.tags=db", list, false},
		{"unmapped.tags!=admin", list, false},
		{"unmapped.tags!=db", list, true},
		{"unmapped.nope!=x", list, true},
		{"unmapped.x=1", values{query.FieldUnmapped: "{không phải json"}, false},
	} {
		t.Run(tc.src+"/"+strconv.Quote(tc.set[query.FieldUserName]+tc.set[query.FieldRawData]), func(t *testing.T) {
			t.Parallel()
			got := len(table(t, tc.src, []query.Row{ev(1, 0, tc.set)}).Rows) == 1
			if got != tc.want {
				t.Errorf("%q với %v: khớp = %v, muốn %v", tc.src, tc.set, got, tc.want)
			}
		})
	}
}

// Kho chỉ cần đọc những cột câu dùng tới, kể cả cột ẩn mà câu không nêu tên: log gốc cho từ, dns_query
// cho ioc, unmapped_json cho trường unmapped. Thiếu một cột là Go lọc trên giá trị rỗng, tức trả thiếu.
func TestRun_FieldsOfNewComparisons(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		src    string
		fields []query.Field
	}{
		{"root", []query.Field{query.FieldRawData}},
		{"ioc=1.2.3.4", []query.Field{query.FieldSrcIP, query.FieldDstIP}},
		{"ioc=a.example", []query.Field{query.FieldRawData, query.FieldDNSQuery}},
		{"unmapped.a CONTAINS x", []query.Field{query.FieldUnmapped}},
		{"dst_endpoint.port IN (22) process.name=* parser=a* parse_error=~\"x\"", []query.Field{query.FieldDstPort, query.FieldProcessName, query.FieldParser, query.FieldParseError}},
	} {
		t.Run(tc.src, func(t *testing.T) {
			t.Parallel()
			store := &memStore{}
			if _, err := run(t, "* | stats count", query.Store{Scanner: store}); err != nil {
				t.Fatal(err)
			}
			base := store.got.Fields
			if _, err := run(t, tc.src+" | stats count", query.Store{Scanner: store}); err != nil {
				t.Fatal(err)
			}
			for _, f := range tc.fields {
				found := false
				for _, got := range store.got.Fields {
					found = found || got == f
				}
				if !found {
					t.Errorf("%q: plan thiếu cột %d trong %v (câu không lọc đọc %v)", tc.src, f, store.got.Fields, base)
				}
			}
		})
	}
}

// earliest, latest trong câu đè lên khoảng người gọi đưa vào; "now" và mốc tương đối tính từ now.
func TestPlan_Range(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	req := query.TimeRange{From: now.Add(-24 * time.Hour), To: now}
	for _, tc := range []struct {
		src      string
		from, to time.Time
	}{
		{"*", req.From, req.To},
		{"earliest=-15m *", now.Add(-15 * time.Minute), now},
		{"latest=-1d *", req.From, now.Add(-24 * time.Hour)},
		{"earliest=-2w latest=now *", now.Add(-14 * 24 * time.Hour), now},
		{"earliest=2026-12-01T00:00:00+07:00 *", time.Date(2026, 11, 30, 17, 0, 0, 0, time.UTC), now},
	} {
		t.Run(tc.src, func(t *testing.T) {
			t.Parallel()
			got := compile(t, tc.src).Range(req, now)
			if !got.From.Equal(tc.from) || !got.To.Equal(tc.to) {
				t.Errorf("Range = [%s, %s), muốn [%s, %s)", got.From, got.To, tc.from, tc.to)
			}
		})
	}
}

// "*" trong ngoặc kép là chữ thường (ADR-0033), khác nano: câu chạy nhưng kèm một câu nhắc.
func TestCompile_Warnings(t *testing.T) {
	t.Parallel()
	for src, want := range map[string]bool{
		`user.name="web*"`:        true,
		`"fail*"`:                 true,
		`user.name IN ("a*", b)`:  true,
		`user.name CONTAINS "*x"`: true,
		`user.name=web*`:          false,
		`user.name="web"`:         false,
		`user.name=~"a*"`:         false,
	} {
		t.Run(src, func(t *testing.T) {
			t.Parallel()
			got := compile(t, src).Warnings
			if (len(got) == 1) != want || len(got) > 1 {
				t.Errorf("Warnings = %q, muốn có nhắc: %v", got, want)
			}
		})
	}
}
