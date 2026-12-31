package query_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/duongbui234/siem-go/internal/query"
)

// Mỗi trần: đúng trần thì qua, hơn một thì bị từ chối (INV-10, T-08).
func TestLimits_INV10_T08(t *testing.T) {
	t.Parallel()
	// repeat ghép n bản s bằng sep.
	repeat := func(s, sep string, n int) string { return strings.TrimSuffix(strings.Repeat(s+sep, n), sep) }
	// long trả một câu đúng dài đúng n byte.
	long := func(n int) string { return "user.name=" + strings.Repeat("a", n-len("user.name=")) }
	// nots lồng n chữ NOT: cây sâu n+1.
	nots := func(n int) string { return strings.Repeat("NOT ", n) + "class_uid=1" }
	// parens bọc một phép so trong n cặp ngoặc: cây vẫn sâu 1, nhưng chỗ lồng khi đọc là n.
	parens := func(n int) string { return strings.Repeat("(", n) + "class_uid=1" + strings.Repeat(")", n) }
	for _, tc := range []struct {
		name, src string
		msg       string // rỗng: câu phải biên dịch được
	}{
		{"dài đúng 8 KiB", long(8192), ""},
		{"dài quá 8 KiB", long(8193), "longer than 8192 bytes"},
		{"cây sâu 64", nots(63), ""},
		{"cây sâu 65", nots(64), "nests deeper than 64"},
		{"64 cặp ngoặc", parens(64), ""},
		{"65 cặp ngoặc", parens(65), "nests deeper than 64"},
		// Trần là chỗ lồng nhau, không phải tổng số ngoặc hay NOT đã viết: nhóm cạnh nhau không cộng dồn.
		{"65 nhóm ngoặc cạnh nhau", repeat("(class_uid=1)", " ", 65), ""},
		{"65 NOT cạnh nhau", repeat("NOT class_uid=1", " ", 65), ""},
		{"256 nút", repeat("class_uid=1", " ", 255), ""},
		{"257 nút", repeat("class_uid=1", " ", 256), "more than 256 nodes"},
		{"25 lệnh", "* " + strings.Repeat("| where class_uid=1 ", 25), ""},
		{"26 lệnh", "* " + strings.Repeat("| where class_uid=1 ", 26), "more than 25 commands"},
		{"4 trường by", "* | stats count by user.name, parser, source_id, class_uid", ""},
		{"5 trường by", "* | stats count by user.name, parser, source_id, class_uid, status_id", "more than 4 by fields"},
		{"hai lệnh gom", "* | stats count | top user.name", "only one of stats"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if tc.msg == "" {
				compile(t, tc.src)
				return
			}
			if se := syntaxError(t, tc.src); !strings.Contains(se.Msg, tc.msg) {
				t.Errorf("Msg = %q, muốn chứa %q", se.Msg, tc.msg)
			}
		})
	}
}

// FuzzCompile: byte bất kỳ không làm Compile panic, và mọi từ chối là *SyntaxError có vị trí nằm
// trong câu. Câu truy vấn đến từ người dùng và từ tệp luật (T-08).
func FuzzCompile(f *testing.F) {
	for _, seed := range []string{
		"*", "class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip | where lan >= 10",
		"a=1 AND b=2 OR c=3", `user.name="\`, "((((", "NOT NOT", "|||", "user.name=\xff", `user.name="\xff\x00"`,
		"earliest=-24h latest=now failed password src_endpoint.ip=45.0.0.0/8 | stats count() by src_endpoint.ip",
		`user.name IN (a, "b") unmapped.x.y=~"^[^A]\d+$" ioc=evil.example "a b" f CONTAINS`, `raw_data !~ "(?i)x" host=web?*`,
		`* | eval a=hour(time)+1, b=if(len(user.name)>3, "x", -a % 2) | where b="x" | stats count() by a | eval c=count*2`,
		`* | where is_private_ip(src_endpoint.ip) len(concat(user.name, "x"))>=3`, `* | eval x=((1 OR 2)`, `* | eval x="`,
		`* | rex "(?P<p>\d+)" | dedup p | sort 5 -p | head | tail 3 | table p | rename p as q | fields - q`, "* | sort - | head -", "* | rex field=",
		`* | bin span=5m time | stats count(eval(status_id=2)) as f, p95(src_endpoint.port), values(user.name) by time, unmapped.a | sort -f`,
		`* | timechart span=1d count by user.name limit=3`, `* | chart dc(unmapped.x) over user.name by source_id`, `* | top 3 a by b | rare`,
		"* | timechart span= count(", "* | bin span=1.5 unmapped.a | stats count(", "* | top",
		"* | lookup t user.name as x | where x.a=1 x.b.c", "| inputlookup t | where a=1 | stats count by b", "| inputlookup", "* | lookup t x as",
		"* | lookup first_seen_user_ip user.name, src_endpoint.ip as f | where f.age < 5 f.known=yes", "* | lookup first_seen_user_ip user.name,",
		"* | lookup first_seen_domain query.hostname as f | stats count() by f.known, f.x",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, src string) {
		if _, err := query.Compile(src); err != nil {
			se := syntaxError(t, src)
			if se.Pos < 0 || se.Pos > len(src) {
				t.Errorf("Compile(%q): Pos = %d nằm ngoài câu dài %d", src, se.Pos, len(src))
			}
		}
	})
}

// FuzzRoundTrip: in cây ra chữ rồi biên dịch lại ra đúng cây đó. Đây là thứ giữ cho bộ in (dùng
// trong câu gợi ý và golden) không đổi nghĩa câu nào.
func FuzzRoundTrip(f *testing.F) {
	for _, seed := range []string{
		"*", "class_uid=3002 status_id=2 OR status_id=1", "NOT (user.name=root OR user.name=admin) status_id=1",
		"(class_uid=1 status_id=2) OR severity_id=3", `user.name="a \"b\" \\c" user.name!="*"`,
		"src_endpoint.ip=::ffff:45.9.1.2", "* | stats count() as lan by user.name | where lan>1 OR user.name=x",
		"severity_id>-0.5 | stats count by class_uid, parser | where count>=2 | where class_uid=1",
		"earliest=-7d latest=2026-12-28T00:00:00Z failed password", `user.name IN ("10.0.0.0/8", "a?b", "-1") process.name!=*`,
		`src_endpoint.ip=10.1.2.3/8 unmapped.a=~"\\ \" x" unmapped.a STARTSWITH "a b" ioc=1.2.3.4 "or" ioc="a b"`,
		"device.hostname=web-* device.hostname!=a?? parser=+1 | stats count by parser | where count IN (1, 2)",
		`* | eval a=1-(2-3), b=-(5), c=- -5, d=1-2-3, e=2*(3+4), f=NOT (a=1 OR b=2), g=(a=1 AND b=2) AND c=3`,
		`* | eval m=match(raw_data, "\d+ \" x"), n=substr(user.name, -2), o=cidr_match("10.0.0.0/8", src_endpoint.ip)`,
		`unmapped.q=1 | where lower(unmapped.q)="a b" status_id=1 | eval z=unmapped.r | where z=1 OR z=2 | stats count() as n by z`,
		`* | where isnull(user.name) OR len(user.name)!=3 | stats count() as n | eval n=n+1 | where n>1`,
		`* | table time, unmapped.a | sort -time, +unmapped.a | head 5`,
		`* | rename user.name as u | rex field=u "(?P<x>a \" b)" | where x="1" u=y | fields - u, x | fields time`,
		`* | rex "port (?P<p>\d+)" | sort 3 -p, time | dedup p, source_id | tail | stats count() as n by p | sort n | rename n as m | table m`,
		`* | eval x=1 | rename x as y | eval x=2 | stats count() by x, y | rename x as z | eval x=z+y | where x>0`,
		`* | stats count() by user.name | rename count as n, user.name as u | where n>1 u=root`,
		`* | stats count(eval(status_id=2 OR NOT len(user.name)>3)) as f, count, count(unmapped.a), dc(user.name), sum(severity_id) by unmapped.b | where f>1 | sort -sum_severity_id`,
		`* | eval a=1 | stats first(a), last(a) as z, avg(a), min(a), max(a), p50(a), p99(a), values(a) as v by source_id | where v=1`,
		`* | rename user.name as u | stats count() by u | rename u as w | eval k=w | table k, count`,
		`* | top 3 src_endpoint.ip by user.name | where percent>1 | rename percent as pc | sort -pc`, `* | rare unmapped.x.y`,
		`* | bin span=5m time | bin span=100 original_size | stats count() by time, original_size | where time!="" | eval t=time`,
		`* | timechart span=1h count by user.name limit=3 | where time!="x" | sort -time | head 2 | dedup time`,
		`* | timechart avg(src_endpoint.port) as p | where p>1`, `* | chart count over user.name by source_id | where user.name=root`,
		`* | chart p95(original_size) over unmapped.a | sort -p95_original_size | rename unmapped.a as k`,
		`* | lookup ip_xau src_endpoint.ip as xau | where xau.nguon=* | stats count by xau.nguon | lookup t xau.nguon as y`,
		`* | lookup t user.name as x | rename x.a as b | eval c=b | fields - x.d | rex field=b "(?P<e>.)" | table b, c, e`,
		`| inputlookup t | where a=1 | where b=* | eval c=a+1 | fields - d | rename b as z | sort -z | stats count by z | where count>1`,
		`* | lookup first_seen_user_ip user.name, src_endpoint.ip as f | where f.age<86400 | stats count() by f.known`,
		`* | lookup first_seen_domain query.hostname as f | rename f.age as tuoi | eval d=tuoi | fields - f.known | table d`,
		`* | rename dst_endpoint.ip as dich | lookup first_seen_dst_ip dich as f`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, src string) {
		p, err := query.Compile(src)
		if err != nil {
			return
		}
		printed := p.String()
		again, err := query.Compile(printed)
		if err != nil {
			t.Fatalf("Compile(%q) in ra %q, mà câu in ra bị từ chối: %v", src, printed, err)
		}
		// Phần không xuất là bản đã dựng sẵn từ các trường xuất (biểu thức đã biên dịch, tập giá trị): so phần xuất là đủ.
		ignore := cmp.Options{
			cmpopts.IgnoreUnexported(query.Plan{}, query.In{}, query.Like{}, query.Regex{}, query.Substr{}, query.Text{}, query.IOC{}, query.Rex{},
				query.TableRef{}, query.Lookup{}, query.TableInput{}),
			cmpopts.EquateComparable(netip.Prefix{}),
			// Phần không xuất của một lời gọi là hàm đã tra và hằng đã dựng: tên và tham số nói đủ.
			cmp.Transformer("call", func(c *query.Call) []any { return []any{c.Name(), c.Args} }),
		}
		if diff := cmp.Diff(p, again, ignore); diff != "" {
			t.Errorf("Compile(%q) in ra %q ra cây khác (-gốc +lại):\n%s", src, printed, diff)
		}
		if twice := again.String(); twice != printed {
			t.Errorf("Compile(%q) in ra %q, đọc lại rồi in ra %q", src, printed, twice)
		}
	})
}
