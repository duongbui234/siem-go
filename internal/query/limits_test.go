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
		{"hai stats", "* | stats count | stats count", "only one stats"},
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
			cmpopts.IgnoreUnexported(query.In{}, query.Like{}, query.Regex{}, query.Substr{}, query.Text{}, query.IOC{}),
			cmpopts.EquateComparable(netip.Prefix{}),
		}
		if diff := cmp.Diff(p, again, ignore); diff != "" {
			t.Errorf("Compile(%q) in ra %q ra cây khác (-gốc +lại):\n%s", src, printed, diff)
		}
	})
}
