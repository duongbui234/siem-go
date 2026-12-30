package cef_test

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/cef"
)

// header dựng sáu trường header như Read cho ra.
func header(vendor, product, version, id, name, severity string) []parsers.Field {
	return []parsers.Field{
		{Name: "deviceVendor", Value: vendor},
		{Name: "deviceProduct", Value: product},
		{Name: "deviceVersion", Value: version},
		{Name: "signatureId", Value: id},
		{Name: "name", Value: name},
		{Name: "severity", Value: severity},
	}
}

// TestRead: header giải "\|" và "\\"; phần mở rộng giữ dấu cách trong giá trị, giải "\=", "\n", và một "=" không đứng
// sau tên khoá thì thuộc về giá trị. Tìm được "CEF:" sau một header syslog.
func TestRead(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		line string
		want []parsers.Field
	}{
		"đủ phần": {
			line: `<134>Jan  2 03:04:05 fw CEF:0|A\|B|P\\Q|1.0|100|bị chặn|7|src=10.0.0.1 msg=hai chữ cách  request=http://a/?x=1&y\=2 ` +
				`note=dòng1\ndòng2 C\\D` + "\r\n",
			want: append(header("A|B", `P\Q`, "1.0", "100", "bị chặn", "7"),
				parsers.Field{Name: "src", Value: "10.0.0.1"},
				parsers.Field{Name: "msg", Value: "hai chữ cách"},
				parsers.Field{Name: "request", Value: "http://a/?x=1&y=2"},
				parsers.Field{Name: "note", Value: "dòng1\ndòng2 C\\D"}),
		},
		"không có phần mở rộng":     {line: "CEF:1|v|p|1|2|n|3", want: header("v", "p", "1", "2", "n", "3")},
		"phần mở rộng rỗng":         {line: "CEF:0|v|p|1|2|n|3|   ", want: header("v", "p", "1", "2", "n", "3")},
		"CEF: khác đứng trước":      {line: "CEF: CEF:x CEF:0|v|p|1|2|n|3", want: header("v", "p", "1", "2", "n", "3")},
		"giá trị rỗng và khoá mảng": {line: "CEF:0|v|p|1|2|n|3|a= b[0].c=1", want: append(header("v", "p", "1", "2", "n", "3"), parsers.Field{Name: "a"}, parsers.Field{Name: "b_0_.c", Value: "1"})},
		"gạch chéo trước dấu bằng":  {line: `CEF:0|v|p|1|2|n|3|p=C:\\ q=1`, want: append(header("v", "p", "1", "2", "n", "3"), parsers.Field{Name: "p", Value: `C:\`}, parsers.Field{Name: "q", Value: "1"})},
	} {
		var f parsers.Fields
		if err := cef.Read([]byte(tc.line), &f); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if diff := cmp.Diff(tc.want, f.All()); diff != "" {
			t.Errorf("%s: sai (-muốn +được):\n%s", name, diff)
		}
	}
}

// extensions dựng một dòng CEF có n khoá mở rộng.
func extensions(n int) string {
	var b strings.Builder
	b.WriteString("CEF:0|v|p|1|2|n|3|")
	for i := range n {
		b.WriteString("k" + strconv.Itoa(i) + "=1 ")
	}
	return b.String()
}

// TestRead_Rejects: thiếu header, phần mở rộng không mở bằng khoá và quá trần là lỗi cú pháp; đúng trần thì nhận.
func TestRead_Rejects(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		line string
		ok   bool
	}{
		"250 khoá và 6 header": {extensions(parsers.MaxFields - 6), true},
		"251 khoá":             {extensions(parsers.MaxFields - 5), false},
		"rất nhiều dấu bằng":   {"CEF:0|v|p|1|2|n|3|a=" + strings.Repeat(" b=", 1000), false},
		"không có CEF":         {"bimat", false},
		"không có số":          {"CEF:|bimat|p|1|2|n|3|", false},
		"header thiếu trường":  {"CEF:0|bimat|p|1|2", false},
		"chữ không phải khoá":  {"CEF:0|v|p|1|2|n|3|bimat", false},
		"chữ trước khoá":       {"CEF:0|v|p|1|2|n|3|bimat a=1", false},
		"dấu gạch chéo ở cuối": {`CEF:0|v|p|1|2|n|3|a=1\`, true},
	} {
		var f parsers.Fields
		err := cef.Read([]byte(tc.line), &f)
		switch {
		case tc.ok && err != nil:
			t.Errorf("%s: %v", name, err)
		case !tc.ok && !errors.Is(err, parsers.ErrSyntax):
			t.Errorf("%s: lỗi = %v, muốn ErrSyntax", name, err)
		case !tc.ok && strings.Contains(err.Error(), "bimat"):
			t.Errorf("%s: lỗi chép chữ của dòng: %v", name, err)
		}
	}
}

// FuzzCEF_T09: byte bất kỳ không làm panic; đọc được thì có đủ sáu trường header và số trường trong trần.
func FuzzCEF_T09(f *testing.F) {
	f.Add([]byte(`CEF:0|a|b|c|d|e|f|g=h i\=j=k`))
	f.Add([]byte(`CEF:0|\|\\|||||\`))
	f.Add([]byte("CEF:9|||||||=== =a a==\x00\xff"))
	f.Add([]byte(strings.Repeat("CEF:", 100)))
	f.Fuzz(func(t *testing.T, data []byte) {
		var fields parsers.Fields
		if err := cef.Read(data, &fields); err != nil {
			if !errors.Is(err, parsers.ErrSyntax) {
				t.Fatalf("lỗi không bọc ErrSyntax: %v", err)
			}
			return
		}
		if n := len(fields.All()); n < 6 || n > parsers.MaxFields {
			t.Fatalf("%d trường", n)
		}
	})
}
