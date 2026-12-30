package leef_test

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/leef"
)

// header dựng bốn trường header như Read cho ra.
func header() []parsers.Field {
	return []parsers.Field{
		{Name: "vendor", Value: "v"},
		{Name: "product", Value: "p"},
		{Name: "productVersion", Value: "1.0"},
		{Name: "eventId", Value: "42"},
	}
}

// TestRead: bản 1.0 cách bằng tab; bản 2.0 dùng dấu khai trong header (ký tự hay mã hex), không khai thì tab; mẩu không
// có "=" bị bỏ.
func TestRead(t *testing.T) {
	t.Parallel()
	attrs := []parsers.Field{{Name: "src", Value: "10.0.0.1"}, {Name: "usrName", Value: "an binh"}, {Name: "x", Value: "a=b"}}
	join := func(sep string) string {
		return strings.Join([]string{"src=10.0.0.1", "usrName=an binh", "rơi", "=y", "x=a=b"}, sep)
	}
	for name, line := range map[string]string{
		"1.0 tab":              "<13>Jan  2 03:04:05 h LEEF:1.0|v|p|1.0|42|" + join("\t") + "\r\n",
		"2.0 ký tự":            "LEEF:2.0|v|p|1.0|42|^|" + join("^"),
		"2.0 x5E":              "LEEF:2.0|v|p|1.0|42|x5E|" + join("^"),
		"2.0 0x09":             "LEEF:2.0|v|p|1.0|42|0x09|" + join("\t"),
		"2.0 khai rỗng":        "LEEF:2.0|v|p|1.0|42||" + join("\t"),
		"2.0 không khai":       "LEEF:2.0|v|p|1.0|42|" + join("\t"),
		"2.0 không khai, có |": "LEEF:2.0|v|p|1.0|42|" + join("\t") + "\tq=a|b",
	} {
		var f parsers.Fields
		if err := leef.Read([]byte(line), &f); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		want := append(header(), attrs...)
		if name == "2.0 không khai, có |" {
			want = append(want, parsers.Field{Name: "q", Value: "a|b"})
		}
		if diff := cmp.Diff(want, f.All()); diff != "" {
			t.Errorf("%s: sai (-muốn +được):\n%s", name, diff)
		}
	}
}

// TestRead_Rejects: thiếu header, dấu cách không hiểu được và quá trần là lỗi cú pháp; đúng trần thì nhận.
func TestRead_Rejects(t *testing.T) {
	t.Parallel()
	attributes := func(n int) string {
		var b strings.Builder
		b.WriteString("LEEF:1.0|v|p|1|2|")
		for i := range n {
			b.WriteString("k" + strconv.Itoa(i) + "=1\t")
		}
		return b.String()
	}
	for name, tc := range map[string]struct {
		line string
		ok   bool
	}{
		"252 thuộc tính":               {attributes(parsers.MaxFields - 4), true},
		"253 thuộc tính":               {attributes(parsers.MaxFields - 3), false},
		"không có thuộc tính":          {"LEEF:1.0|v|p|1|2", true},
		"không có LEEF":                {"bimat", false},
		"không có phiên bản":           {"LEEF:|bimat|p|1|2|", false},
		"header thiếu":                 {"LEEF:1.0|bimat|p", false},
		"dấu cách hai ký tự":           {"LEEF:2.0|v|p|1|2|ab|a=1", false},
		"mã hex hỏng":                  {"LEEF:2.0|v|p|1|2|xZZ|a=1", false},
		"mã hex bằng 0":                {"LEEF:2.0|v|p|1|2|x00|a=1", false},
		"1.0 không có trường dấu cách": {"LEEF:1.0|v|p|1|2|^|a=1", true},
	} {
		var f parsers.Fields
		err := leef.Read([]byte(tc.line), &f)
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

// FuzzLEEF_T09: byte bất kỳ không làm panic; đọc được thì có đủ bốn trường header và số trường trong trần.
func FuzzLEEF_T09(f *testing.F) {
	f.Add([]byte("LEEF:2.0|a|b|c|d|x|e=fxg=h"))
	f.Add([]byte("LEEF:1.0||||"))
	f.Add([]byte("LEEF:2.0|a|b|c|d|0xD800|e=f\x00\xff"))
	f.Add([]byte(strings.Repeat("LEEF:2", 100)))
	f.Fuzz(func(t *testing.T, data []byte) {
		var fields parsers.Fields
		if err := leef.Read(data, &fields); err != nil {
			if !errors.Is(err, parsers.ErrSyntax) {
				t.Fatalf("lỗi không bọc ErrSyntax: %v", err)
			}
			return
		}
		if n := len(fields.All()); n < 4 || n > parsers.MaxFields {
			t.Fatalf("%d trường", n)
		}
	})
}
