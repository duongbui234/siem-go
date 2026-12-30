package csvrec_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/csvrec"
)

// TestRead: ô có tên theo columns, ô thừa mang c<vị trí trong dòng>, ô bọc ngoặc giữ dấu phẩy, ngoặc lẻ giữa ô được
// nhận nguyên.
func TestRead(t *testing.T) {
	t.Parallel()
	var f parsers.Fields
	if err := csvrec.Read([]byte(`5,,"a, ""b""",x"y,đuôi`+"\n"), []string{"rule", "sub", "text"}, &f); err != nil {
		t.Fatal(err)
	}
	want := []parsers.Field{
		{Name: "rule", Value: "5"},
		{Name: "sub", Value: ""},
		{Name: "text", Value: `a, "b"`},
		{Name: "c4", Value: `x"y`},
		{Name: "c5", Value: "đuôi"},
	}
	if diff := cmp.Diff(want, f.All()); diff != "" {
		t.Errorf("sai (-muốn +được):\n%s", diff)
	}
}

// TestRead_Rejects: hai bản ghi, dòng rỗng và quá trần ô là lỗi cú pháp; đúng trần thì nhận, kể cả khi một ô chứa rất
// nhiều dấu phẩy.
func TestRead_Rejects(t *testing.T) {
	t.Parallel()
	cells := func(n int) string { return strings.TrimSuffix(strings.Repeat("a,", n), ",") }
	for name, tc := range map[string]struct {
		line string
		ok   bool
	}{
		"256 ô":                  {cells(parsers.MaxFields), true},
		"257 ô":                  {cells(parsers.MaxFields + 1), false},
		"dấu phẩy trong một ô":   {`"` + strings.Repeat(",", 2000) + `",b`, true},
		"hai bản ghi":            {"a,b\nbimat,d", false},
		"rỗng":                   {"", false},
		"ngoặc mở không đóng":    {`"bimat`, true}, // LazyQuotes nhận phần còn lại là một ô
		"chỉ xuống dòng":         {"\n\n", false},
		"xuống dòng trong ngoặc": {"\"a\nb\",c", true},
	} {
		var f parsers.Fields
		err := csvrec.Read([]byte(tc.line), nil, &f)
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

// FuzzCSVRec_T09: byte bất kỳ không làm panic; đọc được thì số trường trong trần.
func FuzzCSVRec_T09(f *testing.F) {
	f.Add([]byte(`a,"b""c",d`))
	f.Add([]byte("\"\n\r\",,,\x00\xff"))
	f.Add([]byte(strings.Repeat(",", 1000)))
	f.Fuzz(func(t *testing.T, data []byte) {
		var fields parsers.Fields
		if err := csvrec.Read(data, []string{"c2", "c1"}, &fields); err != nil {
			if !errors.Is(err, parsers.ErrSyntax) {
				t.Fatalf("lỗi không bọc ErrSyntax: %v", err)
			}
			return
		}
		if n := len(fields.All()); n == 0 || n > parsers.MaxFields {
			t.Fatalf("%d trường", n)
		}
	})
}
