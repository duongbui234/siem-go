package kv_test

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/kv"
)

// TestRead: giá trị bọc nháy chứa được dấu cách và nháy đã thoát, đường dẫn Windows giữ nguyên, "<PRI>" và mẩu không có
// "=" bị bỏ.
func TestRead(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		line string
		sep  byte
		want []parsers.Field
	}{
		"kiểu FortiGate": {
			line: `<189>date=2026-01-02 devname="fw 1" msg="a \"b\" \\ c" path=C:\x\y quote='it\'s' rỗng= x=1=2` + "\r\n",
			sep:  ' ',
			want: []parsers.Field{
				{Name: "date", Value: "2026-01-02"},
				{Name: "devname", Value: "fw 1"},
				{Name: "msg", Value: `a "b" \ c`},
				{Name: "path", Value: `C:\x\y`},
				{Name: "quote", Value: "it's"},
				{Name: "r_ng", Value: ""},
				{Name: "x", Value: "1=2"},
			},
		},
		"mẩu không có = và khoá rỗng": {
			line: "  type=A  chữ-rơi  =5 k=v ", sep: ' ',
			want: []parsers.Field{{Name: "type", Value: "A"}, {Name: "k", Value: "v"}},
		},
		"dấu phẩy": {
			line: `a=1, b = 2 ,c="x,y"`, sep: ',',
			want: []parsers.Field{{Name: "a", Value: "1"}, {Name: "b", Value: " 2 "}, {Name: "c", Value: "x,y"}},
		},
		"tab": {
			line: "a=x y\tb=2", sep: '\t',
			want: []parsers.Field{{Name: "a", Value: "x y"}, {Name: "b", Value: "2"}},
		},
		"khoá trùng": {line: "a=1 a=2", sep: ' ', want: []parsers.Field{{Name: "a", Value: "1"}, {Name: "a_2", Value: "2"}}},
		"auditd ENRICHED còn byte 0x1D": {
			line: "res=1 msg='op=x res=success'\x1dUID=\"root\" key=(null)\x1dARCH=x86_64", sep: ' ',
			want: []parsers.Field{
				{Name: "res", Value: "1"},
				{Name: "msg", Value: "op=x res=success"},
				{Name: "UID", Value: "root"},
				{Name: "key", Value: "(null)"},
				{Name: "ARCH", Value: "x86_64"},
			},
		},
		"auditd ENRICHED qua rsyslog": {
			// "#035" chỉ là chỗ ngăn ngay sau dấu nháy đóng; trong giá trị không nháy nó là chữ của giá trị.
			line: `msg='op=x res=success'#035UID="root" AUID="an" key=a#035b`, sep: ' ',
			want: []parsers.Field{
				{Name: "msg", Value: "op=x res=success"},
				{Name: "UID", Value: "root"},
				{Name: "AUID", Value: "an"},
				{Name: "key", Value: "a#035b"},
			},
		},
		"0x1D là chữ khi sep không phải dấu cách": {
			line: "a=x\x1dy,b=2", sep: ',',
			want: []parsers.Field{{Name: "a", Value: "x\x1dy"}, {Name: "b", Value: "2"}},
		},
		"không phải PRI": {line: "<a>k=v", sep: ' ', want: []parsers.Field{{Name: "_a_k", Value: "v"}}},
		"nháy đơn nằm trong giá trị bọc nháy đơn": {
			// Tên đăng nhập do người ngoài đặt có dấu ': auditd viết nguyên, giá trị msg vẫn phải đọc được trọn.
			line: `pid=1 msg='acct="a'b" res=failed' UID="root"`, sep: ' ',
			want: []parsers.Field{{Name: "pid", Value: "1"}, {Name: "msg", Value: `acct="a'b" res=failed`}, {Name: "UID", Value: "root"}},
		},
	} {
		var f parsers.Fields
		if err := kv.Read([]byte(tc.line), tc.sep, &f); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if diff := cmp.Diff(tc.want, f.All()); diff != "" {
			t.Errorf("%s: sai (-muốn +được):\n%s", name, diff)
		}
	}
}

// pairs dựng một dòng n cặp.
func pairs(n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString("k" + strconv.Itoa(i) + "=1 ")
	}
	return b.String()
}

// TestRead_Rejects: nháy không đóng, chữ dính sau nháy, không có cặp nào và quá trần đều là lỗi cú pháp; đúng trần thì
// nhận. Lỗi không chép chữ của dòng.
func TestRead_Rejects(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		line string
		ok   bool
	}{
		"256 cặp":             {pairs(parsers.MaxFields), true},
		"257 cặp":             {pairs(parsers.MaxFields + 1), false},
		"nháy không đóng":     {`a="bimat b=2`, false},
		"chữ dính":            {`a="x"bimat`, false},
		"nháy đơn không đóng": {`a='x'bimat`, false},
		"#035 cụt":            {`a="x"#03bimat`, false},
		"không có cặp":        {"bimat chỉ là chữ", false},
		"rỗng":                {"", false},
		"chỉ khoá rỗng":       {"=bimat", false},
		"tên quá dài":         {strings.Repeat("a", parsers.MaxName+1) + "=1", false},
	} {
		var f parsers.Fields
		err := kv.Read([]byte(tc.line), ' ', &f)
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

// FuzzKV_T09: byte bất kỳ với dấu cách bất kỳ không làm panic; đọc được thì số trường trong trần và mỗi tên hợp lệ.
func FuzzKV_T09(f *testing.F) {
	f.Add([]byte(`<1>a="b \" c" d='e' f`), byte(' '))
	f.Add([]byte(`a="\`), byte(' '))
	f.Add([]byte("<999999>="), byte(','))
	f.Add([]byte("\x00=\xff\tsiem=1"), byte('\t'))
	f.Add([]byte("a='1'\x1db=2 c=\"3\"#035d=4"), byte(' '))
	f.Fuzz(func(t *testing.T, data []byte, sep byte) {
		var fields parsers.Fields
		if err := kv.Read(data, sep, &fields); err != nil {
			if !errors.Is(err, parsers.ErrSyntax) {
				t.Fatalf("lỗi không bọc ErrSyntax: %v", err)
			}
			return
		}
		all := fields.All()
		if len(all) == 0 || len(all) > parsers.MaxFields {
			t.Fatalf("%d trường", len(all))
		}
		for _, field := range all {
			if field.Name == "" || len(field.Name) > parsers.MaxName+4 {
				t.Fatalf("tên trường %q", field.Name)
			}
		}
	})
}

// TestRead_EnrichedOnlyWithSpace: "#035" chỉ là chỗ ngăn khi sep là dấu cách. Với sep khác, chữ dính sau dấu nháy đóng
// vẫn là lỗi như mọi chữ khác.
func TestRead_EnrichedOnlyWithSpace(t *testing.T) {
	t.Parallel()
	var f parsers.Fields
	if err := kv.Read([]byte(`a="x"#035,b=1`), ',', &f); !errors.Is(err, parsers.ErrSyntax) {
		t.Errorf("lỗi = %v, muốn ErrSyntax", err)
	}
}
