package jsonrec_test

import (
	"bytes"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/jsonrec"
)

// TestRead: đối tượng lồng nối tên bằng ".", mảng giữ nguyên chuỗi JSON, null vắng, số giữ nguyên chữ, thứ tự giữ đúng
// như trong dòng, và hai cách viết trùng tên không đè nhau.
func TestRead(t *testing.T) {
	t.Parallel()
	line := `{"z":1e3,"alert":{"signature_id":2100498,"tags":["a", {"b":1}]},"gone":null,"ok":true,"msg":"a\n\"b\" é",` +
		`"a.b":1,"a":{"b":2},"empty":{}, "s":""}`
	var f parsers.Fields
	if err := jsonrec.Read([]byte(" "+line+" \n"), &f); err != nil {
		t.Fatal(err)
	}
	want := []parsers.Field{
		{Name: "z", Value: "1e3"},
		{Name: "alert.signature_id", Value: "2100498"},
		{Name: "alert.tags", Value: `["a", {"b":1}]`},
		{Name: "ok", Value: "true"},
		{Name: "msg", Value: "a\n\"b\" é"},
		{Name: "a.b", Value: "1"},
		{Name: "a.b_2", Value: "2"},
		{Name: "s", Value: ""},
	}
	if diff := cmp.Diff(want, f.All()); diff != "" {
		t.Errorf("sai (-muốn +được):\n%s", diff)
	}
}

// object dựng một đối tượng có n trường.
func object(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = `"f` + strconv.Itoa(i) + `":1`
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// nested dựng một đối tượng sâu n tầng.
func nested(n int) string {
	return strings.Repeat(`{"a":`, n) + "1" + strings.Repeat("}", n)
}

// TestRead_Limits khoá ba trần ở đúng biên và những thứ không phải đúng một đối tượng; lỗi không chép chữ của dòng.
func TestRead_Limits(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		line string
		ok   bool
	}{
		"256 trường":              {object(parsers.MaxFields), true},
		"257 trường":              {object(parsers.MaxFields + 1), false},
		"sâu 16":                  {nested(parsers.MaxDepth), true},
		"sâu 17":                  {nested(parsers.MaxDepth + 1), false},
		"tên 128":                 {`{"` + strings.Repeat("a", parsers.MaxName) + `":1}`, true},
		"tên 129":                 {`{"` + strings.Repeat("a", parsers.MaxName+1) + `":1}`, false},
		"tên ghép quá dài":        {`{"` + strings.Repeat("a", 100) + `":{"` + strings.Repeat("b", 28) + `":1}}`, false},
		"mảng":                    {`[1]`, false},
		"chuỗi":                   {`"bimat"`, false},
		"rỗng":                    {``, false},
		"hai đối tượng":           {`{"a":1}{"b":2}`, false},
		"chữ sau đối tượng":       {`{"a":1} bimat`, false},
		"bị cắt":                  {`{"a":"bimat`, false},
		"thiếu dấu đóng":          {`{"a":1`, false},
		"khoá không phải chuỗi":   {`{1:2}`, false},
		"giá trị hỏng":            {`{"a":bimat}`, false},
		"đối tượng rỗng":          {`{}`, true},
		"mảng rất sâu vẫn là chữ": {`{"a":` + strings.Repeat("[", 100) + strings.Repeat("]", 100) + `}`, true},
	} {
		var f parsers.Fields
		err := jsonrec.Read([]byte(tc.line), &f)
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

// TestReadSplit: phần tử là đúng đoạn byte của dòng (không phải bản mã hoá lại), phần ngoài mảng vào dst.
func TestReadSplit(t *testing.T) {
	t.Parallel()
	line := []byte(`{"account":"111","d":{"Records":[ {"e":"A"} ,"hai",  3, [4] , null]},"after":2}`)
	var f parsers.Fields
	elements, found, err := jsonrec.ReadSplit(line, "d.Records", &f)
	if err != nil || !found {
		t.Fatalf("ReadSplit: found=%v err=%v", found, err)
	}
	var got []string
	for _, e := range elements {
		got = append(got, string(e))
		if !bytes.Contains(line, e) || &e[0] != &line[bytes.Index(line, e)] {
			t.Errorf("phần tử %s không phải đoạn của dòng", e)
		}
	}
	if want := []string{`{"e":"A"}`, `"hai"`, `3`, `[4]`, `null`}; !slices.Equal(got, want) {
		t.Errorf("phần tử = %q, muốn %q", got, want)
	}
	if diff := cmp.Diff([]parsers.Field{{Name: "account", Value: "111"}, {Name: "after", Value: "2"}}, f.All()); diff != "" {
		t.Errorf("phần ngoài mảng sai (-muốn +được):\n%s", diff)
	}
}

// TestElement: phần tử là đối tượng thì thành các trường của nó, giá trị khác thành một trường mang tên mảng.
func TestElement(t *testing.T) {
	t.Parallel()
	for element, want := range map[string][]parsers.Field{
		`{"e":{"f":"A"}}`: {{Name: "e.f", Value: "A"}},
		`"hai"`:           {{Name: "Records", Value: "hai"}},
		`[4]`:             {{Name: "Records", Value: "[4]"}},
		`null`:            {},
	} {
		var f parsers.Fields
		if err := jsonrec.Element([]byte(element), "Records", &f); err != nil {
			t.Errorf("%s: %v", element, err)
		}
		if diff := cmp.Diff(want, f.All()); diff != "" {
			t.Errorf("%s: sai (-muốn +được):\n%s", element, diff)
		}
	}
}

// TestReadSplit_Edges: trường vắng hay không phải mảng thì không tách; mảng rỗng là found với không phần tử; đúng 1000
// phần tử thì tách, 1001 thì quá trần.
func TestReadSplit_Edges(t *testing.T) {
	t.Parallel()
	array := func(n int) string { return `{"r":[` + strings.TrimSuffix(strings.Repeat("1,", n), ",") + `]}` }
	for name, tc := range map[string]struct {
		line  string
		found bool
		n     int
		err   error
	}{
		"vắng":         {line: `{"a":1}`},
		"không phải":   {line: `{"r":"x"}`},
		"đối tượng":    {line: `{"r":{"a":1}}`},
		"rỗng":         {line: `{"r":[]}`, found: true},
		"đúng trần":    {line: array(jsonrec.MaxElements), found: true, n: jsonrec.MaxElements},
		"quá trần":     {line: array(jsonrec.MaxElements + 1), found: true, err: parsers.ErrSplitLimit},
		"dòng hỏng":    {line: `{"r":[1,}`, err: parsers.ErrSyntax},
		"mảng lặp lại": {line: `{"r":[1],"r":[2,3]}`, found: true, n: 1},
	} {
		var f parsers.Fields
		elements, found, err := jsonrec.ReadSplit([]byte(tc.line), "r", &f)
		if !errors.Is(err, tc.err) || found != tc.found || len(elements) != tc.n {
			t.Errorf("%s: %d phần tử, found=%v, err=%v", name, len(elements), found, err)
		}
	}
}

// FuzzJSONRec_T09: byte bất kỳ không làm panic; đọc được thì số trường trong trần, tên hợp lệ, và mỗi phần tử tách ra
// là một đoạn của dòng mà Element đọc được hay từ chối đúng kiểu lỗi.
func FuzzJSONRec_T09(f *testing.F) {
	f.Add([]byte(`{"a":{"b":[1,{"c":null}]},"r":[{"x":1},2]}`))
	f.Add([]byte(`{"r":[` + strings.Repeat("[", 50)))
	f.Add([]byte("{\"\xff\":\"\x00\",\"siem\":1}"))
	f.Add([]byte(nested(40)))
	f.Fuzz(func(t *testing.T, data []byte) {
		var fields parsers.Fields
		elements, _, err := jsonrec.ReadSplit(data, "r", &fields)
		if err != nil {
			if !errors.Is(err, parsers.ErrSyntax) && !errors.Is(err, parsers.ErrSplitLimit) {
				t.Fatalf("lỗi lạ: %v", err)
			}
			return
		}
		for _, field := range fields.All() {
			// Hậu tố "_2" đứng sau trần tên.
			if field.Name == "" || len(field.Name) > parsers.MaxName+4 {
				t.Fatalf("tên trường %q", field.Name)
			}
		}
		if len(elements) > jsonrec.MaxElements || len(fields.All()) > parsers.MaxFields {
			t.Fatalf("%d phần tử, %d trường", len(elements), len(fields.All()))
		}
		for _, element := range elements {
			if !bytes.Contains(data, element) {
				t.Fatalf("phần tử %q không nằm trong dòng", element)
			}
			var child parsers.Fields
			if err := jsonrec.Element(element, "r", &child); err != nil && !errors.Is(err, parsers.ErrSyntax) {
				t.Fatalf("Element: %v", err)
			}
		}
	})
}
