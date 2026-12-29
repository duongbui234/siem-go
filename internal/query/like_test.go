package query

import (
	"testing"
)

// FuzzLike_ShortcutSameAsRegexp so đường tắt HasPrefix, HasSuffix, Contains với regex mà mẫu đại diện vẫn biên dịch
// ra: lệch một trường hợp là một luật khớp khác đi tuỳ hình dạng mẫu. Giá trị đến từ log nên có thể không phải UTF-8.
func FuzzLike_ShortcutSameAsRegexp(f *testing.F) {
	for _, seed := range [][2]string{
		{"*.exe", `C:\Windows\CMD.EXE`},
		{"Power*", "powershell -enc"},
		{"*-enc*", "x -ENC y"},
		{"*", "a"},
		{"**a**", "bab"},
		{"*đặng", "Đặng"},
		{"a*b", "ab"},
		{"a?c*", "abc"},
		{"*x", "\xffx"},
		{"x*", "x\xc3"},
		{"*�*", "\xff"},
		{"*.*", "a\nb.c"},
		{"abc", "ABC"},
	} {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(func(t *testing.T, pattern, value string) {
		like, err := newLike(FieldProcessName, pattern)
		if err != nil {
			t.Skip() // mẫu không biên dịch được thì không có hai đường để so
		}
		folded := lowerASCII(value)
		if got, want := like.matches(folded), like.re.MatchString(folded); got != want {
			t.Errorf("mẫu %q, giá trị %q: đường tắt %v, regex %v", pattern, value, got, want)
		}
	})
}

// Bản hạ chữ được nhớ theo dòng, nên câu sau phải thấy đúng cột của câu trước hỏi, và cột đã đổi không được trả bản cũ.
func TestRow_FoldCache(t *testing.T) {
	t.Parallel()
	row := Row{}
	row.Values[FieldUserName], row.Values[FieldProcessName] = "Root", "CMD.EXE"
	for _, src := range []string{"process.name=*.exe", "process.name=*cmd*", "user.name=ro*", "process.name ENDSWITH \".EXE\""} {
		p, err := Compile(src)
		if err != nil {
			t.Fatalf("Compile(%q): %v", src, err)
		}
		if !p.MatchRow(&row) {
			t.Errorf("%q không khớp", src)
		}
	}
	row.put(FieldUserName, "admin")
	p, err := Compile("user.name=adm*")
	if err != nil {
		t.Fatal(err)
	}
	if !p.MatchRow(&row) {
		t.Error("cột đã đổi mà bản hạ chữ cũ còn được dùng")
	}
}
