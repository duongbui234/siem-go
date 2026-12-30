package parsers_test

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/normalize/parsers"
)

// TestFields_Names: tên lấy từ log được thu về ký tự cho phép, không đụng khoá hệ thống, và không đè nhau.
func TestFields_Names(t *testing.T) {
	t.Parallel()
	var f parsers.Fields
	for _, name := range []string{"a.b", "a.b", "a b", "a_b", "", "siem.source_id", "siem", "tên"} {
		if err := f.Add(name, name); err != nil {
			t.Fatalf("Add(%q): %v", name, err)
		}
	}
	want := []parsers.Field{
		{Name: "a.b", Value: "a.b"},
		{Name: "a.b_2", Value: "a.b"},
		{Name: "a_b", Value: "a b"},
		{Name: "a_b_2", Value: "a_b"},
		{Name: "_", Value: ""},
		{Name: "x_siem.source_id", Value: "siem.source_id"},
		{Name: "x_siem", Value: "siem"},
		{Name: "t_n", Value: "tên"},
	}
	if diff := cmp.Diff(want, f.All()); diff != "" {
		t.Errorf("sai (-muốn +được):\n%s", diff)
	}
}

// TestFields_HideConsume: trường của header giữ tên của nó; trường đã làm đầu vào cho bộ đọc sau thì nhường tên; cả hai
// vẫn đọc được mà không còn là trường của sự kiện.
func TestFields_HideConsume(t *testing.T) {
	t.Parallel()
	var f parsers.Fields
	add := func(name, value string) {
		if err := f.Add(name, value); err != nil {
			t.Fatalf("Add(%q): %v", name, err)
		}
	}
	add("app", "filterlog")
	add("msg", "ruột dòng")
	f.Hide("app")
	f.Consume("msg")
	add("app", "https")
	add("msg", "chữ của thiết bị")
	want := []parsers.Field{{Name: "msg", Value: "chữ của thiết bị"}, {Name: "app_2", Value: "https"}}
	if diff := cmp.Diff(want, f.All()); diff != "" {
		t.Errorf("sai (-muốn +được):\n%s", diff)
	}
	if v, ok := f.Get("app"); !ok || v != "filterlog" {
		t.Errorf("Get(app) = %q, %v", v, ok)
	}
	f.Reset()
	if _, ok := f.Get("app"); ok || len(f.All()) != 0 {
		t.Error("Reset còn giữ trường cũ")
	}
}

// TestFields_Caps: đúng MaxFields trường và tên đúng MaxName byte thì nhận, hơn một đơn vị thì là lỗi cú pháp; lỗi không
// chép tên trường.
func TestFields_Caps(t *testing.T) {
	t.Parallel()
	var f parsers.Fields
	for i := range parsers.MaxFields {
		if err := f.Add("f"+strconv.Itoa(i), "x"); err != nil {
			t.Fatalf("trường %d: %v", i+1, err)
		}
	}
	if err := f.Add("bimat", "x"); !errors.Is(err, parsers.ErrSyntax) || strings.Contains(err.Error(), "bimat") {
		t.Errorf("trường thứ %d: %v", parsers.MaxFields+1, err)
	}
	var g parsers.Fields
	if err := g.Add(strings.Repeat("a", parsers.MaxName), "x"); err != nil {
		t.Errorf("tên đúng trần: %v", err)
	}
	if err := g.Add(strings.Repeat("a", parsers.MaxName+1), "x"); !errors.Is(err, parsers.ErrSyntax) {
		t.Errorf("tên quá trần: %v", err)
	}
}

// TestValidName: tên viết trong tệp parser hợp lệ khi Add giữ nguyên nó.
func TestValidName(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"src": true, "alert.signature_id": true, "c17": true,
		"": false, "a b": false, "siem.x": false, strings.Repeat("a", parsers.MaxName+1): false,
	} {
		if got := parsers.ValidName(name); got != want {
			t.Errorf("ValidName(%q) = %v", name, got)
		}
	}
}
