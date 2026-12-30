package query_test

import (
	"strconv"
	"testing"

	"github.com/duongbui234/siem-go/internal/query"
)

// TestPlan_CanMatch kiểm câu trả lời "nhóm này có thể khớp không" của CanMatch, gồm những góc mà phủ định và trường
// thiếu làm ngược trực giác.
func TestPlan_CanMatch(t *testing.T) {
	t.Parallel()
	// Nhóm sự kiện tạo tiến trình của parser windows, chỉ mang ba trường ngoài những trường sự kiện nào cũng có.
	group := query.Group{Class: 1007, Parser: "windows", Has: func(name string) bool {
		return name == "process.cmd_line" || name == "unmapped.EventID" || name == "unmapped.Image"
	}}
	tests := []struct {
		src  string
		want bool
	}{
		{`*`, true},
		{`class_uid=1007`, true},
		{`class_uid=3002`, false},
		{`class_uid!=3002`, true},
		{`class_uid IN (3002, 4001)`, false},
		{`class_uid>1000`, true},
		{`parser=windows`, true},
		{`parser=auditd`, false},
		{`NOT parser=windows`, false},
		{`process.cmd_line CONTAINS x`, true},
		{`NOT process.cmd_line CONTAINS x`, true},
		{`user.name=*`, false},
		{`user.name=bob`, false},
		{`NOT user.name=bob`, true},
		{`user.name!=bob`, true},
		{`user.name=""`, true},
		{`user.name!=""`, false},
		{`unmapped.Image=*`, true},
		{`unmapped.Missing=*`, false},
		{`unmapped.Missing=x OR unmapped.Image=x`, true},
		{`unmapped.Missing=x unmapped.Image=x`, false},
		{`NOT (unmapped.Missing=x OR class_uid=1007)`, false},
		{`NOT (class_uid=1007 unmapped.Image=x)`, true},
		{`src_endpoint.ip="10.0.0.0/8"`, false},
		{`http_response.code=200`, false},
		{`source_id=may-1`, true},
		{`severity_id=1`, true},
		{`ssh`, true},
		{`ioc=10.0.0.1`, true},
		{`user.name=bob | where len(user.name) > 1`, false},
	}
	for _, tt := range tests {
		t.Run(tt.src, func(t *testing.T) {
			t.Parallel()
			p, err := query.Compile(tt.src)
			if err != nil {
				t.Fatalf("Compile(%q) error = %v", tt.src, err)
			}
			if got := p.CanMatch(group); got != tt.want {
				t.Errorf("CanMatch(%q) = %v, want %v", tt.src, got, tt.want)
			}
		})
	}
}

// TestPlan_CanMatch_UnknownGroup kiểm nhóm không biết gì ngoài lớp: không trường nào bị loại, và parser rỗng là chưa
// biết chứ không phải "không parser nào".
func TestPlan_CanMatch_UnknownGroup(t *testing.T) {
	t.Parallel()
	for _, src := range []string{`parser=auditd`, `NOT parser=auditd`, `user.name=bob unmapped.x=1`} {
		p, err := query.Compile(src)
		if err != nil {
			t.Fatalf("Compile(%q) error = %v", src, err)
		}
		if !p.CanMatch(query.Group{Class: 3002}) {
			t.Errorf("CanMatch(%q) = false, want true", src)
		}
	}
}

// FuzzCanMatch kiểm tính chất duy nhất mà người gọi dựa vào: một dòng khớp bộ lọc thì nhóm của nó phải "khớp được".
// Sai chiều này là báo một luật đang kêu được thành luật thiếu dữ liệu.
func FuzzCanMatch(f *testing.F) {
	for _, src := range []string{
		`class_uid=1007 user.name=bob`,
		`NOT (user.name=* OR unmapped.a=x)`,
		`user.name!=bob unmapped.a IN (x, y)`,
		`NOT unmapped.a="" parser=windows`,
		`class_uid>1000 OR NOT process.cmd_line CONTAINS x`,
		`src_endpoint.ip="10.0.0.0/8" OR dst_endpoint.port>80`,
	} {
		f.Add(src, uint32(1007), "windows", "bob", "x")
	}
	f.Fuzz(func(t *testing.T, src string, class uint32, parser, user, extra string) {
		p, err := query.Compile(src)
		if err != nil || !p.PerRow() || len(p.Pre) > 0 {
			return
		}
		r := &query.Row{}
		r.Values[query.FieldClassUID] = strconv.FormatUint(uint64(class), 10)
		r.Values[query.FieldParser] = parser
		r.Values[query.FieldUserName] = user
		if extra != "" {
			r.Values[query.FieldUnmapped] = `{"a":` + strconv.Quote(extra) + `}`
		}
		if !p.MatchRow(r) {
			return
		}
		// Nhóm nói đúng nhất có thể về dòng này: trường nào dòng không có thì nhóm không có.
		g := query.Group{Class: class, Parser: parser, Has: func(name string) bool {
			if name == "unmapped.a" {
				return extra != ""
			}
			field, known := query.FieldByName(name)
			return known && r.Values[field] != ""
		}}
		if !p.CanMatch(g) {
			t.Errorf("row matches %q but CanMatch is false (class %d, parser %q, user %q, extra %q)", src, class, parser, user, extra)
		}
	})
}
