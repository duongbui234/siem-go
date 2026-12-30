package query_test

import (
	"encoding/json"
	"slices"
	"strconv"
	"testing"
	"unicode/utf8"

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

// TestPlan_CanMatch_KnownValue kiểm nhóm biết giá trị của một trường: phép so trên trường đó có câu trả lời chắc chắn,
// kể cả dưới NOT, và không trường nào khác bị ảnh hưởng. Đây là nhóm "một loại bản ghi" mà bộ dịch Sigma dựng cho auditd.
func TestPlan_CanMatch_KnownValue(t *testing.T) {
	t.Parallel()
	group := query.Group{
		Has:   func(name string) bool { return name == "unmapped.type" || name == "unmapped.a0" },
		Value: func(name string) (string, bool) { return "EXECVE", name == "unmapped.type" },
	}
	tests := []struct {
		src  string
		want bool
	}{
		{`unmapped.type=EXECVE`, true},
		{`unmapped.type=execve`, true},
		{`unmapped.type=PATH`, false},
		{`unmapped.type IN (PATH, SYSCALL)`, false},
		{`unmapped.type IN (PATH, EXECVE)`, true},
		{`NOT unmapped.type=EXECVE`, false},
		{`unmapped.type!=PATH`, true},
		{`unmapped.type=PATH OR unmapped.a0=cat`, true},
		{`unmapped.type=EXECVE unmapped.name=x`, false},
		{`unmapped.type=EXECVE NOT unmapped.a0=cat`, true},
		{`parser=auditd unmapped.type=EXECVE`, true},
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

// TestPlan_CanMatch_ExcludedValues kiểm nhóm chỉ biết những giá trị nó không mang: "=" và IN trên đúng các giá trị đó sai
// chắc, còn mọi phép có thể khớp một giá trị khác thì vẫn là "chưa biết".
func TestPlan_CanMatch_ExcludedValues(t *testing.T) {
	t.Parallel()
	group := query.Group{Excluded: func(name string) []string {
		if name == "unmapped.type" {
			return []string{"EXECVE", "PATH"}
		}
		return nil
	}}
	tests := []struct {
		src  string
		want bool
	}{
		{`unmapped.type=execve`, false},
		{`unmapped.type IN (PATH, EXECVE)`, false},
		{`unmapped.type IN (PATH, USER_CMD)`, true},
		{`unmapped.type=USER_CMD`, true},
		{`unmapped.type!=PATH`, true},
		{`NOT unmapped.type!=PATH`, false},
		{`NOT unmapped.type=PATH`, true},
		{`unmapped.type=EXECVE OR unmapped.a=x`, true},
		{`unmapped.type CONTAINS EXEC`, true},
		{`unmapped.type="EXEC*"`, true},
		{`unmapped.a=EXECVE`, true},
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

// TestPlan_CanMatch_Channel kiểm trường cả nhóm mang cùng một giá trị: phép so trên nó ra đúng hay sai, không còn là "chưa
// biết". Trang độ phủ dựa vào đây để luật của một kênh Windows không tính là có dữ liệu nhờ sự kiện của kênh khác.
func TestPlan_CanMatch_Channel(t *testing.T) {
	t.Parallel()
	known := map[string]string{"unmapped.Channel": "Application", "source_id": "may-1"}
	group := query.Group{Class: 0, Parser: "windows", Has: func(name string) bool {
		return name == "unmapped.Channel" || name == "unmapped.EventID"
	}, Value: func(name string) (string, bool) {
		v, ok := known[name]
		return v, ok
	}}
	tests := []struct {
		src  string
		want bool
	}{
		{`unmapped.Channel=application`, true}, // phép "=" gập A–Z, như câu chạy thật
		{`unmapped.Channel=Security`, false},
		{`unmapped.Channel IN (Security, System)`, false},
		{`unmapped.Channel IN (Security, Application)`, true},
		{`unmapped.Channel!=Security`, true},
		{`NOT unmapped.Channel=Application`, false},
		{`unmapped.Channel=Security OR unmapped.EventID=1102`, true},
		{`unmapped.Channel CONTAINS plic`, true},
		{`source_id=may-1`, true},
		{`source_id=may-2`, false},
		{`unmapped.EventID=1`, true}, // trường có mặt mà chưa biết giá trị: vẫn là "chưa biết"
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

// TestPlan_Equals kiểm danh sách hằng mà bộ lọc đòi một trường bằng: gom cả OR và IN, bỏ nhánh bị phủ định, "!=" và ký tự
// đại diện.
func TestPlan_Equals(t *testing.T) {
	t.Parallel()
	tests := []struct {
		src  string
		want []string
	}{
		{`*`, nil},
		{`unmapped.Channel=Security unmapped.EventID=1`, []string{"Security"}},
		{`(unmapped.Channel="Windows PowerShell" OR unmapped.Channel IN (System, Security))`, []string{"Windows PowerShell", "System", "Security"}},
		{`NOT unmapped.Channel=Security unmapped.Channel!=System unmapped.Channel=*`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.src, func(t *testing.T) {
			t.Parallel()
			p, err := query.Compile(tt.src)
			if err != nil {
				t.Fatalf("Compile(%q) error = %v", tt.src, err)
			}
			if got := p.Equals("unmapped.Channel"); !slices.Equal(got, tt.want) {
				t.Errorf("Equals(%q) = %q, want %q", tt.src, got, tt.want)
			}
		})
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
		// Dựng unmapped bằng JSON thật: dòng phải mang đúng giá trị mà nhóm nói. strconv.Quote viết "\x.." là thứ JSON không
		// đọc, và byte không phải UTF-8 thì JSON không chở được.
		if !utf8.ValidString(extra) {
			return
		}
		if extra != "" {
			doc, err := json.Marshal(map[string]string{"a": extra})
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			r.Values[query.FieldUnmapped] = string(doc)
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
		// Cho nhóm biết cả giá trị ở nửa số lần: nói đúng giá trị thì cũng không được loại dòng này.
		if class%2 == 0 {
			g.Value = func(name string) (string, bool) {
				switch {
				case name == "unmapped.a" && extra != "":
					return extra, true
				case name == "user.name" && user != "":
					return user, true
				}
				return "", false
			}
		}
		// Hay những giá trị dòng này không mang.
		if class%3 == 0 {
			g.Excluded = func(name string) []string {
				if name == "unmapped.a" {
					return []string{extra + "x", "y" + extra}
				}
				return []string{user + "x", "y" + user}
			}
		}
		if !p.CanMatch(g) {
			t.Errorf("row matches %q but CanMatch is false (class %d, parser %q, user %q, extra %q)", src, class, parser, user, extra)
		}
	})
}
