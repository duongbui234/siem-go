package query_test

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/query"
)

// rowValues trả hàm đọc cột của một dòng cho RowFilter.Match.
func rowValues(row map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		v, ok := row[name]
		return v, ok
	}
}

// TestCompileRowFilter_Stats: trên bảng của một câu gom, điều kiện nhắc được trường của "by" và cột đếm, nghĩa giống ô
// tìm; thiếu cột thì không khớp, kể cả khi điều kiện phủ định.
func TestCompileRowFilter_Stats(t *testing.T) {
	t.Parallel()
	plan, err := query.Compile("class_uid=3002 | stats count() as lan by src_endpoint.ip, user.name")
	if err != nil {
		t.Fatal(err)
	}
	row := map[string]string{"src_endpoint.ip": "10.0.0.7", "user.name": "Root", "lan": "300"}
	for _, tt := range []struct {
		cond string
		want bool
	}{
		{"src_endpoint.ip=10.0.0.7", true},
		{"src_endpoint.ip=10.0.0.0/24 user.name=root", true},
		{"src_endpoint.ip!=10.0.0.7", false},
		{"lan>100", true},
		{"lan<100 OR user.name=admin", false},
		{"user.name IN (admin, root)", true},
		{`user.name =~ "^ro"`, true},
		{"NOT user.name STARTSWITH sv_", true},
		{"src_endpoint.ip=*", true},
	} {
		t.Run(tt.cond, func(t *testing.T) {
			t.Parallel()
			f, err := query.CompileRowFilter(plan, tt.cond)
			if err != nil {
				t.Fatalf("CompileRowFilter: %v", err)
			}
			if got := f.Match(rowValues(row)); got != tt.want {
				t.Errorf("Match = %v, muốn %v", got, tt.want)
			}
		})
	}
	f, err := query.CompileRowFilter(plan, "NOT user.name=admin")
	if err != nil {
		t.Fatal(err)
	}
	if f.Match(rowValues(map[string]string{"src_endpoint.ip": "10.0.0.7"})) {
		t.Error("dòng không có cột user.name mà vẫn khớp điều kiện phủ định")
	}
	if !f.Match(rowValues(map[string]string{"user.name": ""})) {
		t.Error("cột rỗng là có cột: NOT user.name=admin phải khớp")
	}
}

// TestCompileRowFilter_Refused: điều kiện nhắc thứ dòng không có, hay không phải một bộ lọc, bị từ chối lúc biên dịch kèm
// lý do đọc được.
func TestCompileRowFilter_Refused(t *testing.T) {
	t.Parallel()
	stats, err := query.Compile("* | stats count() as lan by src_endpoint.ip")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, cond, want string
		plan             *query.Plan
	}{
		{"cột luật không trả ra", "user.name=root", "not available after stats", stats},
		{"tên cột đếm sai", "count>5", "unknown field", stats},
		{"khớp mọi thứ", "*", "search text", stats},
		{"tìm chữ", "root", "search text", stats},
		{"có lệnh", "src_endpoint.ip=10.0.0.1 | head 1", "commands", stats},
		{"rỗng", "", "expected", stats},
		{"mọi luật: khớp mọi thứ", "*", "wildcards", nil},
		{"mọi luật: tìm chữ", "root", "only field comparisons", nil},
		{"mọi luật: ioc", "ioc=10.0.0.1", "only field comparisons", nil},
		{"mọi luật: unmapped", "unmapped.vendor=x", "unmapped", nil},
		{"mọi luật: cột đếm", "count>5", "unknown field", nil},
		{"mọi luật: mốc giờ", "earliest=5m", "earliest", nil},
		{"quá dài", strings.Repeat("a", 9000), "too long", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := query.CompileRowFilter(tt.plan, tt.cond)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("CompileRowFilter(%q) = %v, muốn lỗi nói %q", tt.cond, err, tt.want)
			}
		})
	}
}

// TestRowFilter_String: điều kiện in lại ra dạng chuẩn, và các trường được nhắc liệt kê một lần.
func TestRowFilter_String(t *testing.T) {
	t.Parallel()
	f, err := query.CompileRowFilter(nil, `user.name="svc a" OR user.name=b src_endpoint.ip=10.0.0.1`)
	if err != nil {
		t.Fatal(err)
	}
	again, err := query.CompileRowFilter(nil, f.String())
	if err != nil || again.String() != f.String() {
		t.Errorf("%q in lại rồi biên dịch = %v, %v", f.String(), again, err)
	}
	if diff := cmp.Diff([]string{"user.name", "src_endpoint.ip"}, f.Fields()); diff != "" {
		t.Errorf("trường (-muốn +nhận):\n%s", diff)
	}
}

// FuzzCompileRowFilter: điều kiện do người gõ, nên không chuỗi nào được làm hỏng bộ biên dịch; cái biên dịch được thì
// khớp được một dòng rỗng mà không sập.
func FuzzCompileRowFilter(f *testing.F) {
	plan, err := query.Compile("* | stats count() as n by src_endpoint.ip, user.name")
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{"src_endpoint.ip=10.0.0.0/8", "n>1 (user.name=a OR user.name=b)", `user.name =~ "x+"`, "((((", `"`} {
		f.Add(seed, true)
		f.Add(seed, false)
	}
	f.Fuzz(func(t *testing.T, cond string, stats bool) {
		p := plan
		if !stats {
			p = nil
		}
		filter, err := query.CompileRowFilter(p, cond)
		if err != nil {
			return
		}
		_ = filter.Match(func(string) (string, bool) { return "", true })
		if _, err := query.CompileRowFilter(p, filter.String()); err != nil {
			t.Errorf("%q in ra %q không biên dịch lại được: %v", cond, filter.String(), err)
		}
	})
}
