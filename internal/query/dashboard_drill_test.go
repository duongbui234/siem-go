package query_test

import (
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/query"
)

// drillFrom, drillTo là khoảng đã đếm dùng trong các bài Drill.
var (
	drillFrom = time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	drillTo   = drillFrom.Add(24 * time.Hour)
)

// TestDrill giữ: câu khi bấm vào một nhóm đúng là bộ lọc của ô cộng một phép bằng trên đúng khoảng; chỗ nào không
// chắc thì không có liên kết.
func TestDrill(t *testing.T) {
	const span = "earliest=2026-01-02T03:00:00Z latest=2026-01-03T03:00:00Z "
	cases := []struct {
		name, query, column, value, want string
	}{
		{
			"stats by", `class_uid=3002 | stats count() by src_endpoint.ip`, "src_endpoint.ip", "10.0.0.1",
			span + `class_uid=3002 src_endpoint.ip=10.0.0.1`,
		},
		{"top", `class_uid=3002 | top 10 user.name`, "user.name", "an", span + `class_uid=3002 user.name=an`},
		{"không có bộ lọc", `* | stats count() by user.name`, "user.name", "an", span + `user.name=an`},
		{
			"OR được giữ trong ngoặc", `user.name=a OR user.name=b | stats count() by device.hostname`, "device.hostname", "web1",
			span + `(user.name=a OR user.name=b) device.hostname=web1`,
		},
		{"unmapped", `* | stats count() by unmapped.app`, "unmapped.app", "web", span + `unmapped.app=web`},
		{"giá trị chứa cú pháp", `* | stats count() by user.name`, "user.name", `a OR 1=1`, span + `user.name="a OR 1=1"`},
		{
			"sort, head, where sau stats", `* | stats count() as n by user.name | where n > 1 | sort - n | head 5`, "user.name", "an",
			span + `user.name=an`,
		},
		{"cột không phải khoá", `* | stats count() as n by user.name`, "n", "3", ""},
		{"không có stats", `user.name=an`, "user.name", "an", ""},
		{"timechart", `* | timechart count() by user.name`, "user.name", "an", ""},
		{"lệnh trước stats", `* | eval u = lower(user.name) | stats count() by device.hostname`, "device.hostname", "web1", ""},
		{"eval sau stats", `* | stats count() by user.name | eval x = 1`, "user.name", "an", ""},
		{"rename cột khoá", `* | stats count() by user.name | rename user.name as ai`, "ai", "an", ""},
		{"giá trị rỗng", `* | stats count() by user.name`, "user.name", "", ""},
		{"IP sai", `* | stats count() by src_endpoint.ip`, "src_endpoint.ip", "không phải IP", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, err := query.Compile(c.query)
			if err != nil {
				t.Fatalf("Compile(%q): %v", c.query, err)
			}
			got, ok := query.Drill(p, c.column, c.value, drillFrom, drillTo)
			if ok != (c.want != "") || got != c.want {
				t.Errorf("Drill = %q, %v; muốn %q", got, ok, c.want)
			}
		})
	}
}

// FuzzDrill_T70: với mọi giá trị từ log, hoặc không có liên kết, hoặc câu đọc lại có đúng hai điều kiện và điều kiện
// thêm mang đúng giá trị đó.
func FuzzDrill_T70(f *testing.F) {
	for _, v := range []string{"an", `a OR 1=1`, `"`, `\`, "a|b", "*", "$x", "é", "\x00", "\xff", "007", "a\nb", ")"} {
		f.Add(v)
	}
	p, err := query.Compile(`class_uid=3002 | stats count() by user.name`)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, v string) {
		q, ok := query.Drill(p, "user.name", v, drillFrom, drillTo)
		if !ok {
			return
		}
		again, err := query.Compile(q)
		if err != nil {
			t.Fatalf("câu của giá trị %q không đọc được: %q: %v", v, q, err)
		}
		and, isAnd := again.Filter.(*query.And)
		if !isAnd || len(and.Args) != 2 || again.Stats != nil {
			t.Fatalf("giá trị %q đổi hình câu: %q", v, q)
		}
		c, isCompare := and.Args[1].(*query.Compare)
		if !isCompare || c.Field != query.FieldUserName || c.Value.Text != v {
			t.Fatalf("giá trị %q thành %q", v, q)
		}
		if strings.Count(q, "earliest=") < 1 {
			t.Fatalf("câu thiếu khoảng: %q", q)
		}
	})
}
