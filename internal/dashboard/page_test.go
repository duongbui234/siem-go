package dashboard_test

import (
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/dashboard"
)

// TestParse đi qua mọi cách một tệp trang sai: mỗi cách bị từ chối với câu nói được sai gì.
func TestParse(t *testing.T) {
	const good = "id: a\nname: A\npanels:\n  - {title: P, viz: number, query: '* | stats count()', size: {w: 3, h: 2}}\n"
	replace := func(from, to string) string { return strings.Replace(good, from, to, 1) }
	withVar := func(v, q string) string {
		return "id: a\nname: A\nvars: [" + v + "]\npanels:\n  - {title: P, viz: number, query: '" + q + "', size: {w: 3, h: 2}}\n"
	}
	manyPanels := good + strings.Repeat("  - {title: P, viz: number, query: '* | stats count()', size: {w: 3, h: 2}}\n", 20)
	manyVars := "id: a\nname: A\nvars:\n"
	for i := range 11 {
		manyVars += "  - {name: v" + string(rune('a'+i)) + ", field: user.name}\n"
	}
	manyVars += "panels:\n  - {title: P, viz: number, query: '*', size: {w: 3, h: 2}}\n"
	ratio := func(viz, q, of string) string {
		return "id: a\nname: A\npanels:\n  - {title: P, viz: " + viz + ", query: '" + q + "', of: " + of + ", size: {w: 3, h: 2}}\n"
	}
	cases := []struct{ name, src, want string }{
		{"rỗng", "", "empty"},
		{"không phải YAML", "id: [", "parse YAML"},
		{"khoá lạ", good + "color: red\n", "color"},
		{"khoá lạ trong ô", replace("viz: number", "vis: number"), "vis"},
		{"hai tài liệu", good + "---\nid: b\n", "one YAML document"},
		{"alias", "id: a\nname: &n A\npanels:\n  - {title: *n, viz: number, query: '*', size: {w: 3, h: 2}}\n", "alias"},
		{"quá lớn", good + "# " + strings.Repeat("x", 64<<10), "larger than"},
		{"mã sai", replace("id: a", "id: A_B"), "id"},
		{"thiếu tên", replace("name: A", "name: ''"), "name"},
		{"tên có ký tự điều khiển", replace("name: A", `name: "A\n"`), "name"},
		{"làm mới quá nhanh", good + "refresh: 59s\n", "refresh"},
		{"làm mới sai", good + "refresh: soon\n", "refresh"},
		{"không ô nào", "id: a\nname: A\npanels: []\n", "panels"},
		{"quá 20 ô", manyPanels, "panels"},
		{"quá 10 biến", manyVars, "variables"},
		{"tên biến sai", withVar("{name: May, field: user.name}", "*"), "variable name"},
		{"trường lạ", withVar("{name: m, field: dst_endpoint.hostname}", "*"), "not an event field"},
		{"trường count", withVar("{name: m, field: count}", "*"), "not an event field"},
		{"biến khai hai lần", withVar("{name: m, field: user.name}, {name: m, field: user.name}", "*"), "twice"},
		{"biến không khai", withVar("{name: m, field: user.name}", "user.name=$x"), "unknown variable"},
		{"biến dưới OR", withVar("{name: m, field: user.name}", "a OR user.name=$m"), "its own condition"},
		{"câu sai", replace("'* | stats count()'", "'class_uid='"), "panel 1: query"},
		{"kiểu vẽ lạ", replace("viz: number", "viz: pie"), "viz"},
		{"lưới attack kèm câu", replace("viz: number", "viz: attack"), `takes no "query"`},
		{"lưới attack kèm of", "id: a\nname: A\npanels:\n  - {title: P, viz: attack, of: b, size: {w: 3, h: 2}}\n", `takes no "query"`},
		{"thiếu cỡ", replace(", size: {w: 3, h: 2}", ""), "size"},
		{"rộng quá lưới", replace("w: 3", "w: 13"), "size"},
		{"thiếu tên ô", replace("title: P, ", ""), "title"},
		{"of ở ô không phải số", ratio("bar", "* | stats count() as a, count() as b", "b"), "only a number panel"},
		{"of khi câu có by", ratio("number", "* | stats count() as a, count() as b by user.name", "b"), "one \"stats\" without"},
		{"of khi câu không gom", ratio("number", "*", "b"), "one \"stats\" without"},
		{"of không phải cột của câu", ratio("number", "* | stats count() as a, count() as b", "c"), "must return \"c\""},
		{"of là chính cột phần", ratio("number", "* | stats count() as a, count() as b", "a"), "must return \"a\""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := dashboard.Parse([]byte(c.src))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("Parse = %v, muốn lỗi chứa %q", err, c.want)
			}
		})
	}
	if p, err := dashboard.Parse([]byte(ratio("number", "class_uid=3002 | stats count(eval(status_id=2)) as hong, count() as tong", "tong"))); err != nil || p.Panels[0].Of != "tong" {
		t.Errorf("ô tỉ lệ đúng: %v, %+v", err, p.Panels)
	}
	grid, err := dashboard.Parse([]byte("id: a\nname: A\npanels:\n  - {title: Độ phủ, viz: attack, size: {w: 12, h: 4}}\n"))
	if err != nil || grid.Panels[0].Viz != dashboard.VizAttack || grid.Panels[0].Query != "" {
		t.Errorf("ô lưới ATT&CK đúng: %v, %+v", err, grid.Panels)
	}
	p, err := dashboard.Parse([]byte(withVar("{name: m, field: user.name}", "user.name=$m") + "refresh: 5m\n"))
	if err != nil {
		t.Fatalf("tệp đúng: %v", err)
	}
	if p.Refresh != 5*time.Minute || p.Vars[0].Label != "m" || p.Panels[0].Width != 3 {
		t.Errorf("trang = %+v", p)
	}
}

// TestLoad: đọc các tệp *.yaml của một thư mục, bỏ tệp khác, và từ chối mã không khớp tên tệp.
func TestLoad(t *testing.T) {
	file := func(id string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte("id: " + id + "\nname: A\npanels:\n  - {title: P, viz: number, query: '*', size: {w: 3, h: 2}}\n")}
	}
	pages, err := dashboard.Load(fstest.MapFS{"d/b.yaml": file("b"), "d/a.yaml": file("a"), "d/README.md": {Data: []byte("# ghi chú")}}, "d")
	if err != nil || len(pages) != 2 || pages[0].ID != "a" || pages[1].ID != "b" {
		t.Fatalf("Load = %+v, %v", pages, err)
	}
	if _, err := dashboard.Load(fstest.MapFS{"d/a.yaml": file("b")}, "d"); err == nil {
		t.Error("mã khác tên tệp phải lỗi")
	}
	if _, err := dashboard.Load(fstest.MapFS{"d/a.yaml": {Data: []byte("x")}}, "d"); err == nil {
		t.Error("tệp sai phải làm Load lỗi")
	}
}

// TestLoad_Builtin: mọi trang đi kèm bản phát hành đọc được. Ticket 23 thêm trang và bài chạy chúng trên dữ liệu.
func TestLoad_Builtin(t *testing.T) {
	if _, err := dashboard.Load(content.Dashboards, "dashboards"); err != nil {
		t.Fatal(err)
	}
}
