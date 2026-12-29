package monitor_test

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Tệp này đọc chính mã của siem-go bằng go/ast, để ba thứ không lệch nhau dần: báo động có trong mã, bài làm nó kêu, và bảng mà người vận hành đọc.

// sourceFile là một tệp Go đã phân tích.
type sourceFile struct {
	path string // từ gốc repo
	pkg  string // thư mục
	test bool
	*ast.File
}

// parseRepo đọc mọi tệp Go dưới internal, kể cả test có build tag: parser không nhìn build tag.
func parseRepo(t *testing.T) []sourceFile {
	t.Helper()
	const root = "../.."
	var out []sourceFile
	set := token.NewFileSet()
	err := filepath.WalkDir(filepath.Join(root, "internal"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		f, err := parser.ParseFile(set, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		out = append(out, sourceFile{rel, filepath.Dir(rel), strings.HasSuffix(path, "_test.go"), f})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// literal trả giá trị của một hằng chuỗi viết thẳng.
func literal(e ast.Expr) (string, bool) {
	b, ok := e.(*ast.BasicLit)
	if !ok || b.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(b.Value)
	return s, err == nil
}

// stringsIn trả mọi hằng chuỗi nằm trong n.
func stringsIn(n ast.Node) (out []string) {
	ast.Inspect(n, func(n ast.Node) bool {
		if e, ok := n.(ast.Expr); ok {
			if s, ok := literal(e); ok {
				out = append(out, s)
			}
		}
		return true
	})
	return out
}

// constants trả các hằng chuỗi khai ở mức gói, theo thư mục rồi tên.
func constants(files []sourceFile) map[string]map[string]ast.Expr {
	out := map[string]map[string]ast.Expr{}
	for _, f := range files {
		if f.test {
			continue
		}
		if out[f.pkg] == nil {
			out[f.pkg] = map[string]ast.Expr{}
		}
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, s := range g.Specs {
				v := s.(*ast.ValueSpec)
				for i, name := range v.Names {
					if i < len(v.Values) {
						out[f.pkg][name.Name] = v.Values[i]
					}
				}
			}
		}
	}
	return out
}

// resolve trả phần đầu biết được của một khoá: "rule-late:" + s.ID cho "rule-late:". ok là false khi khoá tới từ một biến.
func resolve(e ast.Expr, names map[string]ast.Expr) (string, bool) {
	if s, ok := literal(e); ok {
		return s, true
	}
	switch e := e.(type) {
	case *ast.BinaryExpr:
		left, ok := resolve(e.X, names)
		if right, more := resolve(e.Y, names); ok && more {
			return left + right, true
		}
		return left, ok
	case *ast.Ident:
		if v, ok := names[e.Name]; ok {
			return resolve(v, names)
		}
	}
	return "", false
}

// indirect là những chỗ khoá đi qua một biến, nên phải khai tay ở đây: tệp, rồi các khoá mà nó mang được. Bài vẫn kiểm từng khoá có thật trong gói đó.
var indirect = map[string][]string{
	"internal/reconcile/check.go": {"reconcile-excused-"}, // Sprintf, vì có số partition
	"internal/monitor/burn.go":    {"ingest-failing", "search-late"},
	"internal/archive/audit.go":   {"archive-missing", "archive-tampered"},
	"internal/app/jobs.go":        {"retention-ttl", "retention-class-"},                                             // khoá do internal/retention đặt
	"internal/detect/check.go":    {"rule-late:", "rule-disabled:", "rule-matcher:", "rule-uncovered:", "rule-gap:"}, // group ghép thêm "many"
}

// alarmKeys trả khoá của mọi sự cố mà mã có thể tạo, cùng tệp tạo nó. Khoá có phần thay đổi thì dừng ở dấu hai chấm hay gạch nối
// đứng trước phần đó. Sự cố được viết ở dạng lease.Problem, hay audit.ExportProblem: gói audit không import được lease nên nó
// có kiểu riêng cùng ba trường, và app đổi kiểu. Thêm một kiểu như thế ở gói khác thì phải thêm vào isProblem, nếu không báo
// động của gói đó không được canh.
func alarmKeys(t *testing.T, files []sourceFile) map[string]string {
	t.Helper()
	names, out := constants(files), map[string]string{}
	isProblem := func(e ast.Expr) bool {
		if id, ok := e.(*ast.Ident); ok {
			return id.Name == "ExportProblem" // viết ngay trong gói audit
		}
		s, ok := e.(*ast.SelectorExpr)
		if !ok || s.Sel.Name != "Problem" {
			return false
		}
		x, ok := s.X.(*ast.Ident)
		return ok && x.Name == "lease"
	}
	for _, f := range files {
		if f.test {
			continue
		}
		one := func(lit *ast.CompositeLit) {
			for _, e := range lit.Elts {
				kv, ok := e.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				if name, ok := kv.Key.(*ast.Ident); !ok || name.Name != "Key" {
					continue
				}
				if key, ok := resolve(kv.Value, names[f.pkg]); ok {
					out[strings.TrimSuffix(key, "many")] = f.path // tin gom là cùng một báo động
				} else if indirect[f.path] == nil {
					t.Errorf("%s tạo một sự cố mà bài này không đọc được khoá: thêm tệp đó vào indirect", f.path)
				}
			}
		}
		ast.Inspect(f.File, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if isProblem(lit.Type) {
				one(lit)
			}
			if list, ok := lit.Type.(*ast.ArrayType); ok && isProblem(list.Elt) {
				for _, e := range lit.Elts {
					if inner, ok := e.(*ast.CompositeLit); ok && inner.Type == nil {
						one(inner)
					}
				}
			}
			return true
		})
	}
	for path, keys := range indirect {
		for _, k := range keys {
			out[k] = path
		}
	}
	return out
}

// waitedFor trả mọi chuỗi mà bài diễn tập đưa cho waitSent, tức là những khoá nó thật sự chờ thành tin. Chỉ đếm chuỗi ở đó chứ
// không đếm mọi chuỗi trong tệp: nêu tên một khoá chưa phải là làm nó kêu.
func waitedFor(file *ast.File) []string {
	var out []string
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if method, ok := call.Fun.(*ast.SelectorExpr); !ok || method.Sel.Name != "waitSent" {
			return true
		}
		for _, arg := range call.Args {
			if lit, ok := arg.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if value, err := strconv.Unquote(lit.Value); err == nil {
					out = append(out, value)
				}
			}
		}
		return true
	})
	return out
}

// TestAlarms_EveryOneCanFire: mỗi sự cố mà siem-go biết báo phải có ba thứ. Một bài thử nêu đúng khoá đó; một kịch bản trong bài
// diễn tập (internal/e2e/drill_test.go) chờ tin của nó; và một dòng trong docs/van-hanh/bao-dong.md nói nó nghĩa là gì, làm gì,
// và làm sao cho nó kêu thử. Thêm một báo động mà quên một trong ba thì đỏ: báo động chưa ai thấy kêu bao giờ thì không biết nó
// có kêu được không. Bài diễn tập không được tính vào điều kiện đầu: nó bị bỏ qua khi chạy test thường, nên tính nó thì xoá bài
// thử thật của một báo động cũng không ai biết.
func TestAlarms_EveryOneCanFire(t *testing.T) {
	t.Parallel()
	files := parseRepo(t)
	keys := alarmKeys(t, files)
	if len(keys) < 25 {
		t.Fatalf("chỉ đọc được %d khoá: %v; bài này đang nhìn sai chỗ", len(keys), slices.Sorted(maps.Keys(keys)))
	}
	tested, drilled := map[string]bool{}, map[string]bool{}
	mark := func(into map[string]bool, texts []string) {
		for _, s := range texts {
			for key := range keys {
				if strings.Contains(s, key) {
					into[key] = true
				}
			}
		}
	}
	for _, f := range files {
		switch {
		case !f.test || strings.HasSuffix(f.path, "monitor/alarms_test.go"):
		case strings.HasSuffix(f.path, "e2e/drill_test.go"):
			mark(drilled, waitedFor(f.File))
		default:
			mark(tested, stringsIn(f.File))
		}
	}
	page, err := os.ReadFile("../../docs/van-hanh/bao-dong.md")
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]bool{}
	for _, m := range regexp.MustCompile("(?m)^\\| `([a-z:-]+)").FindAllStringSubmatch(string(page), -1) {
		rows[m[1]] = true
	}
	for _, key := range slices.Sorted(maps.Keys(keys)) {
		if !tested[key] {
			t.Errorf("%s (%s): không bài nào nêu khoá này, nên không biết nó có kêu được không", key, keys[key])
		}
		if !drilled[key] {
			t.Errorf("%s (%s): bài diễn tập không có kịch bản nào chờ tin của khoá này (internal/e2e/drill_test.go)", key, keys[key])
		}
		if !rows[key] {
			t.Errorf("%s (%s): thiếu dòng trong docs/van-hanh/bao-dong.md", key, keys[key])
		}
	}
	for row := range rows {
		if _, ok := keys[row]; !ok {
			t.Errorf("docs/van-hanh/bao-dong.md nói về %s, mà mã không còn báo nó", row)
		}
	}
}

// metricName tìm tên số đo trong một biểu thức PromQL hay một hằng chuỗi.
var metricName = regexp.MustCompile(`\bsiem_[a-z0-9_]+`)

// TestDashboards_MetricsExist: mọi tên số đo trong bảng Grafana và trong tệp luật Prometheus mẫu đều có trong mã. Đổi tên một số đo mà quên bảng thì ô đó trống mãi, và ô trống trông y như "không có gì hỏng".
func TestDashboards_MetricsExist(t *testing.T) {
	t.Parallel()
	known := map[string]bool{}
	for _, f := range parseRepo(t) {
		if f.test {
			continue
		}
		all := stringsIn(f.File)
		for _, s := range all {
			if metricName.FindString(s) != s {
				continue
			}
			known[s] = true
			if strings.HasSuffix(s, "_") { // tên ghép: "siem_queue_" + name
				for _, rest := range all {
					known[s+rest] = true
				}
			}
		}
	}
	used := map[string][]string{}
	paths, err := filepath.Glob("../../deploy/lab/grafana/dashboards/*.json")
	if err != nil || len(paths) == 0 {
		t.Fatalf("không có bảng nào: %v", err)
	}
	for _, path := range append(paths, "../../deploy/lab/prometheus-rules.yml") {
		raw, err := os.ReadFile(path) //nolint:gosec // G304: tệp trong repo
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(path, ".json") && !json.Valid(raw) {
			t.Errorf("%s không phải JSON", path)
		}
		for _, name := range metricName.FindAllString(string(raw), -1) {
			used[name] = append(used[name], filepath.Base(path))
		}
	}
	if len(used) < 15 {
		t.Fatalf("chỉ thấy %d số đo trong bảng: %v", len(used), used)
	}
	for _, name := range slices.Sorted(maps.Keys(used)) {
		base := name
		for _, suffix := range []string{"_bucket", "_sum", "_count"} { // histogram ra ba chuỗi
			base = strings.TrimSuffix(base, suffix)
		}
		if !known[name] && !known[base] {
			t.Errorf("%s dùng %s, mà mã không có số đo đó", strings.Join(slices.Compact(used[name]), ", "), name)
		}
	}
}
