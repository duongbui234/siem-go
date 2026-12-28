// Package detect là luật chạy theo lịch (ADR-0027). Hiện có bộ đọc tệp luật (LLD 04 mục 3.7): một
// tệp YAML một luật, đọc nghiêm ngặt, vì một khoá bị lờ đi hay một luật bị bỏ qua là một điểm mù mà
// người viết tưởng đang được canh.
package detect

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/query"
)

// Các trần của tệp luật (LLD 04 mục 3.7 và 5).
const (
	maxRules     = 200
	maxFileBytes = 64 << 10
	maxNameRunes = 200
	maxEntity    = 2
	minEvery     = 10 * time.Second
	maxEvery     = 24 * time.Hour
	minWindow    = time.Minute
	maxWindow    = 24 * time.Hour
)

// idRe là dạng của id luật. id đi vào khoá cảnh báo và nhãn metric, nên chỉ có ký tự an toàn.
var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// Rule là một luật đã đọc và kiểm. Chỉ đọc sau khi tạo, nên nhiều goroutine dùng chung được.
type Rule struct {
	ID       string // cố định: đổi id là luật mới
	Version  int32  // tăng khi sửa câu truy vấn
	Name     string
	Severity alert.Severity
	Paused   bool          // mode: paused, có mặt trong tệp nhưng không chạy
	Every    time.Duration // cách bao lâu chạy một lần
	Window   time.Duration // độ rộng cửa sổ đếm, số giây chẵn
	Query    string        // nguyên văn trong tệp; đi vào cảnh báo
	Plan     *query.Plan   // Query đã biên dịch; luôn có Stats với một hay hai trường By, chính là thực thể
}

// ruleKeys là các khoá của tệp luật, theo thứ tự báo thiếu. Mỗi khoá đều bắt buộc: không có giá trị
// ngầm nào để người đọc tệp phải đoán.
var ruleKeys = []string{"id", "version", "name", "severity", "mode", "every", "window", "entity", "query"}

// laterKeys là khoá mà ADR-0034 có nói nhưng chưa chạy. Báo riêng để người viết biết nó chưa có tác
// dụng, chứ không phải gõ sai tên.
var laterKeys = map[string]bool{"author": true, "cooldown": true, "technique": true, "tests": true, "dataset": true}

// LoadDir đọc mọi luật trong thư mục dir trên đĩa. Đây là hàm mà siemctl rule validate và target
// jobs cùng dùng, nên tệp qua được lệnh kiểm thì jobs đọc được.
func LoadDir(dir string) ([]Rule, error) {
	// Hỏi trước để thư mục gõ sai ra lỗi nêu đúng đường dẫn, không phải "open .".
	if _, err := os.Stat(dir); err != nil {
		return nil, fmt.Errorf("rules directory: %w", err)
	}
	rules, err := Load(os.DirFS(dir))
	if err != nil {
		return nil, fmt.Errorf("rules in %s:\n%w", dir, err)
	}
	return rules, nil
}

// Load đọc mọi *.yaml ở gốc fsys theo thứ tự tên tệp. Một tệp sai là cả bộ sai: trả mọi chỗ sai của
// mọi tệp (mỗi chỗ một dòng) và không trả luật nào. Thư mục không có luật, tệp .yml và thư mục con
// cũng là lỗi, vì cả ba đều là luật người viết tưởng đang chạy. Tên mở đầu bằng "." bị bỏ qua (tệp
// tạm của trình soạn thảo, thư mục ..data khi Kubernetes gắn ConfigMap).
func Load(fsys fs.FS) ([]Rule, error) {
	entries, err := fs.ReadDir(fsys, ".") // đã sắp theo tên
	if err != nil {
		return nil, fmt.Errorf("read rules directory: %w", err)
	}
	var (
		rules []Rule
		errs  []error
		files int
		seen  = map[string]string{} // id → tệp đã dùng nó
	)
	for _, e := range entries {
		name := e.Name()
		switch {
		case strings.HasPrefix(name, "."):
			continue
		case e.IsDir():
			errs = append(errs, fmt.Errorf("%s: subdirectories are not read, move its rules up", name))
			continue
		case path.Ext(name) == ".yml":
			errs = append(errs, fmt.Errorf("%s: only *.yaml is read, rename it to .yaml", name))
			continue
		case path.Ext(name) != ".yaml":
			continue
		}
		if files++; files > maxRules {
			return nil, fmt.Errorf("more than %d rule files", maxRules)
		}
		data, err := readFile(fsys, name)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		r, err := Parse(name, data)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if other, ok := seen[r.ID]; ok {
			errs = append(errs, fmt.Errorf("%s: id: %q is already used by %s", name, r.ID, other))
			continue
		}
		seen[r.ID] = name
		rules = append(rules, r)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	if len(rules) == 0 {
		return nil, errors.New("no rule files (*.yaml): jobs would watch nothing")
	}
	return rules, nil
}

// readFile đọc tệp name, không quá maxFileBytes byte: một tệp lạ cỡ lớn trong thư mục không được
// làm tiến trình hết bộ nhớ lúc khởi động.
func readFile(fsys fs.FS, name string) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // chỉ đọc: lỗi đóng không làm sai dữ liệu đã đọc
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxFileBytes)
	}
	return data, nil
}

// Parse đọc một tệp luật; file là tên dùng trong lỗi. Mọi chỗ sai được gom lại, mỗi chỗ một dòng
// dạng "tệp:dòng: khoá: sai gì", để người viết sửa một lượt. Không I/O, gọi được đồng thời.
func Parse(file string, data []byte) (Rule, error) {
	root, err := document(data)
	if err != nil {
		return Rule{}, fmt.Errorf("%s: %w", file, err)
	}
	var (
		r      Rule
		entity []string
		errs   []error
		seen   = map[string]int{} // khoá → dòng
	)
	// fail ghi một chỗ sai ở dòng line của khoá key.
	fail := func(line int, key string, err error) {
		errs = append(errs, fmt.Errorf("%s:%d: %s: %w", file, line, key, err))
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		k, v := root.Content[i], root.Content[i+1]
		key := k.Value
		if _, dup := seen[key]; dup {
			fail(k.Line, key, errors.New("duplicate key"))
			continue
		}
		seen[key] = k.Line
		switch {
		case laterKeys[key]:
			fail(k.Line, key, errors.New("not supported yet"))
		case !slices.Contains(ruleKeys, key):
			fail(k.Line, key, errors.New("unknown key"))
		case key == "entity":
			if entity, err = entityNames(v); err != nil {
				fail(k.Line, key, err)
			}
		default:
			if err := r.set(key, v); err != nil {
				fail(k.Line, key, err)
			}
		}
	}
	for _, key := range ruleKeys {
		if _, ok := seen[key]; !ok {
			errs = append(errs, fmt.Errorf("%s: %s: missing", file, key))
		}
	}
	// Thực thể phải đúng danh sách "by": mỗi nhóm đếm được là một thực thể của cảnh báo.
	if r.Plan != nil && entity != nil {
		by := make([]string, len(r.Plan.Stats.By))
		for i, f := range r.Plan.Stats.By {
			by[i] = f.String()
		}
		if !slices.Equal(entity, by) {
			fail(seen["entity"], "entity", fmt.Errorf(`must be the same list as "by" of stats, which is [%s]`, strings.Join(by, ", ")))
		}
	}
	if len(errs) > 0 {
		return Rule{}, errors.Join(errs...)
	}
	return r, nil
}

// document trả đối tượng YAML duy nhất của tệp. Tài liệu thứ hai sau "---" là lỗi chứ không bị bỏ
// qua: người viết nó tưởng có luật thứ hai đang chạy.
func document(data []byte) (*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("file is empty")
		}
		return nil, err
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("file must hold one YAML document")
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("file must be a mapping of keys to values")
	}
	return doc.Content[0], nil
}

// set kiểm giá trị của một khoá vô hướng và đặt trường tương ứng của r. Kiểu YAML phải đúng: "1" là
// chữ chứ không phải số, và bí danh (*a) không được nhận, nên đọc tệp thấy gì là đúng thế.
func (r *Rule) set(key string, v *yaml.Node) error {
	if key == "version" {
		n, err := strconv.ParseInt(v.Value, 10, 32)
		if v.Kind != yaml.ScalarNode || v.ShortTag() != "!!int" || err != nil || n < 1 {
			return errors.New("must be a whole number from 1 to 2147483647")
		}
		r.Version = int32(n)
		return nil
	}
	s, err := str(v)
	if err != nil {
		return err
	}
	switch key {
	case "id":
		if !idRe.MatchString(s) {
			return fmt.Errorf("must match %s", idRe)
		}
		r.ID = s
	case "name":
		if strings.TrimSpace(s) == "" || utf8.RuneCountInString(s) > maxNameRunes || strings.ContainsFunc(s, unicode.IsControl) {
			return fmt.Errorf("must be 1 to %d characters without control characters", maxNameRunes)
		}
		r.Name = s
	case "severity":
		for sev := alert.SeverityInfo; sev <= alert.SeverityCritical; sev++ {
			if s == sev.String() {
				r.Severity = sev
				return nil
			}
		}
		return errors.New("must be info, low, medium, high or critical")
	case "mode":
		switch s {
		case "alert":
		case "paused":
			r.Paused = true
		case "draft", "record":
			return fmt.Errorf("%q is not supported yet, use alert or paused", s)
		default:
			return errors.New("must be alert or paused")
		}
	case "every":
		d, err := time.ParseDuration(s)
		if err != nil || d < minEvery || d > maxEvery {
			return errors.New(`must be a duration from 10s to 24h, such as "1m"`)
		}
		r.Every = d
	case "window":
		d, err := time.ParseDuration(s)
		if err != nil || d < minWindow || d > maxWindow || d%(2*time.Second) != 0 {
			return errors.New(`must be a duration from 1m to 24h with an even number of seconds, such as "5m"`)
		}
		r.Window = d
	case "query":
		return r.setQuery(s)
	}
	return nil
}

// setQuery biên dịch câu truy vấn và kiểm hai điều mà bộ chạy luật dựa vào: câu phải đếm theo nhóm,
// và where sau stats chỉ đòi số đếm đủ lớn.
func (r *Rule) setQuery(s string) error {
	plan, err := query.Compile(s)
	if err != nil {
		return err
	}
	if plan.Earliest != nil || plan.Latest != nil {
		return errors.New("earliest and latest are not allowed in a rule: the window comes from the rule")
	}
	// Bộ chạy luật tính cửa sổ từ bộ lọc và số đếm. Lệnh trên từng dòng và hàm đọc giờ chưa được nó hiểu (LLD 09 quyết
	// định ở đợt luật), nên từ chối lúc nạp thay vì chạy ra kết quả lạ.
	if len(plan.Pre) > 0 || len(plan.Post) > 0 {
		return errors.New(`a rule supports only filters, "where" and "stats": other commands are not available in rules yet`)
	}
	if plan.UsesClock() {
		return errors.New("now, hour, weekday and strftime are not available in a rule yet")
	}
	if plan.Stats == nil {
		return errors.New(`must have a "stats" command, such as: stats count() as n by src_endpoint.ip`)
	}
	// Cảnh báo dựng từ số đếm và các trường by; phép gộp khác và cột unmapped chưa có chỗ trong cảnh báo.
	if !plan.Stats.PlainCount() {
		return errors.New(`a rule supports only "stats count()": other aggregations, top and timechart are not available in rules yet`)
	}
	if slices.ContainsFunc(plan.Stats.By, func(f query.Field) bool { return f >= query.FieldExtra }) {
		return errors.New("a rule cannot group by unmapped fields yet")
	}
	if plan.Having != nil && !onlyGrows(plan.Having) {
		return errors.New(`after stats, "where" may only test the count column with > or >=, without NOT`)
	}
	r.Query, r.Plan = s, plan
	return nil
}

// onlyGrows báo e, một khi đã đúng, thì vẫn đúng khi số đếm tăng. Cửa sổ còn mở được đếm lại nhiều
// lần với số chỉ tăng, nên điều kiện như thế thì cảnh báo đã tạo không bao giờ thành sai (INV-05).
func onlyGrows(e query.Expr) bool {
	var args []query.Expr
	switch n := e.(type) {
	case *query.And:
		args = n.Args
	case *query.Or:
		args = n.Args
	case *query.Compare:
		return n.Field == query.FieldCount && (n.Op == query.OpGt || n.Op == query.OpGe)
	default: // Not
		return false
	}
	return !slices.ContainsFunc(args, func(a query.Expr) bool { return !onlyGrows(a) })
}

// str trả chữ của một giá trị YAML kiểu chuỗi.
func str(v *yaml.Node) (string, error) {
	if v.Kind != yaml.ScalarNode || v.ShortTag() != "!!str" {
		return "", errors.New("must be a string")
	}
	return v.Value, nil
}

// entityNames trả danh sách một hay hai tên trường của khoá entity.
func entityNames(v *yaml.Node) ([]string, error) {
	if v.Kind != yaml.SequenceNode || len(v.Content) < 1 || len(v.Content) > maxEntity {
		return nil, errors.New("must be a list of one or two field names, such as [src_endpoint.ip]")
	}
	names := make([]string, len(v.Content))
	for i, item := range v.Content {
		s, err := str(item)
		if err != nil {
			return nil, err
		}
		names[i] = s
	}
	return names, nil
}
