// Package dashboard là trang dashboard: đọc tệp trang, chạy mỗi ô như một câu tìm thường ở làn nền, và dùng chung kết
// quả giữa những người có cùng quyền (LLD 11b mục 2). Không đọc kho theo đường riêng: mọi ô đi qua search.Reader.
package dashboard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/siem-go/internal/query"
)

// Trần của một tệp trang (LLD 11b mục 2.8).
const (
	maxSource  = 64 << 10
	maxPanels  = 20
	maxVars    = 10
	maxName    = 128
	minRefresh = time.Minute
	gridWidth  = 12
	maxHeight  = 8
)

// Viz là cách vẽ một ô.
type Viz string

// Sáu cách vẽ. Năm cách đầu vẽ kết quả của câu trong ô. VizAttack thì không có câu: ô là lưới độ phủ ATT&CK
// (ADR-0059), số của nó tính từ luật đang chạy và trường đã thấy, do nơi hiển thị hỏi bàn đọc độ phủ.
const (
	VizNumber Viz = "number"
	VizLine   Viz = "line"
	VizBar    Viz = "bar"
	VizTable  Viz = "table"
	VizMap    Viz = "map"
	VizAttack Viz = "attack"
)

// Page là một trang đã đọc và kiểm. Không đổi sau khi Load, nên nhiều goroutine dùng chung được.
type Page struct {
	ID      string
	Name    string
	Refresh time.Duration // 0: không tự làm mới
	Vars    []Var
	Panels  []PanelSpec
}

// Var là một biến chọn ở đầu trang. Label là chữ trang dùng khi biến trống ("mọi máy"); Field là trường mà giá trị phải
// hợp lệ. Required: biến trống thì không ô nào chạy, thay vì nghĩa là "mọi" (trang hồ sơ, ADR-0059).
type Var struct {
	Name     string
	Label    string
	Field    query.Field
	Required bool
}

// PanelSpec là một ô như tệp khai: câu, cách vẽ, và chỗ nó chiếm trên lưới 12 cột.
type PanelSpec struct {
	Title string
	Viz   Viz
	Query string
	// Of, khi khác rỗng, làm ô số thành ô tỉ lệ: cột đầu chia cho cột tên Of, và trang ghi cả hai số (cỡ mẫu).
	Of     string
	Width  int
	Height int
}

// pageFile là hình của tệp YAML.
type pageFile struct {
	ID      string      `yaml:"id"`
	Name    string      `yaml:"name"`
	Author  string      `yaml:"author"`  // ai viết trang; không hiện trên web
	License string      `yaml:"license"` // mã SPDX; trang trong content/ buộc phải có (F-22)
	Refresh string      `yaml:"refresh"`
	Vars    []varFile   `yaml:"vars"`
	Panels  []panelFile `yaml:"panels"`
}

// varFile là một mục của vars.
type varFile struct {
	Name     string `yaml:"name"`
	Label    string `yaml:"label"`
	Field    string `yaml:"field"`
	Required bool   `yaml:"required"`
}

// panelFile là một mục của panels.
type panelFile struct {
	Title string `yaml:"title"`
	Viz   string `yaml:"viz"`
	Query string `yaml:"query"`
	Of    string `yaml:"of"`
	Size  struct {
		W int `yaml:"w"`
		H int `yaml:"h"`
	} `yaml:"size"`
}

var (
	// pageID cũng là phần đường dẫn của trang trên web và REST.
	pageID  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	varName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,31}$`)
)

// Load đọc mọi tệp *.yaml ngay dưới dir của fsys, sắp theo mã trang. Tệp khác (README) được bỏ qua. Một tệp sai làm
// cả Load lỗi: trang đi cùng binary, nên tệp sai là lỗi của bản phát hành và phải lộ lúc khởi động, không phải thành
// một trang lặng lẽ biến mất.
func Load(fsys fs.FS, dir string) ([]Page, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("read dashboard pages: %w", err)
	}
	var pages []Page
	for _, e := range entries { // ReadDir đã sắp theo tên, và tên trùng mã trang
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		name := path.Join(dir, e.Name())
		page, err := loadFile(fsys, name)
		if err != nil {
			return nil, fmt.Errorf("dashboard page %s: %w", name, err)
		}
		if page.ID+".yaml" != e.Name() {
			return nil, fmt.Errorf("dashboard page %s: id %q must match the file name", name, page.ID)
		}
		pages = append(pages, page)
	}
	return pages, nil
}

// loadFile đọc tối đa maxSource byte của một tệp rồi Parse nó.
func loadFile(fsys fs.FS, name string) (Page, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return Page{}, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxSource+1))
	if err != nil {
		return Page{}, err
	}
	return Parse(data)
}

// Parse đọc và kiểm một tệp trang. Đọc chặt: khoá lạ, alias (vài dòng alias lồng nhau nở thành hàng tỉ nút), hay hai
// tài liệu trong một tệp đều bị từ chối, vì một khoá gõ sai mà bị bỏ qua là một trang khác với điều người viết muốn.
func Parse(data []byte) (Page, error) {
	if len(data) > maxSource {
		return Page{}, fmt.Errorf("file is larger than %d bytes", maxSource)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return Page{}, fmt.Errorf("parse YAML: %w", err)
	}
	if hasAlias(&doc) {
		return Page{}, errors.New("YAML aliases are not allowed")
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var file pageFile
	if err := dec.Decode(&file); err != nil {
		if errors.Is(err, io.EOF) {
			return Page{}, errors.New("file is empty")
		}
		return Page{}, fmt.Errorf("parse YAML: %w", err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return Page{}, errors.New("file must hold exactly one YAML document")
	}
	return build(file)
}

// hasAlias báo cây n có alias ở đâu đó. Phải hỏi trên cây thô trước khi giải vào struct, vì lúc giải thì alias đã được
// thay bằng thứ nó trỏ tới.
func hasAlias(n *yaml.Node) bool {
	return n.Kind == yaml.AliasNode || slices.ContainsFunc(n.Content, hasAlias)
}

// build kiểm từng phần của tệp và dựng Page. Mỗi câu được biên dịch với mọi biến trống, nên câu sai, "$" đặt sai chỗ
// hay biến không khai lộ ra lúc khởi động chứ không lúc người trực mở trang.
func build(f pageFile) (Page, error) {
	p := Page{ID: f.ID, Name: f.Name}
	if !pageID.MatchString(p.ID) {
		return Page{}, fmt.Errorf("id %q must be lowercase letters, digits and -", p.ID)
	}
	if err := label("name", p.Name); err != nil {
		return Page{}, err
	}
	if f.Refresh != "" {
		d, err := time.ParseDuration(f.Refresh)
		if err != nil || d < minRefresh || d%time.Second != 0 {
			return Page{}, fmt.Errorf("refresh %q must be at least %s, in whole seconds", f.Refresh, minRefresh)
		}
		p.Refresh = d
	}
	if len(f.Vars) > maxVars {
		return Page{}, fmt.Errorf("more than %d variables", maxVars)
	}
	empty := map[string]string{}
	for _, v := range f.Vars {
		out, err := buildVar(v)
		if err != nil {
			return Page{}, err
		}
		if _, dup := empty[out.Name]; dup {
			return Page{}, fmt.Errorf("variable %q is declared twice", out.Name)
		}
		empty[out.Name] = ""
		p.Vars = append(p.Vars, out)
	}
	if len(f.Panels) == 0 || len(f.Panels) > maxPanels {
		return Page{}, fmt.Errorf("a page has 1 to %d panels", maxPanels)
	}
	required := p.RequiredVars()
	for i, pf := range f.Panels {
		spec, err := buildPanel(pf, empty, required)
		if err != nil {
			return Page{}, fmt.Errorf("panel %d: %w", i+1, err)
		}
		p.Panels = append(p.Panels, spec)
	}
	return p, nil
}

// buildVar kiểm một biến. Trường phải là trường của sự kiện; "count" và "time" FieldByName không trả.
func buildVar(v varFile) (Var, error) {
	if !varName.MatchString(v.Name) {
		return Var{}, fmt.Errorf("variable name %q must be lowercase letters, digits and _", v.Name)
	}
	field, ok := query.FieldByName(v.Field)
	if !ok {
		return Var{}, fmt.Errorf("variable %q: %q is not an event field", v.Name, v.Field)
	}
	if v.Label == "" {
		v.Label = v.Name
	}
	if err := label("label", v.Label); err != nil {
		return Var{}, err
	}
	return Var{Name: v.Name, Label: v.Label, Field: field, Required: v.Required}, nil
}

// RequiredVars trả tên các biến bắt buộc của trang, theo thứ tự khai; query cho chúng đứng cả dưới OR. Mọi chỗ biên dịch
// câu của một trang (nạp tệp, xem trang, tìm trang đọc một trường) phải đưa danh sách này cho query.CompileWith, không thì
// câu có biến dưới OR bị từ chối.
func (p Page) RequiredVars() []string {
	var out []string
	for _, v := range p.Vars {
		if v.Required {
			out = append(out, v.Name)
		}
	}
	return out
}

// buildPanel kiểm một ô. vars là mọi biến của trang với giá trị rỗng, để CompileWith kiểm được chỗ đặt "$"; required là
// những biến trong đó được đứng bất cứ đâu.
func buildPanel(f panelFile, vars map[string]string, required []string) (PanelSpec, error) {
	if err := label("title", f.Title); err != nil {
		return PanelSpec{}, err
	}
	viz := Viz(f.Viz)
	switch viz {
	case VizNumber, VizLine, VizBar, VizTable, VizMap, VizAttack:
	default:
		return PanelSpec{}, fmt.Errorf("viz %q must be number, line, bar, table, map or attack", f.Viz)
	}
	if f.Size.W < 1 || f.Size.W > gridWidth || f.Size.H < 1 || f.Size.H > maxHeight {
		return PanelSpec{}, fmt.Errorf("size needs w from 1 to %d and h from 1 to %d", gridWidth, maxHeight)
	}
	q := strings.TrimSpace(f.Query)
	// Lưới ATT&CK không tính từ một câu. Nhận câu rồi bỏ qua thì người viết tưởng lưới đã lọc theo câu đó.
	if viz == VizAttack {
		if q != "" || f.Of != "" {
			return PanelSpec{}, errors.New(`viz "attack" takes no "query" and no "of"`)
		}
		return PanelSpec{Title: f.Title, Viz: viz, Width: f.Size.W, Height: f.Size.H}, nil
	}
	plan, err := query.CompileWith(q, vars, required...)
	if err != nil {
		return PanelSpec{}, fmt.Errorf("query: %w", err)
	}
	// Trang dùng chung một kết quả cho người cùng phạm vi nguồn, không xét quyền xem luật, và chưa đọc bảng tra (TD-95).
	if len(plan.TableNames()) > 0 {
		return PanelSpec{}, errors.New(`query: a dashboard panel cannot use "lookup" or "inputlookup" yet`)
	}
	if f.Of != "" {
		if err := checkRatio(viz, plan, f.Of); err != nil {
			return PanelSpec{}, fmt.Errorf("of: %w", err)
		}
	}
	return PanelSpec{Title: f.Title, Viz: viz, Query: q, Of: f.Of, Width: f.Size.W, Height: f.Size.H}, nil
}

// checkRatio kiểm một ô tỉ lệ: là ô số, câu ra một dòng (stats không "by"), và có cột of khác cột đầu. Câu được chạy
// trên kho rỗng để hỏi tên cột, vì tên đó do cả lệnh sau stats quyết; chạy vậy rẻ và không đụng kho thật.
func checkRatio(viz Viz, plan *query.Plan, of string) error {
	if viz != VizNumber {
		return errors.New("only a number panel takes a whole to divide by")
	}
	if plan.Stats == nil || plan.Stats.Cmd != query.GatherStats || len(plan.Stats.By) > 0 {
		return errors.New(`the query must be one "stats" without "by", so that it returns one row`)
	}
	now := time.Unix(0, 0).UTC().Add(48 * time.Hour)
	r := plan.Range(query.TimeRange{From: now.Add(-24 * time.Hour), To: now}, now)
	t, err := query.Run(context.Background(), query.Store{Scanner: noEvents{}}, plan, r, query.AllSources(), query.DefaultLimits())
	if err != nil {
		return fmt.Errorf("the query does not run: %w", err)
	}
	if i := slices.Index(t.Columns, of); i < 1 {
		return fmt.Errorf("the query must return %q after the part it is the whole of; it returns %s", of, strings.Join(t.Columns, ", "))
	}
	return nil
}

// noEvents là kho không có sự kiện nào, chỉ để hỏi một câu trả những cột gì.
type noEvents struct{}

// Scan không trả dòng nào.
func (noEvents) Scan(context.Context, query.ScanPlan) iter.Seq2[query.Row, error] {
	return func(func(query.Row, error) bool) {}
}

// label kiểm một chữ hiện trên trang: có, ngắn, không ký tự điều khiển. what là tên khoá cho câu lỗi.
func label(what, s string) error {
	if strings.TrimSpace(s) == "" || len(s) > maxName || !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) {
		return fmt.Errorf("%s must be 1 to %d bytes of text without control characters", what, maxName)
	}
	return nil
}
