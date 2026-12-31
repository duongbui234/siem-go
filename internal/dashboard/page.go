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
	maxSource = 64 << 10
	// MaxPanels và MaxVars xuất ra cho form sửa: nó thôi thêm khi đã quá trần một mục, để việc lưu nói được lỗi.
	MaxPanels  = 20
	MaxVars    = 10
	maxName    = 128
	minRefresh = time.Minute
	gridWidth  = 12
	maxHeight  = 8
)

// Viz là cách vẽ một ô.
type Viz string

// Sáu cách vẽ. Năm cách đầu vẽ kết quả của câu trong ô; riêng ô "seen" của trang hồ sơ (PanelSpec.Seen) là bảng không có
// câu. VizAttack thì không có câu: ô là lưới độ phủ ATT&CK (ADR-0059), số của nó tính từ luật đang chạy và trường đã thấy,
// do nơi hiển thị hỏi bàn đọc độ phủ.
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
	// ID là phần đường dẫn của trang trên web và REST. Trang đi kèm: khoá "id" trong tệp. Trang người dùng: mã trang u-… do
	// máy chủ đặt.
	ID string
	// FileID là khoá "id" trong tệp, tên tệp khi xuất. Ở trang đi kèm nó trùng ID; ở trang người dùng nó chỉ là nội dung.
	FileID  string
	Name    string
	Refresh time.Duration // 0: không tự làm mới
	Vars    []Var
	Panels  []PanelSpec
	// Source là tệp nguyên văn: thứ việc xuất và chép đọc.
	Source string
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
	// Broken khác rỗng ở ô của một trang đã lưu mà bản siem-go này không còn biên dịch được: lý do, tiếng Anh. Ô đó hiện
	// lỗi, các ô khác vẫn chạy (LLD 14 mục 6). Trang đi kèm không bao giờ có: tệp sai làm Load lỗi.
	Broken string
	// Seen khác nil là ô đọc lịch sử lần đầu thấy của một biến thay vì chạy câu (LLD 14 mục 3.5); chỉ trang hồ sơ có.
	Seen *SeenSpec
}

// SeenSpec là ô "seen" như tệp khai: tra loại nào, bằng giá trị của biến nào.
type SeenSpec struct {
	Kind query.SeenKind
	Var  string
}

// pageFile là hình của tệp YAML. "omitempty" chỉ làm tệp do form ghi ra gọn; lúc đọc không đổi gì.
type pageFile struct {
	ID      string      `yaml:"id"`
	Name    string      `yaml:"name"`
	Author  string      `yaml:"author,omitempty"`  // ai viết trang; không hiện trên web
	License string      `yaml:"license,omitempty"` // mã SPDX; trang trong content/ buộc phải có (F-22)
	Refresh string      `yaml:"refresh,omitempty"`
	Vars    []varFile   `yaml:"vars,omitempty"`
	Panels  []panelFile `yaml:"panels"`
}

// varFile là một mục của vars.
type varFile struct {
	Name     string `yaml:"name"`
	Label    string `yaml:"label,omitempty"`
	Field    string `yaml:"field"`
	Required bool   `yaml:"required,omitempty"`
}

// panelFile là một mục của panels.
type panelFile struct {
	Title string    `yaml:"title"`
	Viz   string    `yaml:"viz"`
	Query string    `yaml:"query,omitempty"`
	Of    string    `yaml:"of,omitempty"`
	Seen  *seenFile `yaml:"seen,omitempty"`
	Size  sizeFile  `yaml:"size"`
}

// seenFile là khoá "seen" của một ô trang hồ sơ: loại lịch sử (dst_ip, user_ip) và biến mang giá trị cần tra.
type seenFile struct {
	Kind string `yaml:"kind"`
	Var  string `yaml:"var"`
}

// sizeFile là cỡ của một ô trên lưới 12 cột.
type sizeFile struct {
	W int `yaml:"w"`
	H int `yaml:"h"`
}

// PanelError là một ô bị từ chối. Index đếm từ 0, Field là khoá của tệp đang sai ("title", "viz", "size", "query", "of", "seen"),
// để trang sửa đặt câu báo đúng cạnh ô nhập đó.
type PanelError struct {
	Index int
	Field string
	Err   error
}

// Error ghép số ô đếm từ 1 với lý do, như người viết tệp đếm.
func (e *PanelError) Error() string { return fmt.Sprintf("panel %d: %v", e.Index+1, e.Err) }

// Unwrap trả lý do, cho errors.Is và errors.As.
func (e *PanelError) Unwrap() error { return e.Err }

// VarError là một biến bị từ chối. Index đếm từ 0.
type VarError struct {
	Index int
	Err   error
}

// Error trả lý do; lý do đã nêu tên biến.
func (e *VarError) Error() string { return e.Err.Error() }

// Unwrap trả lý do, cho errors.Is và errors.As.
func (e *VarError) Unwrap() error { return e.Err }

var (
	// pageID cũng là phần đường dẫn của trang trên web và REST.
	pageID  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	varName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,31}$`)
)

// Load đọc mọi tệp *.yaml ngay dưới dir của fsys, sắp theo mã trang. Tệp khác (README) được bỏ qua. Một tệp sai làm
// cả Load lỗi: trang đi cùng binary, nên tệp sai là lỗi của bản phát hành và phải lộ lúc khởi động, không phải thành
// một trang lặng lẽ biến mất. Ô "seen" bị từ chối; trang hồ sơ đọc bằng LoadProfiles.
func Load(fsys fs.FS, dir string) ([]Page, error) { return load(fsys, dir, false) }

// LoadProfiles là Load cho thư mục trang hồ sơ: nhận thêm ô "seen" (LLD 14 mục 3.5). Tách thành hàm riêng thay vì một cờ
// trong tệp trang, để mọi đường đọc trang khác, kể cả trang người dùng viết, không thể mở ô này.
func LoadProfiles(fsys fs.FS, dir string) ([]Page, error) { return load(fsys, dir, true) }

// load là phần chung của Load và LoadProfiles; profile cho phép ô "seen".
func load(fsys fs.FS, dir string, profile bool) ([]Page, error) {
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
		page, err := loadFile(fsys, name, profile)
		if err != nil {
			return nil, fmt.Errorf("dashboard page %s: %w", name, err)
		}
		if Reserved(page.ID) {
			// Mã này thuộc về trang người dùng hay một đường của web: trang đi kèm mang nó thì một trong hai bị che.
			return nil, fmt.Errorf("dashboard page %s: id %q is reserved", name, page.ID)
		}
		if page.ID+".yaml" != e.Name() {
			return nil, fmt.Errorf("dashboard page %s: id %q must match the file name", name, page.ID)
		}
		pages = append(pages, page)
	}
	return pages, nil
}

// loadFile đọc tối đa maxSource byte của một tệp rồi parse nó.
func loadFile(fsys fs.FS, name string, profile bool) (Page, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return Page{}, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxSource+1))
	if err != nil {
		return Page{}, err
	}
	return parse(data, profile)
}

// Parse đọc và kiểm một tệp trang. Đọc chặt: khoá lạ, alias (vài dòng alias lồng nhau nở thành hàng tỉ nút), hay hai
// tài liệu trong một tệp đều bị từ chối, vì một khoá gõ sai mà bị bỏ qua là một trang khác với điều người viết muốn. Ô
// "seen" bị từ chối: chỉ trang hồ sơ đi kèm được có nó (LoadProfiles). Trang sai trả câu nói được sai ở đâu; một ô sai
// là *PanelError, một biến sai là *VarError. Dùng đồng thời được.
func Parse(data []byte) (Page, error) { return parse(data, false) }

// parse là Parse với profile nói tệp có phải trang hồ sơ không: đọc chặt, kiểm chặt, và giữ nguyên văn tệp ở Source.
func parse(data []byte, profile bool) (Page, error) {
	file, err := decode(data, true)
	if err != nil {
		return Page{}, err
	}
	p, err := build(file, false, profile)
	if err != nil {
		return Page{}, err
	}
	p.Source = string(data)
	return p, nil
}

// decode đọc data thành pageFile mà chưa kiểm ý nghĩa: cỡ, alias, đúng một tài liệu. strict từ chối cả khoá lạ; trang
// đã lưu được đọc không strict để một bản siem-go cũ (sau khi quay lui) vẫn mở được trang do bản mới ghi.
func decode(data []byte, strict bool) (pageFile, error) {
	var file pageFile
	if len(data) > maxSource {
		return file, fmt.Errorf("file is larger than %d bytes", maxSource)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return file, fmt.Errorf("parse YAML: %w", err)
	}
	if hasAlias(&doc) {
		return file, errors.New("YAML aliases are not allowed")
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(strict)
	if err := dec.Decode(&file); err != nil {
		if errors.Is(err, io.EOF) {
			return file, errors.New("file is empty")
		}
		return file, fmt.Errorf("parse YAML: %w", err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return file, errors.New("file must hold exactly one YAML document")
	}
	return file, nil
}

// hasAlias báo cây n có alias ở đâu đó. Phải hỏi trên cây thô trước khi giải vào struct, vì lúc giải thì alias đã được
// thay bằng thứ nó trỏ tới.
func hasAlias(n *yaml.Node) bool {
	return n.Kind == yaml.AliasNode || slices.ContainsFunc(n.Content, hasAlias)
}

// build kiểm từng phần của tệp và dựng Page. Mỗi câu được biên dịch với mọi biến trống, nên câu sai, "$" đặt sai chỗ
// hay biến không khai lộ ra lúc khởi động chứ không lúc người trực mở trang. profile cho phép ô "seen".
//
// lenient dùng cho trang đã lưu trong PostgreSQL: trang đó đã qua build đúng nghĩa lúc ghi, nên thứ hỏng bây giờ là do
// bản siem-go khác, và hỏng phải ở đúng một ô (LLD 14 mục 6): biến sai bị bỏ (câu nhắc tới nó thì ô đó hỏng), ô sai mang
// Broken, mọi thứ quá trần bị cắt. Không dùng lenient cho thứ người dùng sắp ghi.
func build(f pageFile, lenient, profile bool) (Page, error) {
	p := Page{ID: f.ID, FileID: f.ID, Name: f.Name}
	if !pageID.MatchString(p.ID) && !lenient {
		return Page{}, fmt.Errorf("id %q must be lowercase letters, digits and -", p.ID)
	}
	if err := label("name", p.Name); err != nil && !lenient {
		return Page{}, err
	}
	if f.Refresh != "" {
		d, err := time.ParseDuration(f.Refresh)
		switch {
		case err == nil && d >= minRefresh && d%time.Second == 0:
			p.Refresh = d
		case !lenient:
			return Page{}, fmt.Errorf("refresh %q must be at least %s, in whole seconds", f.Refresh, minRefresh)
		}
	}
	if len(f.Vars) > MaxVars {
		if !lenient {
			return Page{}, fmt.Errorf("more than %d variables", MaxVars)
		}
		f.Vars = f.Vars[:MaxVars]
	}
	empty := map[string]string{}
	for i, v := range f.Vars {
		out, err := buildVar(v)
		if err == nil {
			if _, dup := empty[out.Name]; dup {
				err = fmt.Errorf("variable %q is declared twice", out.Name)
			}
		}
		if err != nil {
			if lenient {
				continue
			}
			return Page{}, &VarError{Index: i, Err: err}
		}
		empty[out.Name] = ""
		p.Vars = append(p.Vars, out)
	}
	if len(f.Panels) == 0 || len(f.Panels) > MaxPanels {
		if !lenient {
			return Page{}, fmt.Errorf("a page has 1 to %d panels", MaxPanels)
		}
		f.Panels = f.Panels[:min(len(f.Panels), MaxPanels)]
	}
	required := p.RequiredVars()
	for i, pf := range f.Panels {
		var (
			spec  PanelSpec
			field string
			err   error
		)
		if pf.Seen != nil {
			field = "seen"
			spec, err = buildSeenPanel(pf, p.Vars, profile)
		} else {
			spec, field, err = buildPanel(pf, empty, required)
		}
		if err != nil {
			if !lenient {
				return Page{}, &PanelError{Index: i, Field: field, Err: err}
			}
			spec = PanelSpec{
				Title: pf.Title, Viz: Viz(pf.Viz), Query: strings.TrimSpace(pf.Query), Of: pf.Of,
				Width: min(max(pf.Size.W, 1), gridWidth), Height: min(max(pf.Size.H, 1), maxHeight), Broken: err.Error(),
			}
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
// những biến trong đó được đứng bất cứ đâu. Lỗi đi cùng khoá đang sai, cho PanelError.
func buildPanel(f panelFile, vars map[string]string, required []string) (PanelSpec, string, error) {
	if err := label("title", f.Title); err != nil {
		return PanelSpec{}, "title", err
	}
	viz := Viz(f.Viz)
	switch viz {
	case VizNumber, VizLine, VizBar, VizTable, VizMap, VizAttack:
	default:
		return PanelSpec{}, "viz", fmt.Errorf("viz %q must be number, line, bar, table, map or attack", f.Viz)
	}
	if f.Size.W < 1 || f.Size.W > gridWidth || f.Size.H < 1 || f.Size.H > maxHeight {
		return PanelSpec{}, "size", fmt.Errorf("size needs w from 1 to %d and h from 1 to %d", gridWidth, maxHeight)
	}
	q := strings.TrimSpace(f.Query)
	// Lưới ATT&CK không tính từ một câu. Nhận câu rồi bỏ qua thì người viết tưởng lưới đã lọc theo câu đó.
	if viz == VizAttack {
		if q != "" || f.Of != "" {
			return PanelSpec{}, "query", errors.New(`viz "attack" takes no "query" and no "of"`)
		}
		return PanelSpec{Title: f.Title, Viz: viz, Width: f.Size.W, Height: f.Size.H}, "", nil
	}
	plan, err := query.CompileWith(q, vars, required...)
	if err != nil {
		return PanelSpec{}, "query", fmt.Errorf("query: %w", err)
	}
	// Trang dùng chung một kết quả cho người cùng phạm vi nguồn, không xét quyền xem luật, và chưa đọc bảng tra (TD-95).
	if len(plan.TableNames()) > 0 {
		return PanelSpec{}, "query", errors.New(`query: a dashboard panel cannot use "lookup" or "inputlookup" yet`)
	}
	if f.Of != "" {
		if err := checkRatio(viz, plan, f.Of); err != nil {
			return PanelSpec{}, "of", fmt.Errorf("of: %w", err)
		}
	}
	return PanelSpec{Title: f.Title, Viz: viz, Query: q, Of: f.Of, Width: f.Size.W, Height: f.Size.H}, "", nil
}

// seenVarFields là những trường mà biến của ô "seen" loại đó được khai, để giá trị người xem gõ đã được kiểm đúng kiểu.
var seenVarFields = map[query.SeenKind][]query.Field{
	query.SeenDstIP:  {query.FieldSrcIP, query.FieldDstIP},
	query.SeenUserIP: {query.FieldUserName},
}

// buildSeenPanel kiểm một ô "seen": chỉ ở trang hồ sơ, vẽ bảng, không có câu, loại là dst_ip hay user_ip, và biến đã khai
// bắt buộc (biến trống thì không có gì để tra) mang trường hợp với loại. Cỡ và tên kiểm như mọi ô.
func buildSeenPanel(f panelFile, vars []Var, profile bool) (PanelSpec, error) {
	if !profile {
		return PanelSpec{}, errors.New(`"seen" is only for the profile pages that ship with siem-go`)
	}
	if err := label("title", f.Title); err != nil {
		return PanelSpec{}, err
	}
	if Viz(f.Viz) != VizTable || strings.TrimSpace(f.Query) != "" || f.Of != "" {
		return PanelSpec{}, errors.New(`a "seen" panel has viz "table" and takes no "query" and no "of"`)
	}
	if f.Size.W < 1 || f.Size.W > gridWidth || f.Size.H < 1 || f.Size.H > maxHeight {
		return PanelSpec{}, fmt.Errorf("size needs w from 1 to %d and h from 1 to %d", gridWidth, maxHeight)
	}
	var kind query.SeenKind
	for k := range seenVarFields {
		if k.String() == f.Seen.Kind {
			kind = k
		}
	}
	if kind == 0 {
		return PanelSpec{}, fmt.Errorf(`seen: kind %q must be dst_ip or user_ip`, f.Seen.Kind)
	}
	i := slices.IndexFunc(vars, func(v Var) bool { return v.Name == f.Seen.Var })
	if i < 0 || !vars[i].Required || !slices.Contains(seenVarFields[kind], vars[i].Field) {
		return PanelSpec{}, fmt.Errorf("seen: var %q must be a required variable whose field fits %s", f.Seen.Var, kind)
	}
	return PanelSpec{
		Title: f.Title, Viz: VizTable, Width: f.Size.W, Height: f.Size.H,
		Seen: &SeenSpec{Kind: kind, Var: f.Seen.Var},
	}, nil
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
