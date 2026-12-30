package sigma

import (
	"archive/zip"
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/url"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Tệp này đọc kho luật SigmaHQ đã ghim (LLD 13 mục 3.4, ADR-0058): một zip nằm trong binary, dịch một lần khi có người
// cần, cộng danh sách luật đã kêu trên mẫu thật. Đọc trong bộ nhớ, không giải ra đĩa, không gọi mạng.

// Ba tệp của kho, đường dẫn tính từ gốc fs.FS của Load.
const (
	pinFile      = "sigma/pin.yaml"
	rulesFile    = "sigma/rules.zip"
	verifiedFile = "sigma/verified.yaml"
)

// Các trần của zip (LLD 13 mục 5). Zip đi cùng binary, nhưng vẫn là dữ liệu của người khác nên mọi thứ lớn theo nó đều
// có trần. Trần một mục là maxRuleBytes.
const (
	maxZipBytes = 16 << 20
	maxZipFiles = 10_000
	// maxReference bằng trần khoá reference của tệp luật và cột rule_reference của cảnh báo.
	maxReference = 500
)

// ruleDirs là các thư mục của bản SigmaHQ có luật để dịch.
var ruleDirs = []string{"rules/", "rules-emerging-threats/", "rules-threat-hunting/"}

// Pin là bản SigmaHQ đã ghim (content/sigma/pin.yaml).
type Pin struct {
	License       string `yaml:"license"`
	LicenseURL    string `yaml:"license_url"`
	Repository    string `yaml:"repository"`
	Release       string `yaml:"release"` // thẻ của bản luật
	Commit        string `yaml:"commit"`  // commit của thẻ đó, ghi vào liên kết của luật
	ArchiveSHA256 string `yaml:"archive_sha256"`
	ZipSHA256     string `yaml:"zip_sha256"`     // của sigma/rules.zip
	SamplesCommit string `yaml:"samples_commit"` // bộ mẫu thật, chỉ sigma-verify tải
	SamplesSHA256 string `yaml:"samples_sha256"` // của zip bộ mẫu
}

// Verified là content/sigma/verified.yaml: những luật đã kêu trên mẫu thật của SigmaHQ. `make sigma-verify` kiểm nó,
// `make sigma-verify-update` viết nó.
type Verified struct {
	License       string   `yaml:"license"`
	SamplesCommit string   `yaml:"samples_commit"`
	Tried         int      `yaml:"tried"` // luật đã dịch có bộ mẫu để thử
	Rules         []string `yaml:"rules"` // mã những luật đã kêu, xếp theo chữ
}

// Entry là một tệp luật của kho: hoặc đã dịch (Skip nil), hoặc không, kèm lý do.
type Entry struct {
	Path      string // đường dẫn trong bản SigmaHQ, như rules/windows/...
	LogSource string // logsource của luật; rỗng khi tệp không đọc được
	Known     bool   // loại log có trong bảng logsources.yaml
	Rule      Rule
	Skip      *Skip
}

// Catalog là kho đã dịch. Không đổi sau Load, nên dùng đồng thời được. Người gọi không được sửa slice nó trả.
type Catalog struct {
	pin      Pin
	verified Verified
	entries  []Entry
	byID     map[string]int // mã luật → vị trí trong entries
	proven   map[string]bool
}

// Load đọc kho ở fsys (content.Sigma) và dịch mọi luật theo sources. Tốn cỡ một giây và vài chục MB cấp phát, nên tiến
// trình gọi một lần khi có người cần (sync.OnceValues ở người gọi), không lúc khởi động.
//
// Một tệp luật không dịch được, quá trần hay hỏng không làm hỏng cả kho: nó thành một Entry có Skip. Lỗi chỉ khi chính
// kho hỏng: thiếu tệp, YAML của pin hay verified sai, zip không đọc được, quá 16 MiB hay quá 10.000 mục.
func Load(fsys fs.FS, sources Sources) (*Catalog, error) {
	c := &Catalog{byID: map[string]int{}, proven: map[string]bool{}}
	if err := readStrict(fsys, pinFile, &c.pin); err != nil {
		return nil, err
	}
	if c.pin.Repository == "" || c.pin.Commit == "" || c.pin.Release == "" {
		return nil, fmt.Errorf("sigma: %s lacks repository, commit or release", pinFile)
	}
	if err := readStrict(fsys, verifiedFile, &c.verified); err != nil {
		return nil, err
	}
	for _, id := range c.verified.Rules {
		c.proven[id] = true
	}

	data, err := readCapped(fsys, rulesFile, maxZipBytes)
	if err != nil {
		return nil, err
	}
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("sigma: read %s: %w", rulesFile, err)
	}
	if len(archive.File) > maxZipFiles {
		return nil, fmt.Errorf("sigma: %s holds %d files, the limit is %d", rulesFile, len(archive.File), maxZipFiles)
	}
	files := slices.Clone(archive.File)
	// Xếp theo tên để tệp thắng khi trùng id không đổi theo thứ tự trong zip.
	slices.SortFunc(files, func(a, b *zip.File) int { return cmp.Compare(a.Name, b.Name) })
	for _, f := range files {
		if !isRule(f.Name) {
			continue
		}
		e := c.translateFile(f, sources)
		if e.Skip == nil {
			if first, dup := c.byID[e.Rule.ID]; dup {
				e.Skip = skipf(ReasonDuplicateID, "%s is already used by %s", e.Rule.ID, c.entries[first].Path)
				e.Rule = Rule{}
			} else {
				c.byID[e.Rule.ID] = len(c.entries)
			}
		}
		c.entries = append(c.entries, e)
	}
	return c, nil
}

// isRule báo name là một tệp luật của kho.
func isRule(name string) bool {
	return strings.HasSuffix(name, ".yml") && slices.ContainsFunc(ruleDirs, func(dir string) bool { return strings.HasPrefix(name, dir) })
}

// translateFile đọc một mục của zip và dịch nó. Mọi lỗi thành Skip của Entry.
func (c *Catalog) translateFile(f *zip.File, sources Sources) Entry {
	e := Entry{Path: f.Name}
	// Cỡ ghi trong zip có thể nói dối, nên đọc qua LimitReader chứ không tin nó.
	rc, err := f.Open()
	if err != nil {
		e.Skip = skipf(ReasonUnreadable, "open: %v", err)
		return e
	}
	defer func() { _ = rc.Close() }() // chỉ đọc: lỗi đóng không làm sai dữ liệu đã đọc
	doc, err := io.ReadAll(io.LimitReader(rc, maxRuleBytes+1))
	switch {
	case err != nil:
		e.Skip = skipf(ReasonUnreadable, "read: %v", err)
		return e
	case len(doc) > maxRuleBytes:
		e.Skip = skipf(ReasonTooLarge, "the file is larger than %d bytes", maxRuleBytes)
		return e
	}
	reference := c.reference(f.Name)
	if len(reference) > maxReference {
		e.Skip = skipf(ReasonAttributionTooLong, "the link to the rule is longer than %d characters", maxReference)
		return e
	}
	rule, from, err := translate(doc, sources, reference)
	if from != (logSource{}) {
		e.LogSource = from.String()
		_, e.Known = sources.find(from)
	}
	if err != nil {
		var skip *Skip
		if !errors.As(err, &skip) {
			skip = skipf(ReasonUnreadable, "%v", err)
		}
		e.Skip = skip
		return e
	}
	e.Rule = rule
	return e
}

// reference là liên kết tới tệp name ở đúng commit đã ghim, để nó không đổi khi SigmaHQ sửa luật.
func (c *Catalog) reference(name string) string {
	segments := strings.Split(name, "/")
	for i, s := range segments {
		segments[i] = url.PathEscape(s)
	}
	return c.pin.Repository + "/blob/" + c.pin.Commit + "/" + strings.Join(segments, "/")
}

// Pin trả bản SigmaHQ đã ghim.
func (c *Catalog) Pin() Pin { return c.pin }

// Entries trả mọi tệp luật của kho, xếp theo đường dẫn.
func (c *Catalog) Entries() []Entry { return c.entries }

// Rule trả luật đã dịch mang mã id.
func (c *Catalog) Rule(id string) (Rule, bool) {
	i, ok := c.byID[id]
	if !ok {
		return Rule{}, false
	}
	return c.entries[i].Rule, true
}

// Verified báo luật mã id đã kêu trên mẫu thật của SigmaHQ (cổng rời nháp của ADR-0058).
func (c *Catalog) Verified(id string) bool { return c.proven[id] }

// Tally đếm luật của một loại log.
type Tally struct {
	LogSource  string
	Total      int
	Translated int
	Reasons    map[Reason]int
}

// Report là số đo của một lần dịch cả kho.
type Report struct {
	Release, Commit string
	Files           int // tệp luật của kho; bằng Translated cộng tổng Reasons
	Translated      int
	Known           int // tệp có loại log trong bảng: mẫu số của ngưỡng 80%
	KnownTranslated int
	Passthrough     int // luật dịch được mà tên trường chưa kiểm
	Reasons         map[Reason]int
	Sources         []Tally // từng loại log có trong bảng, nhiều luật nhất đứng đầu
	Verified, Tried int     // từ verified.yaml
}

// Report đếm kho. Không I/O.
func (c *Catalog) Report() Report {
	r := Report{
		Release: c.pin.Release, Commit: c.pin.Commit, Files: len(c.entries), Reasons: map[Reason]int{},
		Verified: len(c.verified.Rules), Tried: c.verified.Tried,
	}
	sources := map[string]*Tally{}
	for _, e := range c.entries {
		if e.Skip == nil {
			r.Translated++
			if e.Rule.Passthrough {
				r.Passthrough++
			}
		} else {
			r.Reasons[e.Skip.Reason]++
		}
		if !e.Known {
			continue
		}
		r.Known++
		t := sources[e.LogSource]
		if t == nil {
			t = &Tally{LogSource: e.LogSource, Reasons: map[Reason]int{}}
			sources[e.LogSource] = t
		}
		t.Total++
		if e.Skip == nil {
			t.Translated++
			r.KnownTranslated++
		} else {
			t.Reasons[e.Skip.Reason]++
		}
	}
	for _, name := range slices.Sorted(maps.Keys(sources)) {
		r.Sources = append(r.Sources, *sources[name])
	}
	slices.SortStableFunc(r.Sources, func(a, b Tally) int { return cmp.Compare(b.Total, a.Total) })
	return r
}

// readStrict đọc một tệp YAML nhỏ của kho; khoá lạ là lỗi.
func readStrict(fsys fs.FS, name string, into any) error {
	data, err := readCapped(fsys, name, maxZipBytes)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("sigma: read %s: %w", name, err)
	}
	return nil
}

// readCapped đọc tệp name, không quá limit byte.
func readCapped(fsys fs.FS, name string, limit int) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, fmt.Errorf("sigma: %w", err)
	}
	defer func() { _ = f.Close() }() // chỉ đọc
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, fmt.Errorf("sigma: read %s: %w", name, err)
	}
	if len(data) > limit {
		return nil, fmt.Errorf("sigma: %s is larger than %d bytes", name, limit)
	}
	return data, nil
}
