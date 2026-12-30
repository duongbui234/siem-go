package sigma_test

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/normalize/decl"
	"github.com/duongbui234/siem-go/internal/sigma"
)

// shipped nạp kho đi kèm một lần cho mọi test của gói: dịch cả kho tốn cỡ vài giây dưới -race.
var shipped = sync.OnceValues(func() (*sigma.Catalog, error) {
	sources, err := sigma.Builtin()
	if err != nil {
		return nil, err
	}
	return sigma.Load(content.Sigma, sources)
})

// catalog trả kho đi kèm, hỏng thì dừng test.
func catalog(t *testing.T) *sigma.Catalog {
	t.Helper()
	c, err := shipped()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	return c
}

// ruleFiles đếm tệp luật trong zip đã ghim, bằng phép đếm riêng của test để không tin lại chính Load.
func ruleFiles(t *testing.T) []string {
	t.Helper()
	data, err := fs.ReadFile(content.Sigma, "sigma/rules.zip")
	if err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range archive.File {
		if strings.HasPrefix(f.Name, "rules") && strings.HasSuffix(f.Name, ".yml") {
			names = append(names, f.Name)
		}
	}
	slices.Sort(names)
	return names
}

// TestSigma_ReasonForEverySkip: mỗi tệp luật của kho đúng một lần, hoặc đã dịch hoặc có lý do; số dịch cộng số bỏ bằng
// tổng (kế hoạch 3B mục 3B.7).
func TestSigma_ReasonForEverySkip(t *testing.T) {
	t.Parallel()
	c := catalog(t)
	want := ruleFiles(t)
	var got []string
	translated, skipped := 0, 0
	for _, e := range c.Entries() {
		got = append(got, e.Path)
		switch {
		case e.Skip == nil:
			translated++
			if e.Rule.ID == "" || e.Rule.Query == "" || len(e.Rule.YAML) == 0 {
				t.Errorf("%s: translated without id, query or file", e.Path)
			}
		case e.Skip.Reason == "" || e.Skip.Detail == "":
			t.Errorf("%s: skipped without a reason: %v", e.Path, e.Skip)
		default:
			skipped++
			if e.Rule.ID != "" {
				t.Errorf("%s: skipped and translated at once", e.Path)
			}
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("Entries() lists %d files, the archive holds %d rule files", len(got), len(want))
	}
	r := c.Report()
	reasons := 0
	for _, n := range r.Reasons {
		reasons += n
	}
	if r.Translated != translated || reasons != skipped || r.Translated+reasons != r.Files || r.Files != len(want) {
		t.Errorf("Report() = %d translated + %d skipped of %d files, counted %d + %d of %d",
			r.Translated, reasons, r.Files, translated, skipped, len(want))
	}
	perSource, known := 0, 0
	for _, s := range r.Sources {
		n := s.Translated
		for _, k := range s.Reasons {
			n += k
		}
		if n != s.Total {
			t.Errorf("%s: %d translated and skipped of %d", s.LogSource, n, s.Total)
		}
		perSource += s.Translated
		known += s.Total
	}
	if perSource != r.KnownTranslated || known != r.Known {
		t.Errorf("per log source: %d of %d, total says %d of %d", perSource, known, r.KnownTranslated, r.Known)
	}
}

// TestSigma_EightyPercent: ngưỡng của ticket 44. Tử số là luật dịch xong (test của rulesample đòi từng luật qua
// detect.Parse), mẫu số là luật có loại log nằm trong bảng. Bản SigmaHQ mới làm tỉ lệ tụt thì đỏ ở đây: giữ bản ghim cũ.
func TestSigma_EightyPercent(t *testing.T) {
	t.Parallel()
	r := catalog(t).Report()
	if r.Known == 0 || r.KnownTranslated*100 < r.Known*80 {
		t.Errorf("dịch được %d trên %d luật thuộc loại log đã có parser, dưới 80%%", r.KnownTranslated, r.Known)
	}
}

// TestSigma_OversizedEntrySkipped: tệp 295 KB của bản ghim bị bỏ riêng kèm lý do, phần còn lại của kho vẫn nạp (LLD 13
// mục 5). Luật bắt driver dễ bị lợi dụng theo băm vì thế không có trong kho (sổ nợ).
func TestSigma_OversizedEntrySkipped(t *testing.T) {
	t.Parallel()
	c := catalog(t)
	const path = "rules/windows/driver_load/driver_load_win_vuln_drivers.yml"
	i := slices.IndexFunc(c.Entries(), func(e sigma.Entry) bool { return e.Path == path })
	if i < 0 {
		t.Fatalf("%s is not in the archive", path)
	}
	if e := c.Entries()[i]; e.Skip == nil || e.Skip.Reason != sigma.ReasonTooLarge {
		t.Errorf("%s: %v, want %s", path, e.Skip, sigma.ReasonTooLarge)
	}
	if r := c.Report(); r.Translated < 2000 {
		t.Errorf("only %d rules translated: the oversized file must not empty the catalog", r.Translated)
	}
}

// TestSigma_Attribution: luật nào trong kho cũng mang những gì DRL 1.1 đòi giữ: tác giả nguyên văn, liên kết tới đúng tệp
// ở commit đã ghim, và mã giấy phép; tất cả nằm trong tệp luật mà người dùng nhận.
func TestSigma_Attribution(t *testing.T) {
	t.Parallel()
	c := catalog(t)
	prefix := "https://github.com/SigmaHQ/sigma/blob/" + c.Pin().Commit + "/"
	for _, e := range c.Entries() {
		if e.Skip != nil {
			continue
		}
		r := e.Rule
		file := string(r.YAML)
		if r.Reference != prefix+e.Path || !strings.Contains(file, "reference: "+r.Reference+"\n") ||
			!strings.Contains(file, "license: DRL-1.1\n") || r.Author == "" || !strings.Contains(file, "author: ") {
			t.Errorf("%s: attribution is incomplete: author %q, reference %q", e.Path, r.Author, r.Reference)
		}
		if got, ok := c.Rule(r.ID); !ok || got.Reference != r.Reference {
			t.Errorf("Rule(%s) does not return the rule of %s", r.ID, e.Path)
		}
	}
}

// TestSigma_Pin: zip trong repo đúng là zip mà pin.yaml khai. Đổi zip mà quên pin (hay ngược lại) thì đỏ.
func TestSigma_Pin(t *testing.T) {
	t.Parallel()
	pin := catalog(t).Pin()
	data, err := fs.ReadFile(content.Sigma, "sigma/rules.zip")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != pin.ZipSHA256 {
		t.Errorf("sigma/rules.zip has SHA-256 %s, pin.yaml says %s", got, pin.ZipSHA256)
	}
	if pin.License != "DRL-1.1" || pin.LicenseURL == "" || len(pin.Commit) != 40 || len(pin.SamplesCommit) != 40 {
		t.Errorf("pin = %+v, want the license, its link and two full commits", pin)
	}
}

// TestSigma_VerifiedList: danh sách luật đã kêu trên mẫu thật chỉ chứa mã của luật dịch được, không trùng, đã xếp. Mã lạ
// trong đó sẽ mở cổng rời nháp cho một luật chưa từng được thử.
func TestSigma_VerifiedList(t *testing.T) {
	t.Parallel()
	c := catalog(t)
	data, err := fs.ReadFile(content.Sigma, "sigma/verified.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for line := range strings.Lines(string(data)) {
		if id, ok := strings.CutPrefix(strings.TrimSpace(line), "- "); ok {
			ids = append(ids, id)
		}
	}
	if !slices.IsSorted(ids) || len(slices.Compact(slices.Clone(ids))) != len(ids) {
		t.Errorf("verified.yaml must list each rule once, in order")
	}
	for _, id := range ids {
		if _, ok := c.Rule(id); !ok || !c.Verified(id) {
			t.Errorf("verified.yaml names %s, which is not a rule of the catalog", id)
		}
	}
	if r := c.Report(); r.Verified != len(ids) || r.Verified > r.Tried || r.Tried > r.Translated {
		t.Errorf("report: %d verified of %d tried, %d translated, list holds %d", r.Verified, r.Tried, r.Translated, len(ids))
	}
}

// fakeCatalog dựng một kho giả từ các tệp luật files (đường dẫn → nội dung), để thử từng đường hỏng của Load.
func fakeCatalog(t *testing.T, files map[string]string) fstest.MapFS {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, body := range files {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return fstest.MapFS{
		"sigma/rules.zip":     {Data: buf.Bytes()},
		"sigma/pin.yaml":      {Data: []byte("repository: https://example.org/s\nrelease: r1\ncommit: abc\n")},
		"sigma/verified.yaml": {Data: []byte("license: MIT\nrules: []\n")},
	}
}

// fakeRule là một luật Sigma dịch được, mang id cho trước.
func fakeRule(id string) string {
	return "title: T\nid: " + id + "\nauthor: a\nlogsource: {product: windows, category: process_creation}\n" +
		"detection:\n  sel: {Image|endswith: '\\x.exe'}\n  condition: sel\n"
}

// TestSigma_LoadBadFiles: một tệp hỏng, quá trần hay trùng id chỉ bỏ tệp đó; tệp ngoài thư mục luật không được tính.
func TestSigma_LoadBadFiles(t *testing.T) {
	t.Parallel()
	const id = "11111111-1111-1111-1111-111111111111"
	fsys := fakeCatalog(t, map[string]string{
		"LICENSE":               "text",
		"rules/a.yml":           fakeRule(id),
		"rules/b.yml":           fakeRule(id),
		"rules/broken.yml":      "title: [",
		"rules/huge.yml":        "title: " + strings.Repeat("x", 64<<10),
		"rules/README.md":       "# x",
		"rules/a space/c.yml":   fakeRule("22222222-2222-2222-2222-222222222222"),
		"deprecated/d.yml":      fakeRule("33333333-3333-3333-3333-333333333333"),
		"rules-threat-hunting/": "",
	})
	sources, err := sigma.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	c, err := sigma.Load(fsys, sources)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	got := map[string]sigma.Reason{}
	for _, e := range c.Entries() {
		var reason sigma.Reason
		if e.Skip != nil {
			reason = e.Skip.Reason
		}
		got[e.Path] = reason
	}
	want := map[string]sigma.Reason{
		"rules/a.yml": "", "rules/a space/c.yml": "", "rules/b.yml": sigma.ReasonDuplicateID,
		"rules/broken.yml": sigma.ReasonUnreadable, "rules/huge.yml": sigma.ReasonTooLarge,
	}
	for path, reason := range want {
		if r, ok := got[path]; !ok || r != reason {
			t.Errorf("%s: reason %q (listed %v), want %q", path, r, ok, reason)
		}
	}
	if len(got) != len(want) {
		t.Errorf("Entries() = %v, want only the rule files", got)
	}
	// Đường dẫn có khoảng trắng phải được mã hoá, nếu không thì tệp luật không qua được phép kiểm liên kết.
	r, ok := c.Rule("sigma-22222222-2222-2222-2222-222222222222")
	if !ok || r.Reference != "https://example.org/s/blob/abc/rules/a%20space/c.yml" {
		t.Errorf("Reference = %q, ok %v", r.Reference, ok)
	}
}

// TestSigma_LoadErrors: kho hỏng thì Load nói ra, không trả một kho thiếu trong im lặng.
func TestSigma_LoadErrors(t *testing.T) {
	t.Parallel()
	sources, err := sigma.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	many := map[string]string{}
	for i := range 10_001 {
		many["rules/"+strconv.Itoa(i)+".yml"] = ""
	}
	cases := []struct {
		name string
		edit func(fstest.MapFS) fstest.MapFS
		want string
	}{
		{"no pin", func(f fstest.MapFS) fstest.MapFS { delete(f, "sigma/pin.yaml"); return f }, "pin.yaml"},
		{"pin without commit", func(f fstest.MapFS) fstest.MapFS {
			f["sigma/pin.yaml"] = &fstest.MapFile{Data: []byte("repository: https://x\nrelease: r\n")}
			return f
		}, "lacks repository, commit or release"},
		{"unknown key", func(f fstest.MapFS) fstest.MapFS {
			f["sigma/verified.yaml"] = &fstest.MapFile{Data: []byte("rule: []\n")}
			return f
		}, "verified.yaml"},
		{"not a zip", func(f fstest.MapFS) fstest.MapFS {
			f["sigma/rules.zip"] = &fstest.MapFile{Data: []byte("plain text")}
			return f
		}, "rules.zip"},
		{"zip too large", func(f fstest.MapFS) fstest.MapFS {
			f["sigma/rules.zip"] = &fstest.MapFile{Data: make([]byte, 16<<20+1)}
			return f
		}, "is larger than"},
		{"too many files", func(fstest.MapFS) fstest.MapFS { return fakeCatalog(t, many) }, "the limit is 10000"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := sigma.Load(tt.edit(fakeCatalog(t, map[string]string{"rules/a.yml": "x: 1"})), sources)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Load() error = %v, want one naming %q", err, tt.want)
			}
		})
	}
}

// fieldFeed nói ca nào của parser đi kèm sinh sự kiện cho một loại log của bảng dịch.
type fieldFeed struct {
	logsource string   // viết như Rule.LogSource
	cases     []string // "<parser>/<ca>"
	// noSample là những tên trường Windows ghi mà chưa ca nào khai vì chưa mẫu nào của ta mang chúng. Đây là phần máy
	// chưa kiểm được; thêm mẫu thì test đòi bỏ tên khỏi danh sách.
	noSample []string
}

// fieldFeeds liệt kê những loại log có ca parser riêng. Loại log khác rơi vào ca "chưa có lớp", ca đó không khai đủ
// trường, nên tên trường của chúng máy không kiểm được.
var fieldFeeds = []fieldFeed{
	{
		"product=windows category=process_creation",
		[]string{"sysmon/sysmon-tien-trinh", "windows-security/tien-trinh-moi"},
		[]string{"Description", "LogonGuid", "ParentProcessGuid", "Product", "RuleName", "TerminalSessionId"},
	},
	{
		"product=windows category=network_connection",
		[]string{"sysmon/sysmon-ket-noi"},
		[]string{"DestinationPortName", "RuleName", "SourcePortName"},
	},
	{"product=windows category=file_event", []string{"sysmon/sysmon-tao-tep"}, []string{"RuleName"}},
	{"product=windows category=registry_set", []string{"sysmon/sysmon-gia-tri-registry"}, []string{"ProcessGuid", "RuleName"}},
	{"product=windows category=dns_query", []string{"sysmon/sysmon-hoi-dns"}, []string{"RuleName"}},
	{"product=windows category=ps_script", []string{"powershell/powershell-van-hanh"}, nil},
	{"product=windows category=ps_module", []string{"powershell/powershell-van-hanh"}, nil},
	{"product=windows category=ps_classic_start", []string{"powershell/powershell-cu"}, nil},
	{"product=windows category=ps_classic_provider_start", []string{"powershell/powershell-cu"}, nil},
	{"product=windows category=ps_classic_script", []string{"powershell/powershell-cu"}, nil},
}

// shippedSchema trả hình của mọi ca của mọi parser đi kèm: "<parser>/<ca>" → lớp và trường.
func shippedSchema(t *testing.T) map[string]decl.CaseSchema {
	t.Helper()
	files, err := content.Parsers.ReadDir("parsers")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]decl.CaseSchema{}
	for _, f := range files {
		if f.IsDir() {
			continue
		}
		src, err := content.Parsers.ReadFile("parsers/" + f.Name())
		if err != nil {
			t.Fatal(err)
		}
		program, err := decl.Compile(src)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range program.Schema() {
			out[strings.TrimSuffix(f.Name(), ".yaml")+"/"+c.Case] = c
		}
	}
	return out
}

// tableEntry là phần của một mục logsources.yaml mà phép đối chiếu với parser cần.
type tableEntry struct {
	LogSource struct{ Product, Category, Service string } `yaml:"logsource"`
	Filter    []string                                    `yaml:"filter"`
	Unmapped  []string                                    `yaml:"unmapped"`
	Fields    map[string]struct{ To []string }            `yaml:"fields"`
	Moved     []struct{ To string }                       `yaml:"moved"`
}

// name viết logsource của mục như Rule.LogSource.
func (e tableEntry) name() string {
	var parts []string
	for _, p := range [][2]string{{"product", e.LogSource.Product}, {"category", e.LogSource.Category}, {"service", e.LogSource.Service}} {
		if p[1] != "" {
			parts = append(parts, p[0]+"="+p[1])
		}
	}
	return strings.Join(parts, " ")
}

// TestLogsources_FieldsDeclaredByParsers đối chiếu logsources.yaml với decl.Program.Schema (LLD 13 mục 3.4): trường mà
// bảng dịch dùng và parser không khai là luật dịch ra không bao giờ kêu.
//
// Hai phép. Mọi trường của siem-go (không phải unmapped.*) mà bảng trỏ tới phải được một ca cùng lớp khai. Với loại log
// có ca riêng (fieldFeeds), mọi tên trong danh sách đóng phải được ca đó khai, hoặc nằm trong noSample; một tên vừa được
// khai vừa nằm trong noSample cũng đỏ, để danh sách chỉ co lại.
func TestLogsources_FieldsDeclaredByParsers(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("logsources.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Sources []tableEntry `yaml:"sources"`
	}
	if err := yaml.Unmarshal(data, &table); err != nil {
		t.Fatal(err)
	}
	schema := shippedSchema(t)
	declared := map[uint32]map[string]bool{} // lớp → trường; lớp 0 ở khoá 0
	everywhere := map[string]bool{}
	for _, c := range schema {
		if declared[c.Class] == nil {
			declared[c.Class] = map[string]bool{}
		}
		for _, f := range c.Fields {
			declared[c.Class][f], everywhere[f] = true, true
		}
	}
	classOf := regexp.MustCompile(`^class_uid=([0-9]+)$`)
	checkedFeeds := 0
	for _, e := range table.Sources {
		// Mục lọc theo lớp thì trường phải có ở chính lớp đó; mục Windows lọc theo kênh thì ở parser nào đó.
		have := everywhere
		for _, f := range e.Filter {
			if m := classOf.FindStringSubmatch(f); m != nil {
				n, err := strconv.ParseUint(m[1], 10, 32)
				if err != nil {
					t.Fatal(err)
				}
				have = declared[uint32(n)]
			}
		}
		var targets []string
		for _, f := range e.Fields {
			targets = append(targets, f.To...)
		}
		for _, m := range e.Moved {
			if m.To != "" {
				targets = append(targets, m.To)
			}
		}
		for _, to := range targets {
			if !strings.HasPrefix(to, "unmapped.") && !have[to] {
				t.Errorf("%s: no parser case declares %s", e.name(), to)
			}
		}

		i := slices.IndexFunc(fieldFeeds, func(f fieldFeed) bool { return f.logsource == e.name() })
		if i < 0 {
			continue
		}
		checkedFeeds++
		feed := fieldFeeds[i]
		names := map[string]bool{}
		for _, name := range feed.cases {
			c, ok := schema[name]
			if !ok {
				t.Fatalf("%s: there is no parser case %s", e.name(), name)
			}
			for _, f := range c.Fields {
				names[f] = true
			}
		}
		for _, name := range e.Unmapped {
			has, excused := names["unmapped."+name], slices.Contains(feed.noSample, name)
			switch {
			case !has && !excused:
				t.Errorf("%s: %s is in the table but no case of %v declares unmapped.%s", e.name(), name, feed.cases, name)
			case has && excused:
				t.Errorf("%s: %s is declared now, take it out of noSample", e.name(), name)
			}
		}
		for _, name := range feed.noSample {
			if !slices.Contains(e.Unmapped, name) {
				t.Errorf("%s: noSample names %s, which the table does not list", e.name(), name)
			}
		}
	}
	if checkedFeeds != len(fieldFeeds) {
		t.Errorf("matched %d of %d field feeds with the table", checkedFeeds, len(fieldFeeds))
	}
}
