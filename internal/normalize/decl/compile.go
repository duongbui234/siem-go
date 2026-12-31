package decl

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/winevent"
)

// Trần của một tệp parser (kế hoạch 3B mục 6). Tệp của người lạ được nạp ngay trong normalizer, nên mỗi chiều lớn lên
// được đều có số.
const (
	maxSource  = 64 << 10
	maxCases   = 200
	maxReaders = 3
	// maxRegexSize là tổng số lệnh của mọi regex trong một tệp sau khi biên dịch. RE2 chạy tuyến tính theo độ dài dòng
	// nhưng nhân với cỡ biểu thức: đo ngày 30/12/2026, một regex 2.000 lệnh mất 4,4 s trên một dòng 256 KiB, mà một tệp
	// được 200 ca. sshd đi kèm dùng 124 lệnh.
	maxRegexSize = 5000
	// maxOneIn là mẫu số lớn nhất của bước sample.
	maxOneIn = 1_000_000
	// maxConditions là số điều kiện nhiều nhất của một when dạng danh sách.
	maxConditions = 8
)

// httpMethods đổi phương thức HTTP sang activity_id của HTTP Activity (OCSF 1.10.0); phương thức khác là 99 (Other).
// Bảng nằm ở mã chứ không ở tệp parser vì đó là định nghĩa của OCSF, giống nhau với mọi máy chủ web.
var httpMethods = map[string]uint32{
	"CONNECT": 1, "DELETE": 2, "GET": 3, "HEAD": 4, "OPTIONS": 5, "POST": 6, "PUT": 7, "TRACE": 8, "PATCH": 9,
}

// windowsField là hình của một tên trường mà parser windows_event đọc được: tên trong EventData, bốn tên của phần System
// và event_key. Tên không có trong sự kiện thì đọc ra rỗng; gõ nhầm tên thì cổng 3 bắt vì mẫu thiếu trường.
var windowsField = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// Hình của id và phiên bản. id đi vào cấu hình nguồn, nhãn metric và cột parser; phiên bản đi vào cột parser_version,
// cả hai là cột LowCardinality nên không nhận chữ tuỳ ý.
var (
	idForm      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	versionForm = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$`)
)

// classes là các lớp OCSF mà một ca có set được khai. Lớp 0 không nằm đây vì nó có hình riêng (classlessCase): "đọc được,
// chưa có lớp" (ADR-0050). 2004 là tín hiệu của luật.
var classes = []uint32{
	ocsf.ClassFileActivity, ocsf.ClassProcessActivity, ocsf.ClassEventLogActivity, ocsf.ClassAuthentication,
	ocsf.ClassUserManagement, ocsf.ClassNetworkActivity, ocsf.ClassHTTPActivity, ocsf.ClassDNSActivity, 4004,
	ocsf.ClassAPIActivity, ocsf.ClassRegistryValue,
}

// topKeys là các khoá ngoài cùng của một tệp parser.
var topKeys = []string{"id", "version", "author", "license", "read", "split_array", "mask", "cases", "core"}

// Compile biên dịch nội dung một tệp parser. Mọi lỗi nêu số dòng của tệp. Khoá lạ, trường lạ, kiểu sai, tên nhóm regex
// không có và alias YAML đều là lỗi ở đây, để không lỗi nào đợi tới lúc có log mới lộ. Thuần, không I/O.
func Compile(src []byte) (*Program, error) {
	root, err := parseYAML(src)
	if err != nil {
		return nil, err
	}
	top, err := fields(root, topKeys...)
	if err != nil {
		return nil, err
	}
	c := &compiler{slots: map[string]int{}, fields: map[string]bool{}}
	p := &Program{}
	for _, h := range []struct {
		key  string
		into *string
	}{{"id", &p.name}, {"version", &p.version}, {"author", new(string)}, {"license", new(string)}} {
		if *h.into, err = required(root, top, h.key); err != nil {
			return nil, err
		}
	}
	if !idForm.MatchString(p.name) {
		return nil, at(top["id"], "id must be lowercase letters, digits and hyphens, at most 64")
	}
	if !versionForm.MatchString(p.version) {
		return nil, at(top["version"], "version must look like 1.2.0")
	}
	if c.readers, err = readersOf(root, top["read"]); err != nil {
		return nil, err
	}
	p.readers, p.mode = c.readers, chainMode(c.readers)
	if p.split, err = splitKey(top["split_array"], c.readers); err != nil {
		return nil, err
	}
	if p.mode == modeSyslog {
		c.slots["host"], c.slots["app"], c.slots["msg"] = slotHost, slotApp, slotMsg
	}
	if p.maskSteps, err = c.masks(top["mask"]); err != nil {
		return nil, err
	}
	if p.cases, err = c.cases(root, top["cases"]); err != nil {
		return nil, err
	}
	if p.core, err = core(top["core"]); err != nil {
		return nil, err
	}
	n := len(c.slots)
	p.branches = c.branches
	p.maskSteps = append(p.maskSteps, c.includedMasks...)
	p.fields = slices.Sorted(maps.Keys(c.fields))
	if p.mode != modeSyslog {
		p.slotOf = c.slots
	}
	p.pool.New = func() any { return &frame{slots: make([]string, n)} }
	return p, nil
}

// parseYAML đọc đúng một tài liệu YAML không quá trần và không có alias, rồi trả nút gốc của nó.
func parseYAML(src []byte) (*yaml.Node, error) {
	if len(src) > maxSource {
		return nil, fmt.Errorf("file is larger than %d bytes", maxSource)
	}
	dec := yaml.NewDecoder(bytes.NewReader(src))
	var doc, extra yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("file is empty")
		}
		return nil, fmt.Errorf("parse YAML: %w", err)
	}
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("file must hold exactly one YAML document")
	}
	if err := noAlias(&doc); err != nil {
		return nil, err
	}
	if len(doc.Content) != 1 {
		return nil, errors.New("file is empty")
	}
	return doc.Content[0], nil
}

// noAlias từ chối alias ở bất cứ đâu: vài dòng alias lồng nhau nở thành hàng tỉ nút khi giải.
func noAlias(n *yaml.Node) error {
	if n.Kind == yaml.AliasNode {
		return at(n, "YAML aliases are not allowed")
	}
	for _, child := range n.Content {
		if err := noAlias(child); err != nil {
			return err
		}
	}
	return nil
}

// at gắn số dòng của nút vào thông báo lỗi.
func at(n *yaml.Node, format string, args ...any) error {
	return fmt.Errorf("line %d: %s", n.Line, fmt.Sprintf(format, args...))
}

// entries trả các cặp khoá, giá trị của một mapping theo thứ tự trong tệp; khoá lặp là lỗi. Trả nút của khoá chứ không
// chỉ tên, để lỗi về một khoá chỉ đúng dòng của nó chứ không phải dòng của giá trị.
func entries(n *yaml.Node) (keys, values []*yaml.Node, err error) {
	if n.Kind != yaml.MappingNode {
		return nil, nil, at(n, "want a mapping")
	}
	seen := make(map[string]bool, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		if k.Kind != yaml.ScalarNode {
			return nil, nil, at(k, "a key must be a plain name")
		}
		if seen[k.Value] {
			return nil, nil, at(k, "key %q appears twice", k.Value)
		}
		seen[k.Value] = true
		keys, values = append(keys, k), append(values, n.Content[i+1])
	}
	return keys, values, nil
}

// fields đọc một mapping chỉ được mang các khoá trong allowed. Khoá lạ là lỗi: một chữ gõ nhầm mà bị bỏ qua thì parser
// chạy thiếu mà không ai hay.
func fields(n *yaml.Node, allowed ...string) (map[string]*yaml.Node, error) {
	keys, values, err := entries(n)
	if err != nil {
		return nil, err
	}
	out := make(map[string]*yaml.Node, len(keys))
	for i, k := range keys {
		if !slices.Contains(allowed, k.Value) {
			return nil, at(k, "unknown key %q; allowed: %s", k.Value, strings.Join(allowed, ", "))
		}
		out[k.Value] = values[i]
	}
	return out, nil
}

// text đọc một chữ không rỗng.
func text(n *yaml.Node) (string, error) {
	if n.Kind != yaml.ScalarNode || n.Value == "" {
		return "", at(n, "want a non-empty value")
	}
	return n.Value, nil
}

// required đọc khoá bắt buộc của mapping parent.
func required(parent *yaml.Node, m map[string]*yaml.Node, key string) (string, error) {
	n, ok := m[key]
	if !ok {
		return "", at(parent, "missing key %q", key)
	}
	return text(n)
}

// integer đọc một số nguyên không âm vừa 32 bit.
func integer(n *yaml.Node) (uint32, error) {
	v, err := strconv.ParseUint(n.Value, 10, 32)
	if n.Kind != yaml.ScalarNode || err != nil {
		return 0, at(n, "want a number between 0 and 4294967295")
	}
	return uint32(v), nil
}

// compiler giữ bảng ô chung của cả tệp: mỗi tên trường đọc được hay nhóm regex một chỉ số.
type compiler struct {
	readers   []reader // chuỗi bộ đọc của tệp đang biên dịch; parser được include phải cùng chuỗi
	slots     map[string]int
	branches  []string // mọi nhánh của tệp, theo thứ tự trong tệp; cổng kiểm đòi mẫu đi qua đủ
	regexSize int      // số lệnh của các regex đã nhận, để giữ maxRegexSize
	maskCount int      // số regex mask đã nhận, để đặt tên nhánh
	fields    map[string]bool
	// includedMasks là các regex che của parser được include: lấy ca mà bỏ mask của nó là để lọt bí mật.
	includedMasks []maskStep
	including     bool // đang biên dịch ca của một parser được include: tệp đó không được include tiếp
}

// addRegexSize cộng cỡ chương trình của expr vào tổng của tệp và từ chối khi quá maxRegexSize. Dịch y như
// regexp.Compile làm, nên số đo đúng thứ sẽ chạy; làm trước regexp.Compile để biểu thức quá cỡ không được giữ lại.
func (c *compiler) addRegexSize(expr string) error {
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return fmt.Errorf("bad regular expression: %w", err)
	}
	prog, err := syntax.Compile(tree.Simplify())
	if err != nil {
		return fmt.Errorf("bad regular expression: %w", err)
	}
	if c.regexSize += len(prog.Inst); c.regexSize > maxRegexSize {
		return fmt.Errorf("the regular expressions of this file compile to more than %d instructions; shorten the repeats",
			maxRegexSize)
	}
	return nil
}

// slot trả chỉ số của tên, cấp mới ở lần đầu.
func (c *compiler) slot(name string) int {
	i, ok := c.slots[name]
	if !ok {
		i = len(c.slots)
		c.slots[name] = i
	}
	return i
}

// cases biên dịch danh sách ca theo đúng thứ tự trong tệp; thứ tự đó là thứ tự thử.
func (c *compiler) cases(root, n *yaml.Node) ([]caseProgram, error) {
	if n == nil {
		return nil, at(root, "missing key %q", "cases")
	}
	if n.Kind != yaml.SequenceNode || len(n.Content) == 0 {
		return nil, at(n, "cases must be a non-empty list")
	}
	out := make([]caseProgram, 0, len(n.Content))
	for _, item := range n.Content {
		var add []caseProgram
		if included(item) {
			list, err := c.include(item)
			if err != nil {
				return nil, err
			}
			add = list
		} else {
			cp, err := c.oneCase(item)
			if err != nil {
				return nil, err
			}
			add = []caseProgram{cp}
		}
		for _, cp := range add {
			if slices.ContainsFunc(out, func(o caseProgram) bool { return o.name == cp.name }) {
				return nil, at(item, "case name %q appears twice", cp.name)
			}
			out = append(out, cp)
		}
		if len(out) > maxCases {
			return nil, at(n, "at most %d cases", maxCases)
		}
	}
	return out, nil
}

// included báo mục item của cases là {include: …}.
func included(item *yaml.Node) bool {
	return item.Kind == yaml.MappingNode && len(item.Content) >= 2 && item.Content[0].Value == "include"
}

// include đọc mục {include: <id>}: biên dịch các ca của parser đi kèm <id> vào chỗ đó, chung bảng ô và trần regex với
// tệp đang đọc, kèm các regex mask của nó. Chỉ include được parser đi kèm (nằm trong binary), nên biên dịch một tệp
// không bao giờ phụ thuộc bảng parser của người dùng; và chỉ một tầng, nên không có vòng.
func (c *compiler) include(item *yaml.Node) ([]caseProgram, error) {
	m, err := fields(item, "include")
	if err != nil {
		return nil, err
	}
	id, err := text(m["include"])
	if err != nil {
		return nil, err
	}
	if c.including {
		return nil, at(item, "an included parser cannot include another one")
	}
	if !idForm.MatchString(id) {
		return nil, at(m["include"], "there is no shipped parser %q to include", id)
	}
	src, err := content.Parsers.ReadFile("parsers/" + id + ".yaml")
	if err != nil {
		return nil, at(m["include"], "there is no shipped parser %q to include", id)
	}
	root, err := parseYAML(src)
	if err != nil {
		return nil, fmt.Errorf("included parser %s: %w", id, err)
	}
	top, err := fields(root, topKeys...)
	if err != nil {
		return nil, fmt.Errorf("included parser %s: %w", id, err)
	}
	chain, err := readersOf(root, top["read"])
	if err != nil {
		return nil, fmt.Errorf("included parser %s: %w", id, err)
	}
	if !slices.EqualFunc(chain, c.readers, reader.same) {
		return nil, at(m["include"], "parser %q does not read the same way as this file", id)
	}
	if top["split_array"] != nil {
		return nil, at(m["include"], "parser %q splits an array, so it cannot be included", id)
	}
	masks, err := c.masks(top["mask"])
	if err != nil {
		return nil, fmt.Errorf("included parser %s: %w", id, err)
	}
	c.includedMasks = append(c.includedMasks, masks...)
	c.including = true
	defer func() { c.including = false }()
	list, err := c.cases(root, top["cases"])
	if err != nil {
		return nil, fmt.Errorf("included parser %s: %w", id, err)
	}
	return list, nil
}

// oneCase biên dịch một ca. Ca có bước drop và ca lớp 0 (ở đó set chỉ nhận time) có hình riêng, ít khoá hơn; ca còn
// lại phải đủ when, class, activity, set. Trường mà set đọc phải là trường của bộ đọc hay nhóm của regex của chính ca đó: nhóm của ca khác không
// bao giờ có giá trị lúc chạy.
func (c *compiler) oneCase(n *yaml.Node) (caseProgram, error) {
	var cp caseProgram
	m, err := fields(n, "name", "when", "class", "activity", "set", "drop", "sample", "keeps")
	if err != nil {
		return cp, err
	}
	if cp.name, err = required(n, m, "name"); err != nil {
		return cp, err
	}
	cp.branch = fmt.Sprintf("case %q", cp.name)
	c.branches = append(c.branches, cp.branch)
	if m["drop"] != nil {
		return cp, c.dropCase(n, m, &cp)
	}
	// Đọc class trước mọi khoá khác, vì nó quyết định ca được mang những khoá nào.
	if m["class"] != nil {
		if cp.class, err = integer(m["class"]); err != nil {
			return cp, err
		}
		if cp.class == ocsf.ClassBase {
			return cp, c.classlessCase(n, m, &cp)
		}
	}
	if m["sample"] != nil {
		if cp.oneIn, err = sampling(m["sample"]); err != nil {
			return cp, err
		}
	}
	for _, key := range []string{"when", "class", "activity", "set"} {
		if m[key] == nil {
			return cp, at(n, "case %q: missing key %q", cp.name, key)
		}
	}
	if !slices.Contains(classes, cp.class) {
		return cp, at(m["class"], "class %d is not one a parser may produce", cp.class)
	}
	groups, err := c.condition(m["when"], &cp)
	if err != nil {
		return cp, err
	}
	readable := func(name string) bool { return slices.Contains(groups, name) || c.readerField(name) }
	if err := c.activity(m["activity"], &cp, readable); err != nil {
		return cp, err
	}

	names, specs, err := entries(m["set"])
	if err != nil {
		return cp, err
	}
	for i, name := range names {
		s, err := c.step(cp.branch, name, specs[i], readable)
		if err != nil {
			return cp, err
		}
		cp.steps, cp.writes = append(cp.steps, s), append(cp.writes, name.Value)
	}
	if chainMode(c.readers) != modeSyslog {
		// Trường nào set đã chép đi thì không chép thêm vào unmapped; phần còn lại của sự kiện thì chép hết (mục 3.10). Tên
		// là nhóm regex thì không phải trường của bộ đọc: trường cùng tên vẫn được giữ ở chuỗi bộ đọc.
		cp.consumed = map[string]bool{}
		for _, spec := range specs {
			for _, from := range consumedBy(spec) {
				if chainMode(c.readers) == modeWindows || !slices.Contains(groups, from) {
					cp.consumed[from] = true
				}
			}
		}
	}
	return cp, c.keeps(m["keeps"], &cp)
}

// keeps đọc khoá keeps: tên những trường của bộ đọc mà ca để ở unmapped. Nó khai, không lọc: trường lạ vẫn vào
// unmapped. Kê một trường mà set đã lấy đi là nói sai, nên là lỗi.
func (c *compiler) keeps(n *yaml.Node, cp *caseProgram) error {
	if n == nil {
		return nil
	}
	if chainMode(c.readers) == modeSyslog {
		return at(n, "keeps needs a reader that names fields; syslog alone has none")
	}
	if n.Kind != yaml.SequenceNode || len(n.Content) == 0 || len(n.Content) > parsers.MaxFields {
		return at(n, "keeps must be a list of 1 to %d field names", parsers.MaxFields)
	}
	for _, item := range n.Content {
		name := item.Value
		switch {
		case item.Kind != yaml.ScalarNode || !c.readerField(name):
			return at(item, "%q is not a field name", name)
		case slices.Contains(cp.keeps, name):
			return at(item, "%q appears twice in keeps", name)
		case cp.consumed[name]:
			return at(item, "set reads %q, so it does not stay in unmapped", name)
		}
		cp.keeps = append(cp.keeps, name)
	}
	return nil
}

// consumedBy trả các trường mà một mục set đã chép đi, để chúng không nằm thêm trong unmapped: from, và append.from. Mục
// dùng as: sha256 không tính: nó chỉ lấy một phần của chuỗi (Sysmon gửi nhiều thuật toán trong một trường) và bỏ trường
// khi không thấy băm, nên coi là đã chép thì phần còn lại mất mà không ai biết. step đã kiểm mục này nên không xét lỗi.
func consumedBy(spec *yaml.Node) []string {
	from := child(spec, "from")
	if from == nil || (child(spec, "as") != nil && child(spec, "as").Value == "sha256") {
		return nil
	}
	out := []string{from.Value}
	if tail := child(spec, "append"); tail != nil {
		out = append(out, child(tail, "from").Value)
	}
	return out
}

// child trả giá trị của khoá key trong mapping n, nil khi không có.
func child(n *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// readerField báo name là một trường bộ đọc của tệp cho ra được. Với chuỗi bộ đọc, tên nào hợp lệ cũng được: log nói có
// trường gì; gõ nhầm tên thì cổng 3 bắt vì mẫu thiếu trường.
func (c *compiler) readerField(name string) bool {
	switch chainMode(c.readers) {
	case modeWindows:
		return windowsField.MatchString(name)
	case modeChain:
		return parsers.ValidName(name)
	case modeSyslog:
	}
	return name == "host" || name == "app" || name == "msg"
}

// activity đọc khoá activity của một ca: một số, hoặc {from: <trường>, as: http_method} cho lớp 4002, khi hành động
// nằm trong dòng log.
func (c *compiler) activity(n *yaml.Node, cp *caseProgram, readable func(string) bool) error {
	if n.Kind != yaml.MappingNode {
		var err error
		if cp.activity, err = integer(n); err != nil {
			return err
		}
		if cp.activity > ocsf.ActivityOther {
			return at(n, "activity must be at most %d", ocsf.ActivityOther)
		}
		return nil
	}
	m, err := fields(n, "from", "as")
	if err != nil {
		return err
	}
	from, err := required(n, m, "from")
	if err != nil {
		return err
	}
	as, err := required(n, m, "as")
	if err != nil {
		return err
	}
	if as != "http_method" || cp.class != ocsf.ClassHTTPActivity {
		return at(n, "activity takes a number, or {from, as: http_method} for class %d", ocsf.ClassHTTPActivity)
	}
	if !readable(from) {
		return at(m["from"], "nothing provides %q in this case", from)
	}
	cp.byMethod, cp.method = true, c.slot(from)
	return nil
}

// dropCase biên dịch một ca có bước drop: chỉ có name, when và drop. Khoá khác là lỗi, vì một ca bỏ dòng mà còn set
// trường thì người viết đang nghĩ nó làm việc khác.
func (c *compiler) dropCase(n *yaml.Node, m map[string]*yaml.Node, cp *caseProgram) error {
	if v := m["drop"]; v.Kind != yaml.ScalarNode || v.Value != "true" {
		return at(v, "drop must be true; remove the key to keep the lines")
	}
	cp.drop = true
	for _, key := range []string{"class", "activity", "set", "sample", "keeps"} {
		if m[key] != nil {
			return at(m[key], "case %q drops its lines, so it cannot have %q", cp.name, key)
		}
	}
	if m["when"] == nil {
		return at(n, "case %q: missing key %q", cp.name, "when")
	}
	_, err := c.condition(m["when"], cp)
	return err
}

// classlessCase biên dịch một ca lớp 0, "đọc được, chưa có lớp OCSF" (ADR-0050): name, when, class, và nếu muốn thì
// keeps hay set chỉ có time (ADR-0065). Dòng khớp thành Base Event không có parse_error, giữ đúng phần bộ đọc đã đọc
// được, nên activity, sample hay một đích khác time đều là lỗi: ai viết chúng đang nghĩ ca này làm việc khác, và ca lớp
// 0 không có lớp nên không có gì để kiểm trường bắt buộc (ADR-0032, cổng 3). Parser đọc chữ phải liệt kê từng dạng dòng
// nó hiểu chứ không viết ca nhận hết, để dòng đăng nhập đổi dạng vẫn mang syntax. Trình biên dịch không kiểm được điều
// đó; cổng 4 chỉ bắt được ca rộng tới mức nhận cả dòng rác.
func (c *compiler) classlessCase(n *yaml.Node, m map[string]*yaml.Node, cp *caseProgram) error {
	for _, key := range []string{"activity", "sample"} {
		if m[key] != nil {
			return at(m[key], "case %q has class 0 (read, but no class yet), so it cannot have %q", cp.name, key)
		}
	}
	if m["when"] == nil {
		return at(n, "case %q: missing key %q", cp.name, "when")
	}
	groups, err := c.condition(m["when"], cp)
	if err != nil {
		return err
	}
	if err := c.deviceTime(m["set"], cp, groups); err != nil {
		return err
	}
	return c.keeps(m["keeps"], cp)
}

// deviceTime biên dịch khoá set của một ca lớp 0, khi có (ADR-0065): đúng một đích là time, và chỉ from cùng as. Thiếu
// khoá thì ca giữ giờ header. split, map, const không nhận: ADR chốt "with from and as", và auditd lấy giây trong
// "audit(…)" bằng nhóm regex của when. Trường đã đọc không bị "tiêu thụ" nên vẫn nằm ở unmapped như trước.
func (c *compiler) deviceTime(n *yaml.Node, cp *caseProgram, groups []string) error {
	if n == nil {
		return nil
	}
	names, specs, err := entries(n)
	if err != nil {
		return err
	}
	if len(names) != 1 || names[0].Value != "time" {
		return at(n, "case %q has class 0 (read, but no class yet), so set can only give %q", cp.name, "time")
	}
	if _, err := fields(specs[0], "from", "as"); err != nil {
		return err
	}
	readable := func(name string) bool { return slices.Contains(groups, name) || c.readerField(name) }
	s, err := c.step(cp.branch, names[0], specs[0], readable)
	if err != nil {
		return err
	}
	cp.steps, cp.writes = []step{s}, []string{"time"}
	return nil
}

// sampling đọc bước sample {one_in: N} và trả N: giữ một trong N dòng khớp ca.
func sampling(n *yaml.Node) (uint32, error) {
	m, err := fields(n, "one_in")
	if err != nil {
		return 0, err
	}
	if m["one_in"] == nil {
		return 0, at(n, "sample: missing key %q", "one_in")
	}
	oneIn, err := integer(m["one_in"])
	if err != nil {
		return 0, err
	}
	if oneIn < 2 || oneIn > maxOneIn {
		return 0, at(m["one_in"], "one_in must be between 2 and %d", maxOneIn)
	}
	return oneIn, nil
}

// condition biên dịch when vào cp và trả tên các nhóm mà các regex của nó đặt. when là một điều kiện, hay một danh sách
// điều kiện mà mọi cái phải đúng (ADR-0057).
func (c *compiler) condition(n *yaml.Node, cp *caseProgram) ([]string, error) {
	items := []*yaml.Node{n}
	if n.Kind == yaml.SequenceNode {
		if items = n.Content; len(items) == 0 || len(items) > maxConditions {
			return nil, at(n, "a when list holds 1 to %d conditions", maxConditions)
		}
	}
	var names []string
	for _, item := range items {
		if err := c.oneCondition(item, cp, &names); err != nil {
			return nil, err
		}
	}
	return names, nil
}

// oneCondition biên dịch một điều kiện {field, <phép>} và thêm nó vào cp; names gom tên nhóm của cả ca.
func (c *compiler) oneCondition(n *yaml.Node, cp *caseProgram, names *[]string) error {
	m, err := fields(n, "field", "regex", "eq", "in", "prefix", "exists")
	if err != nil {
		return err
	}
	name, err := required(n, m, "field")
	if err != nil {
		return err
	}
	if !c.readerField(name) {
		return at(m["field"], "unknown field %q; %s", name, map[mode]string{
			modeSyslog:  "a condition reads host, app or msg",
			modeWindows: "a condition reads event_key or a field name of the event",
			modeChain:   "a condition reads a field name of a reader",
		}[chainMode(c.readers)])
	}
	cond := condition{field: c.slot(name)}
	if len(m) != 2 {
		return at(n, "want exactly one of regex, eq, in, prefix, exists")
	}
	switch {
	case m["regex"] != nil:
		if err := c.regex(m["regex"], &cond, names); err != nil {
			return err
		}
	case m["eq"] != nil:
		want, err := text(m["eq"])
		if err != nil {
			return err
		}
		cond.match = func(s string) bool { return s == want }
	case m["prefix"] != nil:
		want, err := text(m["prefix"])
		if err != nil {
			return err
		}
		cond.match = func(s string) bool { return strings.HasPrefix(s, want) }
	case m["in"] != nil:
		list := m["in"]
		if list.Kind != yaml.SequenceNode || len(list.Content) == 0 {
			return at(list, "in must be a non-empty list")
		}
		set := make(map[string]bool, len(list.Content))
		for _, item := range list.Content {
			want, err := text(item)
			if err != nil {
				return err
			}
			set[want] = true
		}
		cond.match = func(s string) bool { return set[s] }
	default:
		want, err := strconv.ParseBool(m["exists"].Value)
		if err != nil {
			return at(m["exists"], "exists must be true or false")
		}
		cond.match = func(s string) bool { return (s != "") == want }
	}
	cp.conds = append(cp.conds, cond)
	return nil
}

// regex biên dịch biểu thức bằng RE2, nên thời gian khớp tuyến tính theo độ dài dòng dù dòng do kẻ tấn công viết
// (T-09). Mỗi nhóm có tên thành một trường đọc được.
func (c *compiler) regex(n *yaml.Node, cond *condition, names *[]string) error {
	expr, err := text(n)
	if err != nil {
		return err
	}
	if err := c.addRegexSize(expr); err != nil {
		return at(n, "%v", err)
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return at(n, "bad regular expression: %v", err)
	}
	cond.re = re
	for i, name := range re.SubexpNames() {
		if name == "" {
			continue
		}
		if name == "host" || name == "app" || name == "msg" || name == winevent.KeyField || slices.Contains(*names, name) {
			return at(n, "group name %q is already taken", name)
		}
		*names = append(*names, name)
		cond.captures = append(cond.captures, capture{group: i, slot: c.slot(name)})
	}
	return nil
}

// step biên dịch một dòng của set thành closure ghi đúng một trường. branch là tên nhánh của ca đang biên dịch, key là
// nút tên trường, n là nút cách lấy giá trị.
func (c *compiler) step(branch string, key, n *yaml.Node, readable func(string) bool) (step, error) {
	name := key.Value
	t, ok := targetFor(name)
	if !ok {
		return nil, at(key, "unknown field %q", name)
	}
	c.fields[name] = true
	m, err := fields(n, "from", "const", "map", "as", "split", "keep_empty", "append")
	if err != nil {
		return nil, err
	}
	if (m["from"] == nil) == (m["const"] == nil) {
		return nil, at(n, "field %q wants exactly one of from, const", name)
	}
	if m["const"] != nil {
		if len(m) != 1 {
			return nil, at(n, "field %q: const takes no other key", name)
		}
		v, err := constant(t.kind, m["const"])
		if err != nil {
			return nil, err
		}
		return func(_ *frame, ev *ocsf.Event) error { t.set(ev, v); return nil }, nil
	}
	from, err := required(n, m, "from")
	if err != nil {
		return nil, err
	}
	if !readable(from) {
		return nil, at(m["from"], "nothing provides %q in this case", from)
	}
	idx := c.slot(from)
	if m["map"] != nil {
		if m["as"] != nil || m["split"] != nil || m["keep_empty"] != nil || m["append"] != nil {
			return nil, at(n, "field %q: map takes only from", name)
		}
		table, err := lookupTable(t.kind, m["map"])
		if err != nil {
			return nil, err
		}
		// Mỗi giá trị của bảng là một nhánh riêng: bảng sai ở một giá trị chỉ lộ khi có mẫu mang đúng giá trị đó.
		taken := make(map[string]string, len(table))
		for i := 0; i < len(m["map"].Content); i += 2 { // mapping của YAML xếp khoá, giá trị xen kẽ
			key := m["map"].Content[i].Value
			taken[key] = fmt.Sprintf("%s: map value %q of %s", branch, key, name)
			c.branches = append(c.branches, taken[key])
		}
		// Giá trị không có trong bảng thì bỏ trường: sáu cổng là nơi bắt bảng thiếu.
		return func(f *frame, ev *ocsf.Event) error {
			s := f.slots[idx]
			if v, ok := table[s]; ok {
				t.set(ev, v)
				if f.visit != nil {
					f.visit(taken[s])
				}
			}
			return nil
		}, nil
	}
	convert, err := converter(t.kind, name, n, m["as"])
	if err != nil {
		return nil, err
	}
	cut, err := splitter(m["split"])
	if err != nil {
		return nil, err
	}
	keepEmpty := false
	if k := m["keep_empty"]; k != nil {
		if keepEmpty, err = strconv.ParseBool(k.Value); err != nil || t.kind != kindText {
			return nil, at(k, "keep_empty must be true or false, on a text field")
		}
	}
	tail, err := c.appended(name, t.kind, m["append"], readable)
	if err != nil {
		return nil, err
	}
	return func(f *frame, ev *ocsf.Event) error {
		s := f.slots[idx]
		if cut != nil {
			s = cut(s)
		}
		if s == "" && !keepEmpty {
			return nil
		}
		v, err := convert(s, f.loc)
		if err != nil || v.skip {
			return err
		}
		if tail != nil {
			v.text = tail(f, v.text)
		}
		t.set(ev, v)
		return nil
	}, nil
}

// appended biên dịch append của một dòng set: {from, sep} nối sep rồi giá trị của from vào sau giá trị chính khi from
// không rỗng (ADR-0064). Trả nil khi không khai. Chỉ trường chữ nhận; split và as chỉ đổi giá trị chính, phần nối giữ
// nguyên chữ, như nginx và Apache giữ URL. Giá trị chính rỗng thì trường không được ghi, nên phần nối cũng không.
func (c *compiler) appended(name string, k kind, n *yaml.Node, readable func(string) bool) (func(*frame, string) string, error) {
	if n == nil {
		return nil, nil
	}
	if k != kindText {
		return nil, at(n, "field %q: append needs a text field", name)
	}
	m, err := fields(n, "from", "sep")
	if err != nil {
		return nil, err
	}
	from, err := required(n, m, "from")
	if err != nil {
		return nil, err
	}
	if !readable(from) {
		return nil, at(m["from"], "nothing provides %q in this case", from)
	}
	sep, err := required(n, m, "sep")
	if err != nil {
		return nil, err
	}
	idx := c.slot(from)
	return func(f *frame, s string) string {
		if tail := f.slots[idx]; tail != "" {
			return s + sep + tail
		}
		return s
	}, nil
}

// constant đổi một hằng trong tệp sang đúng kiểu của trường đích.
func constant(k kind, n *yaml.Node) (value, error) {
	switch k {
	case kindUint, kindPort, kindCode, kindLong:
		v, err := integer(n)
		if err == nil && (k == kindPort || k == kindCode) && v > math.MaxUint16 {
			return value{}, at(n, "the value is at most %d", math.MaxUint16)
		}
		return value{num: uint64(v)}, err
	case kindIP:
		addr, err := netip.ParseAddr(n.Value)
		if err != nil {
			return value{}, at(n, "want an IP address")
		}
		return value{text: addr.Unmap().String()}, nil
	case kindTime:
		return value{}, at(n, "time cannot be a constant")
	case kindHash:
		return value{}, at(n, "a file hash cannot be a constant")
	case kindText:
	}
	s, err := text(n)
	return value{text: s}, err
}

// lookupTable đọc bảng đổi của map; giá trị đổi ra phải đúng kiểu của trường.
func lookupTable(k kind, n *yaml.Node) (map[string]value, error) {
	keys, values, err := entries(n)
	if err != nil {
		return nil, err
	}
	table := make(map[string]value, len(keys))
	for i, key := range keys {
		if table[key.Value], err = constant(k, values[i]); err != nil {
			return nil, err
		}
	}
	return table, nil
}

// converter chọn hàm đổi chữ sang kiểu của trường theo as. Kiểu số, IP và giờ bắt buộc khai as tương ứng, để tệp nói rõ
// nó chờ gì. Lỗi đổi bọc parsers.ErrSyntax và không chép giá trị vào thông điệp (T-17).
// Hàm đổi nhận cả múi giờ của nguồn; chỉ as: time dùng. as: time_utc là as: time với múi mặc định UTC, cho định dạng
// ghi giờ UTC mà không viết múi (IIS).
func converter(k kind, field string, n, as *yaml.Node) (func(string, *time.Location) (value, error), error) {
	name := ""
	if as != nil {
		var err error
		if name, err = text(as); err != nil {
			return nil, err
		}
	}
	fail := func() error { return fmt.Errorf("%w: %s is not a valid %s", parsers.ErrSyntax, field, name) }
	number := func(bits int) func(string, *time.Location) (value, error) {
		return func(s string, _ *time.Location) (value, error) {
			// Windows ghi số hiệu tiến trình và cổng có khi dạng thập lục "0x1a4". Số có 0 đứng đầu vẫn là thập phân.
			base, digits := 10, s
			if len(s) > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
				base, digits = 16, s[2:]
			}
			v, err := strconv.ParseUint(digits, base, bits)
			if err != nil {
				return value{}, fail()
			}
			return value{num: v}, nil
		}
	}
	change := func(f func(string) string) func(string, *time.Location) (value, error) {
		return func(s string, _ *time.Location) (value, error) { return value{text: f(s)}, nil }
	}
	switch {
	case k == kindIP && name == "ip":
		return func(s string, _ *time.Location) (value, error) {
			addr, err := netip.ParseAddr(s)
			if err != nil {
				return value{}, fail()
			}
			return value{text: addr.Unmap().String()}, nil
		}, nil
	case k == kindPort && name == "port":
		return number(16), nil
	case k == kindUint && name == "int":
		return number(32), nil
	case k == kindCode && name == "int":
		return number(16), nil
	case k == kindLong && name == "int":
		return number(64), nil
	case k == kindTime && (name == "time" || name == "time_utc"):
		utc := name == "time_utc"
		return func(s string, loc *time.Location) (value, error) {
			if utc {
				loc = time.UTC
			}
			ms, ok := parseTime(s, loc)
			if !ok {
				return value{}, fail()
			}
			return value{num: ms}, nil
		}, nil
	case (k == kindHash || k == kindText) && name == "sha256":
		return func(s string, _ *time.Location) (value, error) {
			sum, ok := findSHA256(s)
			return value{text: sum, skip: !ok}, nil
		}, nil
	case k == kindText && name == "":
		return change(func(s string) string { return s }), nil
	case k == kindText && name == "lower":
		return change(strings.ToLower), nil
	case k == kindText && name == "basename":
		return change(func(s string) string { return s[strings.LastIndexAny(s, `/\`)+1:] }), nil
	case k == kindText && name == "url_decode":
		// Chuỗi mã hoá hỏng thì giữ nguyên: đổi cả dòng thành Base Event là cho kẻ tấn công cách né luật bằng một "%zz".
		return change(func(s string) string {
			if out, err := url.PathUnescape(s); err == nil {
				return out
			}
			return s
		}), nil
	}
	where := n
	if as != nil {
		where = as
	}
	want := map[kind]string{
		kindText: "lower, basename, url_decode, sha256 or nothing", kindUint: "int", kindPort: "port", kindIP: "ip",
		kindTime: "time or time_utc", kindCode: "int", kindLong: "int", kindHash: "sha256",
	}
	return nil, at(where, "field %q wants as: %s", field, want[k])
}

// timeLayouts là danh sách đóng các dạng giờ mà as: time thử lần lượt (ADR-0057): RFC 3339, access log của nginx và
// Apache, Suricata, CEF và BIND. Dạng không ghi múi giờ thì lấy múi của nguồn.
var timeLayouts = []string{
	time.RFC3339Nano,
	"02/Jan/2006:15:04:05 -0700",
	"2006-01-02T15:04:05.999999999-0700",
	"Jan _2 2006 15:04:05",
	"02-Jan-2006 15:04:05.000",
}

// parseTime đổi s thành mili giây epoch dương. Ngoài timeLayouts còn nhận số epoch và dạng "2006-01-02 15:04:05" của
// parsePlainTime (ADR-0064).
func parseTime(s string, loc *time.Location) (uint64, bool) {
	if ms, ok := parseEpoch(s); ok {
		return ms, true
	}
	if loc == nil {
		loc = time.UTC
	}
	// Dạng này đi trước: nhận ra bằng một byte ở vị trí 10, nên dòng PostgreSQL, IIS không phải hỏng hết timeLayouts
	// (mỗi lần hỏng cấp phát một lỗi) rồi mới tới lượt.
	if len(s) >= len(plainLayout) && s[10] == ' ' && s[4] == '-' {
		t, ok := parsePlainTime(s, loc)
		if !ok || t.UnixMilli() <= 0 {
			return 0, false
		}
		return uint64(t.UnixMilli()), true //nolint:gosec // G115: vừa kiểm là dương
	}
	for _, layout := range timeLayouts {
		if t, err := time.ParseInLocation(layout, s, loc); err == nil && t.UnixMilli() > 0 {
			return uint64(t.UnixMilli()), true //nolint:gosec // G115: vừa kiểm là dương
		}
	}
	return 0, false
}

// plainLayout là phần ngày giờ của dạng mà PostgreSQL và IIS ghi. time.Parse nhận thêm phần lẻ của giây dù layout
// không nêu.
const plainLayout = "2006-01-02 15:04:05"

// parsePlainTime đọc "2006-01-02 15:04:05[.phần lẻ]", sau đó có thể là một dấu cách và múi: UTC, GMT, ±hh, ±hhmm, ±hh:mm,
// hay tên viết tắt 2 tới 5 chữ hoa. Tên viết tắt bị bỏ qua và giờ tính theo loc: cùng một tên chỉ nhiều múi (IST, CST),
// đoán thì sai lặng lẽ (ADR-0064, cái mất: nguồn đặt sai múi thì lệch). Không múi cũng tính theo loc.
func parsePlainTime(s string, loc *time.Location) (time.Time, bool) {
	stamp := s
	if i := strings.IndexByte(s[len(plainLayout):], ' '); i >= 0 {
		stamp = s[:len(plainLayout)+i]
		zone := s[len(stamp)+1:]
		switch {
		case zone == "UTC" || zone == "GMT":
			loc = time.UTC
		case zone != "" && (zone[0] == '+' || zone[0] == '-'):
			offset, ok := zoneOffset(zone)
			if !ok {
				return time.Time{}, false
			}
			loc = time.FixedZone("", offset)
		case len(zone) < 2 || len(zone) > 5 || strings.Trim(zone, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "":
			return time.Time{}, false
		}
	}
	t, err := time.ParseInLocation(plainLayout, stamp, loc)
	return t, err == nil
}

// zoneOffset đổi "±hh", "±hhmm" hay "±hh:mm" thành số giây lệch so với UTC. Giờ quá 23 hay phút quá 59 không phải một múi.
func zoneOffset(zone string) (int, bool) {
	digits := zone[1:]
	if len(digits) == 5 && digits[2] == ':' {
		digits = digits[:2] + digits[3:]
	}
	if len(digits) == 2 {
		digits += "00"
	}
	n, err := strconv.ParseUint(digits, 10, 16)
	if err != nil || len(digits) != 4 || n/100 > 23 || n%100 > 59 {
		return 0, false
	}
	seconds := int(n/100)*3600 + int(n%100)*60
	if zone[0] == '-' {
		seconds = -seconds
	}
	return seconds, true
}

// sha256Label đứng trước băm SHA-256 trong trường Hashes của Sysmon: "SHA1=…,SHA256=…,IMPHASH=…".
const sha256Label = "SHA256="

// findSHA256 lấy SHA-256 từ s: s là đúng 64 chữ hex, hay có "SHA256=" theo sau đúng 64 chữ hex (ADR-0064). Kết quả là chữ
// thường. Một dãy hex dài hơn 64 không phải SHA-256 nên không cắt bớt lấy đầu.
func findSHA256(s string) (string, bool) {
	if i := strings.Index(s, sha256Label); i >= 0 {
		s = s[i+len(sha256Label):]
		if end := strings.IndexFunc(s, notHex); end >= 0 {
			s = s[:end]
		}
	}
	if len(s) != 2*sha256.Size || strings.IndexFunc(s, notHex) >= 0 {
		return "", false
	}
	return strings.ToLower(s), true
}

// notHex báo r không phải chữ số hệ 16.
func notHex(r rune) bool {
	return (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F')
}

// parseEpoch đọc số epoch. Đơn vị suy từ số chữ số của phần nguyên, vì tệp parser không khai đơn vị: 9 tới 11 là giây,
// 12 tới 14 mili, 15 tới 17 micro, 18 và 19 nano. Ngắn hơn thế không phải một thời điểm hợp lý. Phần thập phân chỉ có
// nghĩa với giây; với đơn vị nhỏ hơn nó dưới mili giây nên bỏ.
func parseEpoch(s string) (uint64, bool) {
	whole, fraction, dotted := strings.Cut(s, ".")
	n, err := strconv.ParseUint(whole, 10, 64)
	if err != nil || (dotted && fraction == "") || strings.Trim(fraction, "0123456789") != "" {
		return 0, false
	}
	switch digits := len(whole); {
	case n == 0 || digits < 9 || digits > 19:
		return 0, false
	case digits <= 11:
		millis, _ := strconv.ParseUint((fraction + "000")[:3], 10, 16) // vừa kiểm là toàn chữ số
		return n*1000 + millis, true
	case digits <= 14:
		return n, true
	case digits <= 17:
		return n / 1_000, true
	}
	return n / 1_000_000, true
}

// splitter biên dịch split: {by, take}, lấy phần thứ take (từ 0) sau khi cắt theo by; nil khi không khai.
func splitter(n *yaml.Node) (func(string) string, error) {
	if n == nil {
		return nil, nil
	}
	m, err := fields(n, "by", "take")
	if err != nil {
		return nil, err
	}
	by, err := required(n, m, "by")
	if err != nil {
		return nil, err
	}
	if m["take"] == nil {
		return nil, at(n, "split: missing key %q", "take")
	}
	take, err := integer(m["take"])
	if err != nil {
		return nil, err
	}
	return func(s string) string {
		for range take {
			var found bool
			if _, s, found = strings.Cut(s, by); !found {
				return ""
			}
		}
		part, _, _ := strings.Cut(s, by)
		return part
	}, nil
}

// core đọc danh sách trường cốt lõi; mỗi tên phải là trường mà parser ghi được.
func core(n *yaml.Node) ([]string, error) {
	if n == nil {
		return nil, nil
	}
	if n.Kind != yaml.SequenceNode {
		return nil, at(n, "core must be a list of fields")
	}
	var out []string
	for _, item := range n.Content {
		if _, ok := targetFor(item.Value); !ok {
			return nil, at(item, "unknown field %q", item.Value)
		}
		out = append(out, item.Value)
	}
	return out, nil
}
