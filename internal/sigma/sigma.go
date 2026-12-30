// Package sigma dịch một luật Sigma thành một luật tức thời của siem-go (LLD 13 mục 3.3). Đầu vào là chữ YAML của một
// luật và bảng nguồn log (Sources); đầu ra là câu truy vấn cùng tệp luật ở chế độ draft, hoặc lý do không dịch được
// (*Skip). Gói chỉ import query trong repo, không đọc tệp, không gọi mạng; mọi hàm dùng đồng thời được.
//
// Nguyên tắc khi một luật Sigma nói điều ngôn ngữ truy vấn không nói được đúng: bộ dịch khớp rộng hơn bản gốc và ghi
// điều đó vào Rule.Notes; chỗ nào "rộng hơn" hoá thành bỏ sót (nằm dưới số lẻ lần NOT) thì không dịch luật đó. Có hai chỗ
// luật dịch được mà khớp hẹp hơn, cả hai đều ghi vào Notes: một từ khoá trong danh sách mà XML của Windows viết khác thì
// bị bỏ, và một trường mà parser chuyển vào cột câu tìm không đọc được thì không khớp những sự kiện đó.
package sigma

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/siem-go/internal/query"
)

// Các trần của một lần dịch. Luật đến từ tệp của người khác, nên mọi thứ lớn theo nó đều có trần (INV-10).
const (
	maxRuleBytes  = 64 << 10 // một tệp luật (LLD 13 mục 5)
	maxQueryBytes = 8 << 10  // bằng trần độ dài câu của query; kiểm trước để gọi đúng tên lý do
	// maxTerms là số điều kiện được dựng cho một luật. Một câu 8 KiB không chứa nổi quá chừng này, nên trần không từ chối
	// luật nào dịch được; nó chặn luật tham chiếu một selection lớn hàng nghìn lần làm bộ nhớ phình.
	maxTerms    = 4096
	maxTitle    = 200 // ký tự; bằng trần name của tệp luật
	maxAuthor   = 200 // ký tự; bằng trần author của tệp luật
	maxNote     = 500 // ký tự; bằng trần ignore_when của tệp luật
	maxAttack   = 10  // số mã ATT&CK; bằng trần technique của tệp luật
	ruleVersion = 1
)

// Rule là một luật đã dịch.
type Rule struct {
	ID         string // "sigma-<uuid của luật gốc>"
	Title      string
	Author     string // nguyên văn, chỉ gộp xuống một dòng: DRL 1.1 đòi giữ ghi công
	Level      string // mức theo chữ của siem-go: info, low, medium, high, critical
	Query      string
	Techniques []string
	YAML       []byte   // tệp luật siem-go: realtime, mode draft
	Notes      []string // chỗ luật dịch khớp khác bản gốc hay thiếu dữ liệu, bằng tiếng Việt
	// Reference là liên kết tới tệp luật gốc mà DRL 1.1 đòi giữ; kho điền nó (Load), Translate để rỗng.
	Reference string
	LogSource string // logsource của luật gốc, như "product=windows category=process_creation"
	// Passthrough báo tên trường của luật không được máy kiểm: mục của bảng nhận mọi tên, nên một tên sai cho luật không
	// bao giờ kêu.
	Passthrough bool
}

// Reason là mã của một lý do không dịch. Danh sách đóng, để báo cáo cộng được.
type Reason string

// Các lý do không dịch.
const (
	ReasonUnknownLogsource     Reason = "unknown_logsource"      // loại log không có trong bảng, hay không parser nào sinh
	ReasonUnknownField         Reason = "unknown_field"          // trường loại log này không có
	ReasonUnsearchableField    Reason = "unsearchable_field"     // log có trường nhưng câu tìm chưa đọc được
	ReasonUnsupportedModifier  Reason = "unsupported_modifier"   // fieldref, expand, phép thời gian, hay ghép không dịch được
	ReasonUnsupportedCondition Reason = "unsupported_condition"  // condition có "|" hay dạng ngoài văn phạm
	ReasonCorrelation          Reason = "correlation"            // luật tương quan
	ReasonMultipleDocuments    Reason = "multiple_documents"     // một tệp nhiều tài liệu YAML
	ReasonBadRule              Reason = "bad_rule"               // thiếu khoá bắt buộc hay tham chiếu selection không có
	ReasonMissingID            Reason = "missing_id"             // không có id dạng UUID để đặt mã luật
	ReasonAttributionTooLong   Reason = "attribution_too_long"   // author quá dài, mà ghi công không được cắt
	ReasonCaseSensitiveNegated Reason = "case_sensitive_negated" // phép phân biệt hoa thường nằm dưới NOT
	ReasonUnsearchableKeyword  Reason = "unsearchable_keyword"   // từ khoá XML viết khác, mà bỏ nó thì sai nghĩa
	ReasonBadValue             Reason = "bad_value"              // giá trị không diễn đạt được trên trường đó
	ReasonRegexUnsupported     Reason = "regex_unsupported"      // cú pháp ngoài RE2
	ReasonRegexTooLarge        Reason = "regex_too_large"        // mẫu quá trần của query
	ReasonQueryTooLong         Reason = "query_too_long"         // câu quá 8 KiB
	ReasonQueryTooComplex      Reason = "query_too_complex"      // quá trần số nút hay độ sâu của query
	ReasonNeverMatches         Reason = "never_matches"          // không sự kiện nào thoả được
	ReasonNeverOneRecord       Reason = "never_one_record"       // đòi trường của hai loại bản ghi, mà mỗi dòng chỉ là một
	ReasonMatchesEverything    Reason = "matches_everything"     // phần detection luôn đúng: luật sẽ kêu cả loại log
	ReasonQueryRejected        Reason = "query_rejected"         // query từ chối câu vừa sinh: lỗi của bộ dịch
	// Ba lý do của riêng kho (Load), cho tệp mà Translate không nhận là một luật.
	ReasonTooLarge    Reason = "too_large"    // tệp quá 64 KiB, không đọc quá trần
	ReasonUnreadable  Reason = "unreadable"   // YAML hỏng hay không phải một luật
	ReasonDuplicateID Reason = "duplicate_id" // hai tệp cùng id: tệp sau bị bỏ
)

// Skip là lỗi của một luật đọc được mà không dịch được.
type Skip struct {
	Reason Reason
	Detail string // tiếng Anh, như mọi lỗi
}

// Error viết mã lý do rồi chi tiết.
func (s *Skip) Error() string { return "sigma: " + string(s.Reason) + ": " + s.Detail }

// skipf dựng *Skip với chi tiết theo khuôn.
func skipf(reason Reason, format string, args ...any) *Skip {
	return &Skip{Reason: reason, Detail: fmt.Sprintf(format, args...)}
}

// uuidRe là dạng id mà đặc tả Sigma đòi.
var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// attackRe nhận thẻ kỹ thuật ATT&CK của Sigma, như "attack.t1059.001".
var attackRe = regexp.MustCompile(`^attack\.(t\d{4}(?:\.\d{3})?)$`)

// severities đổi level của Sigma sang severity của tệp luật.
var severities = map[string]string{
	"informational": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical",
}

// Translate dịch một luật Sigma. Lỗi là *Skip khi luật đọc được mà không dịch được; lỗi khác là doc không phải một luật
// Sigma (quá 64 KiB, YAML hỏng, không phải đối tượng khoá và giá trị). Kết quả chỉ phụ thuộc doc và sources.
func Translate(doc []byte, sources Sources) (Rule, error) {
	rule, _, err := translate(doc, sources, "")
	return rule, err
}

// translate là thân của Translate, thêm hai thứ kho cần: reference ghi vào tệp luật, và logsource đọc được của luật
// (rỗng khi chưa đọc tới), kể cả khi không dịch, để báo cáo đếm theo loại log.
func translate(doc []byte, sources Sources, reference string) (Rule, logSource, error) {
	var from logSource
	root, err := readRule(doc)
	if err != nil {
		return Rule{}, from, err
	}
	if n := root["logsource"]; n != nil {
		_ = n.Decode(&from) // hỏng thì sourceOf dưới đây gọi đúng tên lỗi; ở đây chỉ để đếm
	}
	if _, ok := root["correlation"]; ok {
		return Rule{}, from, skipf(ReasonCorrelation, "correlation rules are not translated")
	}
	src, err := sourceOf(root["logsource"], sources)
	if err != nil {
		return Rule{}, from, err
	}
	rule, file, err := metadata(root)
	if err != nil {
		return Rule{}, from, err
	}
	t := &translator{src: src, terms: maxTerms, notes: &rule.Notes}
	body, err := t.detection(root["detection"])
	if err != nil {
		return Rule{}, from, err
	}
	rule.Query, err = buildQuery(src, body)
	if err != nil {
		return Rule{}, from, err
	}
	if src.Records != nil {
		rule.Notes = append(rule.Notes, fmt.Sprintf("loại log này ghi một việc thành nhiều dòng, mỗi dòng một loại bản ghi "+
			"(unmapped.%s), và luật xét từng dòng một: điều kiện đòi hai loại bản ghi cùng lúc không bao giờ đúng, còn phần "+
			"loại trừ dựa vào bản ghi khác thì không loại được gì", src.Records.Field))
	}
	rule.Notes = unique(rule.Notes)
	rule.Reference, rule.LogSource, rule.Passthrough = reference, src.LogSource.String(), src.Passthrough
	file.Query, file.Entity, file.Reference = rule.Query, src.Entity, reference
	if rule.YAML, err = yaml.Marshal(file); err != nil {
		return Rule{}, from, fmt.Errorf("sigma: write rule file: %w", err)
	}
	return rule, from, nil
}

// buildQuery ghép bộ lọc của loại log với phần detection đã dịch, rồi đòi query biên dịch được, và với loại log ghi nhiều
// bản ghi thì đòi có một dòng đơn lẻ qua được câu (nếu không, luật dịch ra là luật câm). Lỗi là *Skip.
func buildQuery(src *source, body expr) (string, error) {
	body = simplify(body)
	if c, ok := body.(constant); ok {
		if c {
			return "", skipf(ReasonMatchesEverything, "the detection is always true for %s", src.LogSource)
		}
		return "", skipf(ReasonNeverMatches, "no event can satisfy the detection")
	}
	all := make(andExpr, 0, len(src.Filter)+1)
	for _, f := range src.Filter {
		all = append(all, snippet(f))
	}
	if and, ok := body.(andExpr); ok {
		all = append(all, and...)
	} else {
		all = append(all, body)
	}
	var b strings.Builder
	render(&b, all, false)
	q := b.String()
	if len(q) > maxQueryBytes {
		return "", skipf(ReasonQueryTooLong, "the query is %d bytes, the limit is %d", len(q), maxQueryBytes)
	}
	plan, err := query.Compile(q)
	if err != nil {
		var syntax *query.SyntaxError
		if errors.As(err, &syntax) && (strings.HasPrefix(syntax.Msg, "query has more than") || strings.HasPrefix(syntax.Msg, "query nests")) {
			return "", skipf(ReasonQueryTooComplex, "%s", syntax.Msg)
		}
		return "", skipf(ReasonQueryRejected, "%s", err.Error())
	}
	if src.Records != nil && !slices.ContainsFunc(src.groups(), plan.CanMatch) {
		return "", skipf(ReasonNeverOneRecord, "%s writes one record per line, and no single record can satisfy the detection",
			src.LogSource)
	}
	return q, nil
}

// readRule đọc đúng một tài liệu YAML thành các khoá tầng ngoài cùng. Bí danh và khoá lặp bị từ chối: bí danh cho một tệp
// nhỏ nở thành rất lớn, còn khoá lặp làm một selection lặng lẽ mất.
func readRule(doc []byte) (map[string]*yaml.Node, error) {
	if len(doc) > maxRuleBytes {
		return nil, fmt.Errorf("sigma: the rule is larger than %d bytes", maxRuleBytes)
	}
	dec := yaml.NewDecoder(bytes.NewReader(doc))
	var first yaml.Node
	if err := dec.Decode(&first); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("sigma: the file is empty")
		}
		return nil, fmt.Errorf("sigma: read YAML: %w", err)
	}
	if len(first.Content) != 1 || first.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("sigma: a rule is a mapping of keys to values")
	}
	if err := checkTree(first.Content[0]); err != nil {
		return nil, fmt.Errorf("sigma: %w", err)
	}
	root := maps.Collect(pairs(first.Content[0]))
	var more yaml.Node
	switch err := dec.Decode(&more); {
	case errors.Is(err, io.EOF):
		return root, nil
	case err != nil:
		return nil, fmt.Errorf("sigma: read YAML: %w", err)
	}
	if _, ok := root["correlation"]; ok {
		return root, nil // Translate gọi đúng tên lý do
	}
	return nil, skipf(ReasonMultipleDocuments, "one rule per file")
}

// checkTree từ chối bí danh, khoá không phải chữ và khoá lặp ở mọi tầng. Đệ quy được vì bộ đọc YAML đã chặn độ sâu và tệp
// không quá 64 KiB.
func checkTree(n *yaml.Node) error {
	switch n.Kind {
	case yaml.AliasNode:
		return errors.New("YAML aliases are not allowed")
	case yaml.MappingNode:
		seen := map[string]bool{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode {
				return errors.New("a key must be a string")
			}
			if seen[k.Value] {
				return fmt.Errorf("line %d: duplicate key", k.Line)
			}
			seen[k.Value] = true
		}
	case yaml.DocumentNode, yaml.SequenceNode, yaml.ScalarNode:
	}
	for _, c := range n.Content {
		if err := checkTree(c); err != nil {
			return err
		}
	}
	return nil
}

// pairs duyệt một đối tượng theo đúng thứ tự viết trong tệp, để câu dịch ra không đổi giữa hai lần chạy.
func pairs(n *yaml.Node) func(yield func(string, *yaml.Node) bool) {
	return func(yield func(string, *yaml.Node) bool) {
		for i := 0; i+1 < len(n.Content); i += 2 {
			if !yield(n.Content[i].Value, n.Content[i+1]) {
				return
			}
		}
	}
}

// sourceOf tìm mục của bảng cho khối logsource. Lỗi là *Skip.
func sourceOf(n *yaml.Node, sources Sources) (*source, error) {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil, skipf(ReasonBadRule, "no logsource")
	}
	var l logSource
	if err := n.Decode(&l); err != nil {
		return nil, skipf(ReasonBadRule, "logsource is not readable")
	}
	src, ok := sources.find(l)
	if !ok {
		return nil, skipf(ReasonUnknownLogsource, "no parser produces %q", l.String())
	}
	return src, nil
}

// ruleFile là tệp luật siem-go mà bộ dịch viết ra; thứ tự trường là thứ tự khoá trong tệp.
type ruleFile struct {
	ID         string   `yaml:"id"`
	Version    int      `yaml:"version"`
	Name       string   `yaml:"name"`
	Author     string   `yaml:"author,omitempty"`
	License    string   `yaml:"license"`
	Reference  string   `yaml:"reference,omitempty"`
	Severity   string   `yaml:"severity"`
	Mode       string   `yaml:"mode"`
	Kind       string   `yaml:"kind"`
	Query      string   `yaml:"query"`
	Entity     []string `yaml:"entity,flow"`
	Technique  []string `yaml:"technique,omitempty,flow"`
	IgnoreWhen string   `yaml:"ignore_when,omitempty"`
}

// metadata đọc phần không phải detection: mã, tên, tác giả, mức, kỹ thuật, ghi chú báo nhầm. Trả Rule đã điền và tệp luật
// còn thiếu query, entity. Lỗi là *Skip.
func metadata(root map[string]*yaml.Node) (Rule, ruleFile, error) {
	var rule Rule
	id := strings.ToLower(scalar(root["id"]))
	if !uuidRe.MatchString(id) {
		return Rule{}, ruleFile{}, skipf(ReasonMissingID, "id must be a UUID")
	}
	rule.ID = "sigma-" + id

	title := oneLine(scalar(root["title"]))
	if title == "" {
		return Rule{}, ruleFile{}, skipf(ReasonBadRule, "no title")
	}
	if cut, did := truncate(title, maxTitle); did {
		title = cut
		rule.Notes = append(rule.Notes, "tên luật bị cắt cho vừa 200 ký tự")
	}
	rule.Title = title

	// author là chữ theo đặc tả; danh sách thì nối lại, để không tên nào mất.
	rule.Author = oneLine(strings.Join(texts(root["author"]), ", "))
	if n := len([]rune(rule.Author)); n > maxAuthor {
		return Rule{}, ruleFile{}, skipf(ReasonAttributionTooLong, "author is %d characters, the limit is %d", n, maxAuthor)
	}

	level := strings.ToLower(scalar(root["level"]))
	severity, ok := severities[level]
	if !ok {
		severity = "medium"
		rule.Notes = append(rule.Notes, "luật không ghi level đọc được, đặt severity medium")
	}
	rule.Level = severity

	for _, tag := range texts(root["tags"]) {
		m := attackRe.FindStringSubmatch(strings.ToLower(tag))
		if m == nil || slices.Contains(rule.Techniques, strings.ToUpper(m[1])) {
			continue
		}
		if len(rule.Techniques) == maxAttack {
			rule.Notes = append(rule.Notes, "luật ghi hơn 10 kỹ thuật ATT&CK, chỉ giữ 10 mã đầu")
			break
		}
		rule.Techniques = append(rule.Techniques, strings.ToUpper(m[1]))
	}

	var falsepositives []string
	for _, s := range texts(root["falsepositives"]) {
		if s = oneLine(s); s != "" && !strings.EqualFold(s, "unknown") {
			falsepositives = append(falsepositives, s)
		}
	}
	ignore, _ := truncate(strings.Join(falsepositives, "; "), maxNote)

	return rule, ruleFile{
		ID: rule.ID, Version: ruleVersion, Name: rule.Title, Author: rule.Author, License: "DRL-1.1",
		Severity: severity, Mode: "draft", Kind: "realtime", Technique: rule.Techniques, IgnoreWhen: ignore,
	}, nil
}

// scalar trả chữ của một giá trị đơn; rỗng khi n không có, là null hay không phải giá trị đơn.
func scalar(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode || n.ShortTag() == "!!null" {
		return ""
	}
	return n.Value
}

// texts trả các chữ của một khoá viết được cả dạng một giá trị lẫn dạng danh sách; phần tử không phải chữ bị bỏ qua.
func texts(n *yaml.Node) []string {
	if n == nil {
		return nil
	}
	if n.Kind != yaml.SequenceNode {
		if s := scalar(n); s != "" {
			return []string{s}
		}
		return nil
	}
	var out []string
	for _, c := range n.Content {
		if s := scalar(c); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// oneLine đưa s về một dòng không ký tự điều khiển, là dạng mà tệp luật nhận.
func oneLine(s string) string {
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }), " ")
}

// truncate cắt s còn tối đa n ký tự, ký tự cuối là "…" khi đã cắt; did báo đã cắt.
func truncate(s string, n int) (out string, did bool) {
	r := []rune(s)
	if len(r) <= n {
		return s, false
	}
	return string(r[:n-1]) + "…", true
}

// unique bỏ ghi chú trùng, giữ thứ tự gặp đầu tiên.
func unique(notes []string) []string {
	seen := map[string]bool{}
	return slices.DeleteFunc(notes, func(s string) bool {
		if seen[s] {
			return true
		}
		seen[s] = true
		return false
	})
}
