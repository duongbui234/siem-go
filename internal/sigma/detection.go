package sigma

import (
	"net/netip"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/siem-go/internal/query"
)

// Tệp này dịch khối detection: đi theo cây condition, mở từng selection thành điều kiện trên các trường của loại log.
// Tham số neg đi theo suốt đường xuống và đúng khi điều kiện đang dựng nằm dưới số lẻ lần NOT, vì ở đó "khớp rộng hơn"
// hoá thành "bỏ sót".

// keywordField là trường mà từ khoá trần của Sigma được tìm: cả dòng log gốc.
const keywordField = "raw_data"

// xmlEscaped là các ký tự mà XML của Windows có thể viết thành thực thể trong log gốc.
const xmlEscaped = `"'<>&`

// numberRe là dạng số mà query so được theo giá trị: tối đa 15 chữ số.
var numberRe = regexp.MustCompile(`^-?[0-9]+(\.[0-9]+)?$`)

// translator là trạng thái của một lần dịch. Không dùng lại, không dùng ở hai goroutine.
type translator struct {
	src        *source
	terms      int // số điều kiện còn được dựng (maxTerms)
	notes      *[]string
	selections map[string]*yaml.Node
}

// note thêm một ghi chú cho người đọc luật.
func (t *translator) note(text string) { *t.notes = append(*t.notes, text) }

// term trừ một điều kiện vào ngân sách; hết thì luật không dịch.
func (t *translator) term() error {
	if t.terms--; t.terms < 0 {
		return skipf(ReasonQueryTooComplex, "the detection expands to more than %d conditions", maxTerms)
	}
	return nil
}

// detection dịch khối detection n: đọc tên các selection theo thứ tự trong tệp, đọc condition, rồi dịch theo nó. Nhiều
// condition (danh sách) là OR. Lỗi là *Skip.
func (t *translator) detection(n *yaml.Node) (expr, error) {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil, skipf(ReasonBadRule, "no detection")
	}
	t.selections = map[string]*yaml.Node{}
	var names, conditions []string
	for k, v := range pairs(n) {
		switch k {
		case "condition":
			conditions = texts(v)
		case "timeframe": // chỉ có nghĩa với phép gộp, mà phép gộp bị từ chối ở condition
		default:
			t.selections[k] = v
			names = append(names, k)
		}
	}
	if len(conditions) == 0 {
		return nil, skipf(ReasonBadRule, "detection has no condition")
	}
	var out orExpr
	for _, text := range conditions {
		c, err := parseCondition(text, names)
		if err != nil {
			return nil, err
		}
		x, err := t.condition(c, false)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, nil
}

// condition dịch một nút của cây condition.
func (t *translator) condition(c cond, neg bool) (expr, error) {
	// each dịch mọi toán hạng cùng một chiều.
	each := func(args []cond) ([]expr, error) {
		out := make([]expr, len(args))
		for i, a := range args {
			x, err := t.condition(a, neg)
			if err != nil {
				return nil, err
			}
			out[i] = x
		}
		return out, nil
	}
	switch n := c.(type) {
	case condAnd:
		args, err := each(n)
		return andExpr(args), err
	case condOr:
		args, err := each(n)
		return orExpr(args), err
	case condNot:
		x, err := t.condition(n.x, !neg)
		return notExpr{x}, err
	case condRef:
		return t.selection(t.selections[string(n)], neg)
	}
	return nil, skipf(ReasonBadRule, "empty condition")
}

// selection dịch một selection: đối tượng là AND của từng khoá, danh sách đối tượng là OR, còn chữ hay danh sách chữ là từ
// khoá tìm trong log gốc.
func (t *translator) selection(n *yaml.Node, neg bool) (expr, error) {
	switch {
	case n.Kind == yaml.MappingNode && len(n.Content) > 0:
		var out andExpr
		for k, v := range pairs(n) {
			x, err := t.item(k, v, neg)
			if err != nil {
				return nil, err
			}
			out = append(out, x)
		}
		return out, nil
	case n.Kind == yaml.SequenceNode && len(n.Content) > 0:
		var out orExpr
		var words []*yaml.Node
		for _, c := range n.Content {
			if c.Kind == yaml.ScalarNode {
				words = append(words, c)
				continue
			}
			if c.Kind != yaml.MappingNode {
				return nil, skipf(ReasonBadRule, "a selection list holds maps or words")
			}
			x, err := t.selection(c, neg)
			if err != nil {
				return nil, err
			}
			out = append(out, x)
		}
		if len(words) > 0 {
			x, err := t.keywords(words, modifiers{op: opEq}, neg)
			if err != nil {
				return nil, err
			}
			out = append(out, x)
		}
		return out, nil
	case n.Kind == yaml.ScalarNode && n.ShortTag() != "!!null":
		return t.keywords([]*yaml.Node{n}, modifiers{op: opEq}, neg)
	}
	return nil, skipf(ReasonBadRule, "empty selection")
}

// valueNodes trả các giá trị của một khoá: một giá trị đơn hay một danh sách giá trị đơn.
func valueNodes(n *yaml.Node) ([]*yaml.Node, error) {
	list := []*yaml.Node{n}
	if n.Kind == yaml.SequenceNode {
		list = n.Content
	}
	if len(list) == 0 {
		return nil, skipf(ReasonBadRule, "empty value list")
	}
	for _, v := range list {
		if v.Kind != yaml.ScalarNode {
			return nil, skipf(ReasonBadRule, "a value must be a string, a number, a boolean or null")
		}
	}
	return list, nil
}

// item dịch một dòng "Trường|modifier: giá trị". Khoá không có tên trường là từ khoá.
func (t *translator) item(key string, v *yaml.Node, neg bool) (expr, error) {
	pieces := strings.Split(key, "|")
	name := pieces[0]
	m, err := parseModifiers(pieces[1:])
	if err != nil {
		return nil, err
	}
	values, err := valueNodes(v)
	if err != nil {
		return nil, err
	}
	if m.neq {
		neg = !neg
	}
	var x expr
	if name == "" {
		if x, err = t.keywords(values, m, neg); err != nil {
			return nil, err
		}
	} else {
		targets, notes, err := t.src.targets(name)
		if err != nil {
			return nil, err
		}
		*t.notes = append(*t.notes, notes...)
		each := make([]expr, len(values))
		for i, value := range values {
			if each[i], err = t.match(name, targets, value, m, neg); err != nil {
				return nil, err
			}
		}
		x = combine(each, m.all)
	}
	if m.neq {
		return notExpr{x}, nil
	}
	return x, nil
}

// combine nối các điều kiện của một danh sách giá trị: OR, hay AND khi có |all.
func combine(args []expr, all bool) expr {
	if all {
		return andExpr(args)
	}
	return orExpr(args)
}

// keywords dịch các từ khoá trần thành phép tìm trong log gốc. Từ mà XML của Windows viết khác thì bỏ, nhưng chỉ khi việc
// bỏ không làm luật bỏ sót hơn mức đã ghi chú: còn lại ít nhất một từ, và không phải đang bỏ một điều kiện AND nằm dưới
// NOT (bộ lọc trừ sẽ ăn rộng ra).
func (t *translator) keywords(values []*yaml.Node, m modifiers, neg bool) (expr, error) {
	if m.exists || m.cidr || m.compare != 0 {
		return nil, skipf(ReasonUnsupportedModifier, "keywords cannot use this modifier")
	}
	if !m.re {
		m.op = opContains // từ khoá của Sigma khớp ở bất kỳ đâu trong dòng
	}
	target := []target{{field: keywordField}}
	var out []expr
	var dropped []string
	for _, v := range values {
		if v.ShortTag() == "!!null" {
			return nil, skipf(ReasonBadRule, "a keyword cannot be null")
		}
		if t.src.XML && !m.re && len(m.encodings) == 0 && strings.ContainsAny(v.Value, xmlEscaped) {
			dropped = append(dropped, strconv.Quote(v.Value))
			continue
		}
		x, err := t.match("keyword", target, v, m, neg)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	if len(dropped) > 0 {
		if len(out) == 0 || m.all && neg {
			return nil, skipf(ReasonUnsearchableKeyword, "Windows XML writes %s differently", strings.Join(dropped, ", "))
		}
		t.note("bỏ từ khoá " + strings.Join(dropped, ", ") + ": XML của Windows viết dấu nháy, <, >, & theo cách khác")
	}
	return combine(out, m.all), nil
}

// caseSensitive xử lý một phép mà bản gốc phân biệt hoa thường còn câu tìm thì không: ngoài NOT thì dịch và ghi chú, dưới
// NOT thì không dịch.
func (t *translator) caseSensitive(name string, neg bool) error {
	if neg {
		return skipf(ReasonCaseSensitiveNegated, "%s is compared case sensitively under not", name)
	}
	t.note("trường " + name + ": bản gốc phân biệt hoa thường, câu tìm thì không, nên khớp rộng hơn")
	return nil
}

// match dịch một giá trị của trường name trên các chỗ tìm targets. Khớp một chỗ là khớp. Lỗi là *Skip.
func (t *translator) match(name string, targets []target, v *yaml.Node, m modifiers, neg bool) (expr, error) {
	null := v.ShortTag() == "!!null"
	switch {
	case m.exists:
		want, err := strconv.ParseBool(strings.ToLower(v.Value))
		if err != nil || v.Kind != yaml.ScalarNode {
			return nil, skipf(ReasonBadValue, "%s|exists takes true or false", name)
		}
		return t.presence(targets, want)
	case null:
		return t.presence(targets, false)
	case m.cidr:
		return t.cidr(name, targets, v.Value)
	case m.compare != 0:
		if !numberRe.MatchString(v.Value) || len(strings.Trim(v.Value, "-.")) > 15 {
			return nil, skipf(ReasonBadValue, "%s: %q is not a number", name, v.Value)
		}
		return t.over(targets, func(tg target) (expr, error) {
			if query.KindOf(tg.field) == query.KindIP {
				return constant(false), nil
			}
			return leaf{field: tg.field, op: m.compare, values: []string{v.Value}}, nil
		})
	case m.re:
		return t.regex(name, targets, v.Value, m, neg)
	}
	// Bộ đọc coi "-" của Windows là không có và không lưu nó, nên luật tìm "-" là luật tìm trường thiếu.
	if t.src.XML && v.Value == "-" && m.op == opEq && len(m.encodings) == 0 && name != "keyword" {
		return t.presence(targets, false)
	}
	var variants [][]part
	switch {
	case len(m.encodings) > 0:
		plain := splitWildcards(v.Value)
		if len(plain) != 1 || plain[0].kind != partText {
			return nil, skipf(ReasonBadValue, "%s: an encoded value cannot be empty or hold wildcards", name)
		}
		for _, s := range encode(plain[0].text, m.encodings) {
			variants = append(variants, []part{{kind: partText, text: s}})
		}
		// base64 phân biệt hoa thường theo bản chất, nhưng Sigma mặc định vẫn so không phân biệt; chỉ |cased mới đòi.
	case v.ShortTag() != "!!str":
		variants = [][]part{{{kind: partText, text: v.Value}}}
	default:
		variants = [][]part{splitWildcards(v.Value)}
	}
	if m.cased && slicesContainLetter(variants) {
		if err := t.caseSensitive(name, neg); err != nil {
			return nil, err
		}
	}
	out := make(orExpr, len(variants))
	for i, parts := range variants {
		parts = wrap(parts, m.op)
		// Giá trị rỗng là "trường thiếu", tức thiếu ở mọi chỗ tìm: phải phủ định ngoài cả OR, không phải từng chỗ một
		// (thiếu Image của Sysmon thì sự kiện 4688 nào cũng đúng).
		if len(parts) == 0 {
			return t.presence(targets, false)
		}
		x, err := t.over(targets, func(tg target) (expr, error) { return t.value(tg, parts, m.windash) })
		if err != nil {
			return nil, err
		}
		out[i] = x
	}
	return out, nil
}

// slicesContainLetter báo một biến thể nào đó có chữ cái ASCII.
func slicesContainLetter(variants [][]part) bool {
	for _, parts := range variants {
		for _, p := range parts {
			if hasASCIILetter(p.text) {
				return true
			}
		}
	}
	return false
}

// over dựng điều kiện cho từng chỗ tìm rồi nối bằng OR; chỗ chỉ đúng ở một số sự kiện được kèm điều kiện đó.
func (t *translator) over(targets []target, build func(target) (expr, error)) (expr, error) {
	out := make(orExpr, len(targets))
	for i, tg := range targets {
		if err := t.term(); err != nil {
			return nil, err
		}
		x, err := build(tg)
		if err != nil {
			return nil, err
		}
		if tg.guard != "" {
			x = andExpr{tg.guard, x}
		}
		out[i] = x
	}
	return out, nil
}

// presence là "trường có giá trị" (want) hay "trường thiếu". Trường có hai chỗ tìm thì thiếu nghĩa là thiếu ở cả hai, nên
// phải phủ định ngoài cả OR.
func (t *translator) presence(targets []target, want bool) (expr, error) {
	x, err := t.over(targets, func(tg target) (expr, error) { return leaf{field: tg.field, op: opHas}, nil })
	if err != nil || want {
		return x, err
	}
	return notExpr{x}, nil
}

// cidr dịch |cidr. Chỉ trường IP so dải được; trường chữ thì câu tìm không có phép nào cùng nghĩa trong bộ lọc.
func (t *translator) cidr(name string, targets []target, value string) (expr, error) {
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return nil, skipf(ReasonBadValue, "%s: %q is not a CIDR range", name, value)
	}
	ips := 0
	x, err := t.over(targets, func(tg target) (expr, error) {
		if query.KindOf(tg.field) != query.KindIP {
			return constant(false), nil
		}
		ips++
		return leaf{field: tg.field, op: opCIDR, values: []string{prefix.String()}}, nil
	})
	if err == nil && ips == 0 {
		return nil, skipf(ReasonBadValue, "%s: CIDR needs an IP address field", name)
	}
	return x, err
}

// regex dịch |re. Cú pháp phải là RE2; mẫu phân biệt hoa thường (không có cờ i) thì theo luật của caseSensitive.
func (t *translator) regex(name string, targets []target, source string, m modifiers, neg bool) (expr, error) {
	if m.flags != "" {
		source = "(?" + m.flags + ")" + source
	}
	parsed, err := checkRegex(source)
	if err != nil {
		return nil, err
	}
	if !strings.Contains(m.flags, "i") && caseMatters(parsed) {
		if err := t.caseSensitive(name, neg); err != nil {
			return nil, err
		}
	}
	return t.over(targets, func(tg target) (expr, error) {
		return leaf{field: tg.field, op: opRegex, values: []string{source}}, nil
	})
}

// checkRegex đòi mẫu đúng cú pháp RE2 và nằm trong hai trần của query (độ dài, cỡ chương trình). Hỏi chính query.Compile
// cho trần thứ hai, để không có bản thứ hai của cách ước lượng.
func checkRegex(source string) (*syntax.Regexp, error) {
	if len(source) > maxPatternBytes {
		return nil, skipf(ReasonRegexTooLarge, "the pattern is longer than %d bytes", maxPatternBytes)
	}
	parsed, err := syntax.Parse(source, syntax.Perl)
	if err != nil {
		return nil, skipf(ReasonRegexUnsupported, "%s", err.Error())
	}
	var b strings.Builder
	renderLeaf(&b, leaf{field: keywordField, op: opRegex, values: []string{source}})
	if _, err := query.Compile(b.String()); err != nil {
		return nil, skipf(ReasonRegexTooLarge, "%s", err.Error())
	}
	return parsed, nil
}

// value dựng phép so của một giá trị đã tách mẩu (không rỗng) trên một chỗ tìm, chọn phép rẻ nhất diễn đạt đúng nó:
// "=", CONTAINS, STARTSWITH, ENDSWITH, còn lại là regex.
func (t *translator) value(tg target, parts []part, windash bool) (expr, error) {
	dash := windash && hasDash(parts)
	// shape là dãy loại mẩu: "t" chữ, "*" nhiều, "?" một.
	var shape, text strings.Builder
	for _, p := range parts {
		shape.WriteByte(" t*?"[p.kind])
		text.WriteString(p.text)
	}
	s := text.String()
	// Trường IP và trường số chỉ nhận hằng đúng kiểu sau "="; hằng sai kiểu không bằng giá trị nào của trường.
	equals := func() expr {
		switch query.KindOf(tg.field) {
		case query.KindIP:
			if a, err := netip.ParseAddr(s); err != nil || a.Zone() != "" || a == netip.IPv6Unspecified() {
				return constant(false)
			}
		case query.KindNumber:
			if !numberRe.MatchString(s) || len(strings.Trim(s, "-.")) > 15 {
				return constant(false)
			}
		case query.KindString, query.KindEventID:
		}
		return leaf{field: tg.field, op: opEq, values: []string{s}}
	}
	switch kind := shape.String(); {
	case kind == "*":
		return leaf{field: tg.field, op: opHas}, nil
	case kind == "t" && !dash && !tg.stem:
		return equals(), nil
	case kind == "*t*" && !dash:
		return leaf{field: tg.field, op: opContains, values: []string{s}}, nil
	case kind == "t*" && !dash:
		return leaf{field: tg.field, op: opStarts, values: []string{s}}, nil
	case kind == "*t" && !dash && !tg.stem:
		return leaf{field: tg.field, op: opEnds, values: []string{s}}, nil
	}
	source := pattern(parts, dash, tg.stem)
	if _, err := checkRegex(source); err != nil {
		return nil, err
	}
	return leaf{field: tg.field, op: opRegex, values: []string{source}}, nil
}
