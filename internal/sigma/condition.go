package sigma

import (
	"strings"
)

// Tệp này đọc khoá condition của Sigma ("selection and not 1 of filter_*") thành cây. Cây được dịch riêng, vì cùng một
// selection dịch khác nhau tuỳ nó đứng dưới số chẵn hay lẻ lần NOT.

// Trần của một condition. Luật thật dài nhất vài trăm byte và lồng vài tầng.
const (
	maxCondition      = 4 << 10
	maxConditionDepth = 32
)

// cond là một nút của condition. Interface đóng: chỉ bốn kiểu dưới đây.
type cond interface{ isCond() }

// condAnd đúng khi mọi toán hạng đúng.
type condAnd []cond

// condOr đúng khi một toán hạng đúng.
type condOr []cond

// condNot đúng khi x sai.
type condNot struct{ x cond }

// condRef là tên một selection của khối detection.
type condRef string

// isCond đánh dấu condAnd là một cond; không làm gì.
func (condAnd) isCond() {}

// isCond đánh dấu condOr là một cond; không làm gì.
func (condOr) isCond() {}

// isCond đánh dấu condNot là một cond; không làm gì.
func (condNot) isCond() {}

// isCond đánh dấu condRef là một cond; không làm gì.
func (condRef) isCond() {}

// conditionParser đọc theo kiểu đệ quy xuống: not chặt nhất, rồi and, rồi or. Dùng cho một lần đọc.
type conditionParser struct {
	tokens []string
	pos    int
	depth  int      // số "(" và not đang mở
	refs   int      // số tham chiếu còn được tạo
	names  []string // tên selection, theo thứ tự trong tệp
}

// parseCondition đọc text; names là tên các selection theo thứ tự trong tệp. Lỗi là *Skip: dạng ngoài văn phạm (gồm phép
// gộp sau "|"), hay tên không có.
func parseCondition(text string, names []string) (cond, error) {
	if len(text) > maxCondition {
		return nil, skipf(ReasonUnsupportedCondition, "condition is longer than %d bytes", maxCondition)
	}
	if strings.Contains(text, "|") {
		return nil, skipf(ReasonUnsupportedCondition, "aggregations after | are not translated")
	}
	spaced := strings.NewReplacer("(", " ( ", ")", " ) ").Replace(text)
	p := &conditionParser{tokens: strings.Fields(spaced), refs: maxTerms, names: names}
	c, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.tokens) {
		return nil, skipf(ReasonUnsupportedCondition, "unexpected %q", p.tokens[p.pos])
	}
	return c, nil
}

// peek trả mẩu kế, chữ thường để so từ khoá; hết thì rỗng.
func (p *conditionParser) peek() string {
	if p.pos >= len(p.tokens) {
		return ""
	}
	return strings.ToLower(p.tokens[p.pos])
}

// or đọc các vế nối bằng "or".
func (p *conditionParser) or() (cond, error) {
	first, err := p.and()
	if err != nil {
		return nil, err
	}
	out := condOr{first}
	for p.peek() == "or" {
		p.pos++
		next, err := p.and()
		if err != nil {
			return nil, err
		}
		out = append(out, next)
	}
	if len(out) == 1 {
		return first, nil
	}
	return out, nil
}

// and đọc các vế nối bằng "and".
func (p *conditionParser) and() (cond, error) {
	first, err := p.unary()
	if err != nil {
		return nil, err
	}
	out := condAnd{first}
	for p.peek() == "and" {
		p.pos++
		next, err := p.unary()
		if err != nil {
			return nil, err
		}
		out = append(out, next)
	}
	if len(out) == 1 {
		return first, nil
	}
	return out, nil
}

// unary đọc "not x", "( … )", "1 of …", "all of …" hay một tên.
func (p *conditionParser) unary() (cond, error) {
	word := p.peek()
	switch word {
	case "":
		return nil, skipf(ReasonBadRule, "condition ends too early")
	case "not", "(":
		if p.depth++; p.depth > maxConditionDepth {
			return nil, skipf(ReasonUnsupportedCondition, "condition nests deeper than %d levels", maxConditionDepth)
		}
		p.pos++
		defer func() { p.depth-- }()
		if word == "not" {
			x, err := p.unary()
			if err != nil {
				return nil, err
			}
			return condNot{x}, nil
		}
		x, err := p.or()
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, skipf(ReasonBadRule, "condition misses a )")
		}
		p.pos++
		return x, nil
	case ")", "and", "or", "of":
		return nil, skipf(ReasonBadRule, "unexpected %q in condition", word)
	}
	token := p.tokens[p.pos]
	p.pos++
	if p.peek() != "of" {
		return p.ref(token)
	}
	p.pos++
	if word != "1" && word != "all" {
		return nil, skipf(ReasonUnsupportedCondition, "%q of is not translated, only 1 of and all of", token)
	}
	if p.pos >= len(p.tokens) {
		return nil, skipf(ReasonBadRule, "condition ends after of")
	}
	pattern := p.tokens[p.pos]
	p.pos++
	return p.quantified(word == "all", pattern)
}

// ref trả tham chiếu tới selection name, từ chối tên không có.
func (p *conditionParser) ref(name string) (cond, error) {
	for _, n := range p.names {
		if n == name {
			if p.refs--; p.refs < 0 {
				return nil, skipf(ReasonQueryTooComplex, "the condition refers to too many selections")
			}
			return condRef(name), nil
		}
	}
	return nil, skipf(ReasonBadRule, "condition names %q, which detection does not have", name)
}

// quantified mở "1 of pattern" thành OR, "all of pattern" thành AND của các selection khớp. pattern là "them" (mọi
// selection có tên không bắt đầu bằng "_") hay một tên có "*".
func (p *conditionParser) quantified(all bool, pattern string) (cond, error) {
	var out []cond
	for _, name := range p.names {
		if strings.EqualFold(pattern, "them") && !strings.HasPrefix(name, "_") || globMatch(pattern, name) {
			c, err := p.ref(name)
			if err != nil {
				return nil, err
			}
			out = append(out, c)
		}
	}
	switch {
	case len(out) == 0:
		return nil, skipf(ReasonBadRule, "no selection matches %q", pattern)
	case len(out) == 1:
		return out[0], nil
	case all:
		return condAnd(out), nil
	}
	return condOr(out), nil
}

// globMatch báo name khớp pattern, trong đó "*" là chuỗi bất kỳ; pattern không có "*" thì phải bằng hệt.
func globMatch(pattern, name string) bool {
	pieces := strings.Split(pattern, "*")
	if len(pieces) == 1 {
		return pattern == name
	}
	rest, ok := strings.CutPrefix(name, pieces[0])
	if !ok {
		return false
	}
	for _, piece := range pieces[1 : len(pieces)-1] {
		_, after, found := strings.Cut(rest, piece)
		if !found {
			return false
		}
		rest = after
	}
	return strings.HasSuffix(rest, pieces[len(pieces)-1])
}
