package query

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// parser đọc dãy mẩu theo kiểu đệ quy xuống: mỗi luật của văn phạm là một phương thức. Một parser
// dùng cho một lần Compile.
type parser struct {
	toks  []token
	i     int
	depth int    // số "(" và NOT đang mở; chặn đệ quy của bộ phân tích (T-08)
	stats *Stats // nil trước stats; sau stats chỉ thấy trường của by và cột đếm
	// extra là tên các trường động đã gặp, theo thứ tự; Field FieldExtra+i đọc extra[i].
	extra    []string
	warnings []string
}

// peek trả mẩu kế mà không đọc nó. Cuối dãy luôn là tokEOF nên không bao giờ ra ngoài mảng.
func (p *parser) peek() token { return p.toks[p.i] }

// next trả mẩu kế và đi tới. Không đi quá tokEOF.
func (p *parser) next() token {
	t := p.toks[p.i]
	if t.kind != tokEOF {
		p.i++
	}
	return t
}

// isWord báo t là chữ trần bằng kw, không phân biệt hoa thường. Dùng cho từ khoá.
func isWord(t token, kw string) bool { return t.kind == tokWord && strings.EqualFold(t.text, kw) }

// errorf dựng *SyntaxError ở vị trí pos.
func errorf(pos int, format string, args ...any) *SyntaxError {
	return &SyntaxError{Pos: pos, Msg: fmt.Sprintf(format, args...)}
}

// withHint gắn gợi ý vào lỗi và trả chính nó.
func (e *SyntaxError) withHint(hint string) *SyntaxError {
	e.Hint = hint
	return e
}

// query đọc "[earliest=t] [latest=t] bộ lọc { | lệnh }" và trả cây câu.
func (p *parser) query() (*Plan, error) {
	plan := &Plan{}
	if err := p.bounds(plan); err != nil {
		return nil, err
	}
	first := p.peek()
	switch {
	case first.kind == tokEOF:
		return nil, errorf(first.pos, "empty query").withHint("use * to match every event")
	case first.kind == tokWord && first.text == "*":
		p.next() // "*" đứng một mình ở đầu: mọi sự kiện
	default:
		filter, err := p.andExpr()
		if err != nil {
			return nil, err
		}
		plan.Filter = filter
	}
	for commands := 0; p.peek().kind == tokPipe; {
		pipe := p.next()
		if commands++; commands > maxCommands {
			return nil, errorf(pipe.pos, "query has more than %d commands", maxCommands)
		}
		cmd := p.peek()
		switch {
		case isWord(cmd, "where"):
			p.next()
			cond, err := p.andExpr()
			if err != nil {
				return nil, err
			}
			if p.stats == nil {
				plan.Filter = and(plan.Filter, cond)
			} else {
				plan.Having = and(plan.Having, cond)
			}
		case isWord(cmd, "stats"):
			if p.stats != nil {
				return nil, errorf(cmd.pos, "only one stats per query")
			}
			p.next()
			s, err := p.statsCommand()
			if err != nil {
				return nil, err
			}
			p.stats, plan.Stats = s, s
		case cmd.kind == tokWord:
			return nil, errorf(cmd.pos, "unknown command %q", cmd.text).withHint("the commands are stats and where")
		default:
			return nil, errorf(cmd.pos, "expected a command after |").withHint("the commands are stats and where")
		}
	}
	if t := p.peek(); t.kind != tokEOF {
		return nil, errorf(t.pos, "expected | or end of query")
	}
	plan.Extra, plan.Warnings = p.extra, p.warnings
	return plan, nil
}

// bounds đọc "earliest=t" và "latest=t" đứng đầu câu, mỗi cái nhiều nhất một lần, thứ tự tuỳ ý. Một
// chữ "latest" không có phép so theo sau là từ tìm trong log, không phải mốc giờ.
func (p *parser) bounds(plan *Plan) error {
	for {
		t := p.peek()
		var dst **Bound
		switch {
		case isWord(t, "earliest"):
			dst = &plan.Earliest
		case isWord(t, "latest"):
			dst = &plan.Latest
		default:
			return nil
		}
		op := p.toks[p.i+1]
		if op.kind != tokOp && op.kind != tokMatch {
			return nil
		}
		if op.text != "=" {
			return errorf(op.pos, "write %s=", strings.ToLower(t.text))
		}
		if *dst != nil {
			return errorf(t.pos, "%s is given twice", strings.ToLower(t.text))
		}
		p.next()
		p.next()
		v := p.next()
		if v.kind != tokWord && v.kind != tokString {
			return errorf(v.pos, "expected a time").withHint("-24h, now or an RFC 3339 time")
		}
		if err := plain(v); err != nil {
			return err
		}
		b, err := ParseBound(v.text)
		if err != nil {
			e := errorf(v.pos, "%s", err.Error())
			if errors.Is(err, errUnit) {
				return e.withHint("use s, m, h, d or w")
			}
			return e.withHint("write -24h, -7d, now or an RFC 3339 time like 2026-12-28T10:00:00+07:00")
		}
		*dst = &b
	}
}

// plain từ chối một chuỗi có dãy thoát lạ, ở chỗ chuỗi là chữ chứ không phải regex.
func plain(t token) error {
	if t.escape != 0 {
		return errorf(t.escape, `only \" and \\ can be escaped inside a string`).withHint(`write \\ for a backslash`)
	}
	return nil
}

// warnStar nhắc một lần rằng "*" trong ngoặc kép là chữ thường (ADR-0033), khác công cụ khác.
func (p *parser) warnStar(t token) {
	if t.kind == tokString && strings.Contains(t.text, "*") && len(p.warnings) == 0 {
		p.warnings = append(p.warnings, `"*" inside quotes matches a literal asterisk; write it without quotes to use it as a wildcard`)
	}
}

// columnName là tên hợp lệ sau "as": chữ thường, không dấu chấm, để không trông như một trường.
var columnName = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

// statsCommand đọc phần sau chữ "stats": "count [()] [as tên] [by trường, …]".
func (p *parser) statsCommand() (*Stats, error) {
	fn := p.next()
	if !isWord(fn, "count") {
		if fn.kind == tokWord {
			return nil, errorf(fn.pos, "only count is supported yet").withHint("stats count() as n by user.name")
		}
		return nil, errorf(fn.pos, "expected count after stats")
	}
	if p.peek().kind == tokLParen {
		p.next()
		if t := p.next(); t.kind != tokRParen {
			return nil, errorf(t.pos, "count takes no argument yet").withHint("write count()")
		}
	}
	s := &Stats{As: "count"}
	var asPos int
	if isWord(p.peek(), "as") {
		p.next()
		name := p.next()
		keyword := slices.ContainsFunc([]string{"and", "or", "not", "by", "as", "where", "stats"}, func(k string) bool { return isWord(name, k) })
		if name.kind != tokWord || keyword || !columnName.MatchString(name.text) {
			return nil, errorf(name.pos, "not a valid column name").withHint("use lowercase letters, digits and _")
		}
		s.As, asPos = name.text, name.pos
	}
	if !isWord(p.peek(), "by") {
		return s, nil
	}
	p.next()
	for {
		t := p.next()
		if t.kind != tokWord {
			return nil, errorf(t.pos, "expected a field after by")
		}
		f, err := p.eventField(t)
		if err != nil {
			return nil, err
		}
		if f >= FieldExtra {
			return nil, errorf(t.pos, "unmapped fields cannot be grouped yet")
		}
		if slices.Contains(s.By, f) {
			return nil, errorf(t.pos, "%s is listed twice after by", f)
		}
		if f.String() == s.As {
			return nil, errorf(asPos, "column %s clashes with a by field", s.As)
		}
		if s.By = append(s.By, f); len(s.By) > maxBy {
			return nil, errorf(t.pos, "more than %d by fields", maxBy)
		}
		if p.peek().kind != tokComma {
			return s, nil
		}
		p.next()
	}
}

// connector là cách nối hai toán hạng cạnh nhau ở cùng một mức ngoặc.
type connector struct {
	kind int // một trong ba hằng dưới
	pos  int
}

const (
	explicitAnd = iota + 1 // chữ AND
	implicitAnd            // chỉ dấu cách
	orWord                 // chữ OR
)

// andExpr đọc mọi toán hạng ở một mức ngoặc rồi ghép chúng: OR buộc chặt hơn AND ngầm, nên
// "a b OR c" là a AND (b OR c). Chữ AND và chữ OR cùng một mức thì không đoán mà từ chối (ADR-0039).
func (p *parser) andExpr() (Expr, error) {
	first, err := p.unary()
	if err != nil {
		return nil, err
	}
	operands := []Expr{first}
	var conns []connector
	for {
		t := p.peek()
		switch {
		case isWord(t, "and"):
			p.next()
			conns = append(conns, connector{explicitAnd, t.pos})
		case isWord(t, "or"):
			p.next()
			conns = append(conns, connector{orWord, t.pos})
		case t.kind == tokWord || t.kind == tokString || t.kind == tokLParen:
			conns = append(conns, connector{implicitAnd, t.pos})
		default:
			if err := p.checkPrecedence(operands, conns); err != nil {
				return nil, err
			}
			return combine(operands, conns), nil
		}
		x, err := p.unary()
		if err != nil {
			return nil, err
		}
		operands = append(operands, x)
	}
}

// checkPrecedence từ chối mức ngoặc có cả chữ AND lẫn chữ OR, chỉ vào chữ OR đầu tiên, kèm hai cách
// viết: kiểu SQL (AND buộc chặt hơn) và kiểu ô tìm log (OR buộc chặt hơn).
func (p *parser) checkPrecedence(operands []Expr, conns []connector) error {
	hasAnd := slices.ContainsFunc(conns, func(c connector) bool { return c.kind == explicitAnd })
	i := slices.IndexFunc(conns, func(c connector) bool { return c.kind == orWord })
	if !hasAnd || i < 0 {
		return nil
	}
	name := func(f Field) string { return fieldName(f, p.stats, p.extra) }
	// group cắt dãy ở mỗi connector mà split nhận, ghép các toán hạng trong một nhóm bằng inner rồi
	// các nhóm bằng outer; nhóm từ hai toán hạng thì bọc ngoặc.
	group := func(split func(int) bool, inner, outer string) string {
		var groups, cur []string
		flush := func() {
			g := strings.Join(cur, inner)
			if len(cur) > 1 {
				g = "(" + g + ")"
			}
			groups, cur = append(groups, g), nil
		}
		for j, x := range operands {
			var b strings.Builder
			writeExpr(&b, x, parentNot, name) // bọc ngoặc mọi toán hạng ghép
			cur = append(cur, b.String())
			if j < len(conns) && split(conns[j].kind) {
				flush()
			}
		}
		flush()
		return strings.Join(groups, outer)
	}
	sql := group(func(k int) bool { return k == orWord }, " AND ", " OR ")
	logs := group(func(k int) bool { return k != orWord }, " OR ", " AND ")
	return errorf(conns[i].pos, "AND and OR mixed at the same level: add parentheses").withHint("write " + sql + "   or   " + logs)
}

// combine ghép toán hạng theo độ ưu tiên: mỗi chuỗi nối bằng OR thành một Or, rồi các chuỗi đó nối
// bằng AND. Gom toán hạng vào mảng rồi dựng nút một lần: ghép từng đôi sẽ chép lại mảng theo bình
// phương số toán hạng, mà câu 8 KiB có hàng nghìn toán hạng trước khi trần số nút kịp từ chối nó.
func combine(operands []Expr, conns []connector) Expr {
	var all []Expr
	group := appendOr(nil, operands[0])
	for i, c := range conns {
		if c.kind != orWord {
			all = appendAnd(all, join(group, newOr))
			group = nil
		}
		group = appendOr(group, operands[i+1])
	}
	all = appendAnd(all, join(group, newOr))
	return join(all, newAnd)
}

// join trả toán hạng duy nhất, hoặc nút do node dựng quanh từ hai toán hạng trở lên.
func join(args []Expr, node func([]Expr) Expr) Expr {
	if len(args) == 1 {
		return args[0]
	}
	return node(args)
}

// newAnd và newOr dựng nút từ toán hạng đã gỡ lồng.
func newAnd(args []Expr) Expr { return &And{Args: args} }

// newOr: xem newAnd.
func newOr(args []Expr) Expr { return &Or{Args: args} }

// appendAnd thêm x vào toán hạng của một And, gỡ And lồng trong And để mỗi nghĩa chỉ có một cây.
func appendAnd(args []Expr, x Expr) []Expr {
	if n, ok := x.(*And); ok {
		return append(args, n.Args...)
	}
	return append(args, x)
}

// appendOr thêm x vào toán hạng của một Or, gỡ Or lồng trong Or.
func appendOr(args []Expr, x Expr) []Expr {
	if n, ok := x.(*Or); ok {
		return append(args, n.Args...)
	}
	return append(args, x)
}

// and ghép điều kiện của một "where" vào bộ lọc đã có. a nil thì trả b.
func and(a, b Expr) Expr {
	if a == nil {
		return b
	}
	return join(appendAnd(appendAnd(nil, a), b), newAnd)
}

// enter vào một mức "(" hay NOT, từ chối quá maxDepth để đệ quy của bộ phân tích có trần.
func (p *parser) enter(pos int) error {
	if p.depth++; p.depth > maxDepth {
		return errorf(pos, "query nests deeper than %d levels", maxDepth)
	}
	return nil
}

// unary đọc một toán hạng: "NOT x", "( … )", một phép so hay một từ tìm trong log gốc.
func (p *parser) unary() (Expr, error) {
	t := p.peek()
	switch {
	case isWord(t, "not"):
		p.next()
		if err := p.enter(t.pos); err != nil {
			return nil, err
		}
		x, err := p.unary()
		if err != nil {
			return nil, err
		}
		p.depth--
		return &Not{X: x}, nil
	case t.kind == tokLParen:
		p.next()
		if err := p.enter(t.pos); err != nil {
			return nil, err
		}
		x, err := p.andExpr()
		if err != nil {
			return nil, err
		}
		if c := p.next(); c.kind != tokRParen {
			return nil, errorf(c.pos, "expected )")
		}
		p.depth--
		return x, nil
	case isWord(t, "and") || isWord(t, "or"):
		return nil, errorf(t.pos, "expected a condition before %s", strings.ToUpper(t.text))
	case t.kind == tokWord:
		return p.term()
	case t.kind == tokString:
		return p.searchText()
	}
	return nil, errorf(t.pos, "expected a condition")
}

// term đọc toán hạng mở đầu bằng chữ trần. Chữ theo sau quyết định: phép so, "=~", CONTAINS,
// STARTSWITH, ENDSWITH, hay IN trước "(" thì chữ đầu là vế trái; còn lại nó là từ tìm trong log gốc.
// IN chỉ là phép so khi có "(" theo sau hay chữ đầu là tên trường, vì "in" hay đứng giữa câu tiếng
// Anh ("error in module").
func (p *parser) term() (Expr, error) {
	t, next := p.peek(), p.toks[p.i+1] // t là tokWord nên còn ít nhất tokEOF phía sau
	switch {
	case next.kind == tokOp:
		return p.compare()
	case next.kind == tokMatch:
		return p.regex()
	case isWord(next, "contains"), isWord(next, "startswith"), isWord(next, "endswith"):
		return p.substr()
	case isWord(next, "in") && (p.toks[p.i+2].kind == tokLParen || isFieldName(t.text)):
		return p.in()
	case isWord(t, "stats") || isWord(t, "where"):
		return nil, errorf(t.pos, "expected | before %s", strings.ToLower(t.text))
	}
	return p.searchText()
}

// isFieldName báo s là tên một trường của sự kiện, kể cả trường động.
func isFieldName(s string) bool {
	_, ok := fieldByName(s)
	return ok || strings.HasPrefix(s, unmappedPrefix)
}

// searchText đọc một từ hay một chuỗi đứng một mình: tìm trong log gốc, nguyên từ.
func (p *parser) searchText() (Expr, error) {
	t := p.next()
	if p.stats != nil {
		return nil, errorf(t.pos, "search text is not available after stats").withHint("put it before the first |")
	}
	if t.kind == tokWord {
		if strings.ContainsAny(t.text, "*?") {
			return nil, errorf(t.pos, "wildcards in a bare word are not supported").
				withHint("write raw_data CONTAINS text, or quote the word to search for the character itself")
		}
		if field, value, ok := strings.Cut(t.text, ":"); ok {
			if _, known := fieldByName(field); known {
				return nil, errorf(t.pos, "%s looks like a field", field).withHint("write " + field + "=" + value)
			}
		}
		return newText(t.text), nil
	}
	if err := plain(t); err != nil {
		return nil, err
	}
	if t.text == "" {
		return nil, errorf(t.pos, "empty search text")
	}
	p.warnStar(t)
	return newText(t.text), nil
}

// operand đọc vế phải của một phép so: chữ trần hay chuỗi. after là phép so, để câu lỗi gọi tên.
func (p *parser) operand(after string) (token, error) {
	vt := p.next()
	if vt.kind != tokWord && vt.kind != tokString {
		return vt, errorf(vt.pos, "expected a value after %s", after)
	}
	return vt, plain(vt)
}

// negate trả x, hay NOT x khi phép so là dạng phủ định.
func negate(x Expr, yes bool) Expr {
	if yes {
		return &Not{X: x}
	}
	return x
}

// compare đọc "trường op giá trị". Người gọi đã thấy chữ theo sau là phép so. Giá trị quyết định loại
// nút: chữ trần có "*" hay "?" là đại diện, có "/" trên trường IP là dải, còn lại là *Compare.
func (p *parser) compare() (Expr, error) {
	ft := p.next()
	opTok := p.next()
	op := Op(slices.Index(opText[:], opTok.text)) //nolint:gosec // G115: lexPunct chỉ tạo tokOp với ký hiệu có trong bảng
	if isWord(ft, "ioc") {
		return p.ioc(opTok, op)
	}
	field, err := p.visibleField(ft)
	if err != nil {
		return nil, err
	}
	vt, err := p.operand(op.String())
	if err != nil {
		return nil, err
	}
	if vt.kind == tokWord && strings.ContainsAny(vt.text, "*?") {
		return wildcard(field, op, vt)
	}
	p.warnStar(vt)
	if strings.Contains(vt.text, "/") {
		if field.Kind() == KindIP {
			return cidr(field, op, opTok.pos, vt)
		}
		if _, err := netip.ParsePrefix(vt.text); err == nil && vt.kind == tokWord {
			return nil, errorf(vt.pos, "CIDR ranges only apply to IP fields").withHint(`to compare the text itself, quote it: "` + vt.text + `"`)
		}
	}
	v, err := p.value(ft, field, op, opTok.pos, vt)
	if err != nil {
		return nil, err
	}
	return &Compare{Field: field, Op: op, Value: v}, nil
}

// wildcard dựng phép so với một chữ trần có "*" hay "?". Chỉ toàn "*" nghĩa là "có giá trị".
func wildcard(field Field, op Op, vt token) (Expr, error) {
	if op != OpEq && op != OpNe {
		return nil, errorf(vt.pos, "wildcards cannot be used with %s", op)
	}
	if len(vt.text) > maxPattern {
		return nil, errorf(vt.pos, "the pattern is longer than %d bytes", maxPattern)
	}
	if strings.Trim(vt.text, "*") == "" {
		return negate(&Has{Field: field}, op == OpNe), nil
	}
	x, err := newLike(field, vt.text)
	if err != nil {
		return nil, errorf(vt.pos, "%s", err.Error())
	}
	return negate(x, op == OpNe), nil
}

// cidr dựng phép so một trường IP với một dải. Dải bọc IPv6 của IPv4 được gỡ, bit máy được cắt, để một
// dải chỉ có một cách viết.
func cidr(field Field, op Op, opPos int, vt token) (Expr, error) {
	if op.Ordered() {
		return nil, errorf(opPos, "IP addresses cannot be ordered")
	}
	prefix, err := netip.ParsePrefix(vt.text)
	if err != nil {
		return nil, errorf(vt.pos, "%q is not a CIDR range", vt.text)
	}
	if a := prefix.Addr(); a.Is4In6() && prefix.Bits() >= 96 {
		prefix = netip.PrefixFrom(a.Unmap(), prefix.Bits()-96)
	}
	return negate(&CIDR{Field: field, Prefix: prefix.Masked()}, op == OpNe), nil
}

// ioc đọc "ioc=giá trị" sau khi compare đã đọc "ioc" và phép so.
func (p *parser) ioc(opTok token, op Op) (Expr, error) {
	if op != OpEq {
		return nil, errorf(opTok.pos, "ioc only takes =").withHint("to exclude, write NOT ioc=…")
	}
	if p.stats != nil {
		return nil, errorf(opTok.pos, "ioc is not available after stats").withHint("put it before the first |")
	}
	vt, err := p.operand("ioc=")
	if err != nil {
		return nil, err
	}
	switch {
	case vt.text == "":
		return nil, errorf(vt.pos, "empty search text")
	case vt.kind == tokWord && strings.ContainsAny(vt.text, "*?"):
		return nil, errorf(vt.pos, "wildcards are not supported in ioc")
	}
	if _, err := netip.ParsePrefix(vt.text); err == nil {
		return nil, errorf(vt.pos, "ioc takes one IP address, domain or hash").withHint("for a range, compare src_endpoint.ip with the CIDR")
	}
	p.warnStar(vt)
	return newIOC(vt.text), nil
}

// regex đọc "trường =~ \"mẫu\"" hay "trường !~ \"mẫu\"". Mẫu phải trong ngoặc kép: chữ trần không
// chứa được ngoặc hay khoảng trắng, nên viết trần chỉ đúng tình cờ.
func (p *parser) regex() (Expr, error) {
	ft := p.next()
	opTok := p.next()
	field, err := p.visibleField(ft)
	if err != nil {
		return nil, err
	}
	vt := p.next()
	switch {
	case vt.kind == tokWord:
		return nil, errorf(vt.pos, "quote the regular expression").withHint(ft.text + opTok.text + `"` + vt.text + `"`)
	case vt.kind != tokString:
		return nil, errorf(vt.pos, "expected a regular expression after %s", opTok.text)
	case len(vt.raw) > maxPattern:
		return nil, errorf(vt.pos, "the pattern is longer than %d bytes", maxPattern)
	}
	x, err := newRegex(field, vt.raw)
	if err != nil {
		if se, ok := errors.AsType[*syntax.Error](err); ok {
			return nil, errorf(vt.pos, "invalid regular expression: %s", se.Code)
		}
		return nil, errorf(vt.pos, "%s", err.Error())
	}
	return negate(x, opTok.text == "!~"), nil
}

// substr đọc "trường CONTAINS v", "trường STARTSWITH v" hay "trường ENDSWITH v".
func (p *parser) substr() (Expr, error) {
	ft := p.next()
	kw := p.next()
	op := SubstrOp(slices.Index(substrText[:], strings.ToUpper(kw.text))) //nolint:gosec // G115: term chỉ gọi khi kw là một trong ba từ khoá
	field, err := p.visibleField(ft)
	if err != nil {
		return nil, err
	}
	vt, err := p.operand(op.String())
	if err != nil {
		return nil, err
	}
	switch {
	case vt.text == "":
		return nil, errorf(vt.pos, `%s "" matches every value`, op).withHint(ft.text + "=* tests that there is a value")
	case vt.kind == tokWord && strings.ContainsAny(vt.text, "*?"):
		return nil, errorf(vt.pos, "wildcards are not supported after %s", op).withHint(`quote it to compare the character itself: "` + vt.text + `"`)
	}
	if err := bareStart(vt); err != nil {
		return nil, err
	}
	p.warnStar(vt)
	return newSubstr(field, op, vt.text), nil
}

// in đọc "trường IN (v1, v2, …)".
func (p *parser) in() (Expr, error) {
	ft := p.next()
	p.next() // "IN"
	if t := p.next(); t.kind != tokLParen {
		return nil, errorf(t.pos, "expected ( after IN")
	}
	field, err := p.visibleField(ft)
	if err != nil {
		return nil, err
	}
	var values []Value
	for {
		vt, err := p.operand("IN")
		if err != nil {
			return nil, err
		}
		switch {
		case vt.kind == tokWord && strings.ContainsAny(vt.text, "*?"):
			return nil, errorf(vt.pos, "wildcards are not supported inside IN").withHint("join the patterns with OR")
		case field.Kind() == KindIP && strings.Contains(vt.text, "/"):
			return nil, errorf(vt.pos, "CIDR ranges are not supported inside IN").withHint("join the ranges with OR")
		}
		p.warnStar(vt)
		v, err := p.value(ft, field, OpEq, vt.pos, vt)
		if err != nil {
			return nil, err
		}
		values = append(values, v)
		if sep := p.next(); sep.kind == tokRParen {
			return newIn(field, values), nil
		} else if sep.kind != tokComma {
			return nil, errorf(sep.pos, "expected , or )")
		}
	}
}

// unmappedPrefix mở đầu tên trường riêng của hãng (ADR-0033); phần sau là khoá, giữ nguyên dấu chấm.
const unmappedPrefix = "unmapped."

// eventField tra một tên trường của sự kiện, có câu lỗi riêng cho những tên người ta hay thử.
func (p *parser) eventField(t token) (Field, error) {
	if f, ok := fieldByName(t.text); ok {
		return f, nil
	}
	switch {
	case t.text == "time":
		return 0, errorf(t.pos, "time is not a filter field").withHint("write earliest= and latest= at the start of the query, or use -from and -to")
	case isWord(t, "earliest") || isWord(t, "latest"):
		return 0, errorf(t.pos, "earliest and latest go at the start of the query")
	case strings.HasPrefix(t.text, unmappedPrefix) && len(t.text) > len(unmappedPrefix):
		return p.dynamic(t)
	}
	var names []string
	for _, f := range Fields() {
		names = append(names, f.String())
	}
	return 0, unknownField(t, names)
}

// dynamic cấp cho một trường động một số Field, cùng số cho cùng tên.
func (p *parser) dynamic(t token) (Field, error) {
	i := slices.Index(p.extra, t.text)
	if i < 0 {
		if len(p.extra) == maxExtra {
			return 0, errorf(t.pos, "query reads more than %d unmapped keys", maxExtra)
		}
		i, p.extra = len(p.extra), append(p.extra, t.text)
	}
	return FieldExtra + Field(i), nil //nolint:gosec // G115: i < maxExtra, FieldExtra+maxExtra < 256
}

// visibleField tra trường ở vế trái: trước stats là trường của sự kiện; sau stats chỉ còn trường của
// by và cột đếm.
func (p *parser) visibleField(t token) (Field, error) {
	if p.stats == nil {
		return p.eventField(t)
	}
	if t.text == p.stats.As {
		return FieldCount, nil
	}
	var names []string
	for _, f := range p.stats.By {
		if f.String() == t.text {
			return f, nil
		}
		names = append(names, f.String())
	}
	names = append(names, p.stats.As)
	if isFieldName(t.text) {
		return 0, errorf(t.pos, "%s is not available after stats", t.text).withHint("available: " + strings.Join(names, ", "))
	}
	return 0, unknownField(t, names)
}

// unknownField dựng lỗi trường lạ, gợi ý tên gần nhất trong names khi đủ gần.
func unknownField(t token, names []string) *SyntaxError {
	e := errorf(t.pos, "unknown field %q", t.text)
	best, dist := "", max(2, len(t.text)/3)+1
	for _, n := range names {
		if d := editDistance(t.text, n); d < dist {
			best, dist = n, d
		}
	}
	if best != "" {
		e.Hint = "did you mean " + best + "?"
	}
	return e
}

// editDistance là khoảng cách Levenshtein theo byte, đủ cho tên trường toàn ASCII.
func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	cur := make([]int, len(b)+1)
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

// value kiểm hằng theo kiểu trường và đưa về dạng chuẩn. ft là chữ trường (để câu lỗi gọi đúng tên),
// opPos là chỗ của phép so.
func (p *parser) value(ft token, field Field, op Op, opPos int, vt token) (Value, error) {
	text := vt.text
	if err := bareStart(vt); err != nil {
		return Value{}, err
	}
	v := Value{Text: text}
	if isNumber(text) {
		n, err := strconv.ParseFloat(text, 64)
		if err != nil {
			return Value{}, errorf(vt.pos, "not a number") // không xảy ra: isNumber đã kiểm dạng
		}
		v.Number, v.IsNumber = n, true
	}
	name := ft.text
	switch field.Kind() {
	case KindNumber:
		switch {
		case text == "" && !op.Ordered():
			if !field.ZeroIsMissing() {
				return Value{}, errorf(vt.pos, "%s is never missing, so comparing it with \"\" is always the same answer", name)
			}
		case !v.IsNumber:
			return Value{}, errorf(vt.pos, "%s is a number field; write a number of at most 15 digits", name)
		}
	case KindIP:
		if op.Ordered() {
			return Value{}, errorf(opPos, "IP addresses cannot be ordered")
		}
		v = Value{Text: text}
		if text == "" {
			return v, nil
		}
		addr, err := netip.ParseAddr(text)
		if err != nil || addr.Zone() != "" {
			return Value{}, errorf(vt.pos, "%q is not an IP address", text)
		}
		if addr == netip.IPv6Unspecified() {
			// Kho ghi địa chỉ thiếu thành "::", nên "::" không bao giờ là một giá trị thật.
			return Value{}, errorf(vt.pos, "%s=:: never matches", name).withHint(`a missing address is written ""`)
		}
		v.Text = addr.Unmap().String()
	case KindEventID:
		if op.Ordered() {
			return Value{}, errorf(opPos, "%s cannot be ordered", name)
		}
		if len(text) != 32 || strings.Trim(text, "0123456789abcdefABCDEF") != "" {
			return Value{}, errorf(vt.pos, "%q is not an event id: 32 hexadecimal characters", text)
		}
		v = Value{Text: strings.ToLower(text)} // toàn hex, nên chỉ đổi A–F
	case KindString:
		if op.Ordered() && !v.IsNumber {
			return Value{}, errorf(vt.pos, "%s%s%s is never true: ordering compares numbers", name, op, text)
		}
	}
	return v, nil
}

// bareStart từ chối chữ trần mở đầu bằng ký hiệu (trừ số và địa chỉ IPv6 như ::1): "_x" hay "-enc" viết
// trần thường là gõ thiếu, và để ký hiệu đầu chữ còn chỗ cho phép mới.
func bareStart(vt token) error {
	if vt.kind != tokWord {
		return nil
	}
	first, _ := utf8.DecodeRuneInString(vt.text)
	if !isNumber(vt.text) && !unicode.IsLetter(first) && !unicode.IsDigit(first) && first != ':' {
		return errorf(vt.pos, "quote it: an unquoted value starts with a letter or a digit").withHint(`"` + vt.text + `"`)
	}
	return nil
}
