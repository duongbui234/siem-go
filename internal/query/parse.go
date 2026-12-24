package query

import (
	"fmt"
	"net/netip"
	"regexp"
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

// query đọc "bộ lọc { | lệnh }" và trả cây câu.
func (p *parser) query() (*Plan, error) {
	plan := &Plan{}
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
	return plan, nil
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
		f, err := eventField(t)
		if err != nil {
			return nil, err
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
	name := func(f Field) string {
		if f == FieldCount && p.stats != nil {
			return p.stats.As
		}
		return f.String()
	}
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

// unary đọc một toán hạng: "NOT x", "( … )" hay một phép so.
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
	case t.kind == tokWord && p.toks[p.i+1].kind == tokOp: // sau tokWord luôn còn ít nhất tokEOF
		return p.compare()
	case isWord(t, "and") || isWord(t, "or"):
		return nil, errorf(t.pos, "expected a condition before %s", strings.ToUpper(t.text))
	case isWord(t, "stats") || isWord(t, "where"):
		return nil, errorf(t.pos, "expected | before %s", strings.ToLower(t.text))
	case t.kind == tokWord && strings.Contains(t.text, "*"):
		return nil, errorf(t.pos, "wildcards are not supported yet")
	case t.kind == tokWord:
		e := errorf(t.pos, "full-text search is not supported yet").withHint(`compare a field, for example raw_data="the whole line"`)
		if field, value, ok := strings.Cut(t.text, ":"); ok {
			if _, known := fieldByName(field); known {
				e.Hint = "write " + field + "=" + value
			}
		}
		return nil, e
	case t.kind == tokString:
		return nil, errorf(t.pos, "full-text search is not supported yet").withHint(`compare a field, for example raw_data="the whole line"`)
	}
	return nil, errorf(t.pos, "expected a condition")
}

// compare đọc "trường op giá trị". Người gọi đã thấy chữ theo sau là phép so.
func (p *parser) compare() (Expr, error) {
	ft := p.next()
	field, err := p.visibleField(ft)
	if err != nil {
		return nil, err
	}
	opTok := p.next()
	op := Op(slices.Index(opText[:], opTok.text)) //nolint:gosec // G115: lexPunct chỉ tạo tokOp với ký hiệu có trong bảng
	vt := p.next()
	if vt.kind != tokWord && vt.kind != tokString {
		return nil, errorf(vt.pos, "expected a value after %s", op)
	}
	v, err := p.value(ft, field, op, opTok.pos, vt)
	if err != nil {
		return nil, err
	}
	return &Compare{Field: field, Op: op, Value: v}, nil
}

// eventField tra một tên trường của sự kiện, có câu lỗi riêng cho những tên người ta hay thử.
func eventField(t token) (Field, error) {
	if f, ok := fieldByName(t.text); ok {
		return f, nil
	}
	switch {
	case t.text == "time":
		return 0, errorf(t.pos, "time is not a filter field").withHint("give the time range with -from and -to")
	case strings.HasPrefix(t.text, "unmapped."):
		return 0, errorf(t.pos, "unmapped fields are not supported yet")
	}
	var names []string
	for _, f := range Fields() {
		names = append(names, f.String())
	}
	return 0, unknownField(t, names)
}

// visibleField tra trường ở vế trái: trước stats là trường của sự kiện; sau stats chỉ còn trường của
// by và cột đếm.
func (p *parser) visibleField(t token) (Field, error) {
	if p.stats == nil {
		return eventField(t)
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
	if _, ok := fieldByName(t.text); ok {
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
	if vt.kind == tokWord {
		if strings.Contains(text, "*") {
			return Value{}, errorf(vt.pos, "wildcards are not supported yet").withHint(`to match a literal *, quote it: "` + text + `"`)
		}
		if first, _ := utf8.DecodeRuneInString(text); !isNumber(text) && !unicode.IsLetter(first) && !unicode.IsDigit(first) && first != ':' {
			return Value{}, errorf(vt.pos, "quote it: an unquoted value starts with a letter or a digit").withHint(`"` + text + `"`)
		}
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
			e := errorf(vt.pos, "%q is not an IP address", text)
			if strings.Contains(text, "/") {
				e.Hint = "CIDR ranges are not supported yet"
			}
			return Value{}, e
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
