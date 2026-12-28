package query

import (
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Tệp này đọc biểu thức của "eval" và lời gọi hàm trong "where". Trong đó chữ trần là tên trường, chuỗi phải trong
// ngoặc kép và + - * / % là phép tính (LLD 08 mục 3.6), khác bộ lọc, nơi "-" và "/" là một phần của chữ. Vì vậy có bộ
// tách từ riêng: nó đọc từ một vị trí trong câu, rồi bộ phân tích chính đọc tiếp từ chỗ nó dừng.

// exprKind là loại mẩu của biểu thức.
type exprKind uint8

const (
	exprEOF exprKind = iota
	exprNumber
	exprString
	exprIdent
	exprOp // + - * / % = != < <= > >=
	exprLParen
	exprRParen
	exprComma
	exprPipe
)

// exprToken là một mẩu; pos và end là vị trí byte trong câu. text, raw, escape như token của chuỗi.
type exprToken struct {
	kind      exprKind
	text, raw string
	pos, end  int
	escape    int
}

// isIdentStart và isIdentRune là chữ viết tên trường và tên hàm: chữ, số, "_" và ".", mở đầu bằng chữ hay "_".
func isIdentStart(r rune) bool { return unicode.IsLetter(r) || r == '_' }

// isIdentRune báo r đứng được ở giữa hay cuối một tên: chữ đầu tên, chữ số, dấu thanh đi rời (tên tiếng Việt dạng tổ
// hợp) hay ".", để unmapped.a.b là một tên.
func isIdentRune(r rune) bool {
	return isIdentStart(r) || unicode.IsDigit(r) || unicode.IsMark(r) || r == '.'
}

// lexExpr đọc một mẩu bắt đầu từ byte pos, bỏ khoảng trắng.
func lexExpr(src string, pos int) (exprToken, error) {
	for pos < len(src) {
		r, n := utf8.DecodeRuneInString(src[pos:])
		if !unicode.IsSpace(r) {
			break
		}
		pos += n
	}
	if pos >= len(src) {
		return exprToken{kind: exprEOF, pos: len(src), end: len(src)}, nil
	}
	tok := func(kind exprKind, n int) (exprToken, error) {
		return exprToken{kind: kind, text: src[pos : pos+n], pos: pos, end: pos + n}, nil
	}
	r, _ := utf8.DecodeRuneInString(src[pos:])
	switch {
	case r == '"':
		t, next, err := lexString(src, pos)
		if err != nil {
			return exprToken{}, err
		}
		return exprToken{kind: exprString, text: t.text, raw: t.raw, escape: t.escape, pos: pos, end: next}, nil
	case r >= '0' && r <= '9':
		end := pos
		digits := func() {
			for end < len(src) && src[end] >= '0' && src[end] <= '9' {
				end++
			}
		}
		digits()
		if end+1 < len(src) && src[end] == '.' && src[end+1] >= '0' && src[end+1] <= '9' {
			end++
			digits()
		}
		if next, _ := utf8.DecodeRuneInString(src[end:]); end < len(src) && isIdentRune(next) {
			return exprToken{}, errorf(pos, "not a number").withHint("quote text values")
		}
		return tok(exprNumber, end-pos)
	case isIdentStart(r):
		end := pos
		for end < len(src) {
			r, n := utf8.DecodeRuneInString(src[end:])
			if !isIdentRune(r) {
				break
			}
			end += n
		}
		return tok(exprIdent, end-pos)
	}
	next := byte(0)
	if pos+1 < len(src) {
		next = src[pos+1]
	}
	switch src[pos] {
	case '(':
		return tok(exprLParen, 1)
	case ')':
		return tok(exprRParen, 1)
	case ',':
		return tok(exprComma, 1)
	case '|':
		return tok(exprPipe, 1)
	case '+', '-', '*', '/', '%':
		return tok(exprOp, 1)
	case '=':
		switch next {
		case '=':
			return exprToken{}, errorf(pos+1, "unexpected =").withHint("use = to compare")
		case '~':
			return exprToken{}, errorf(pos, "=~ is not an expression operator").withHint(`write match(x, "pattern")`)
		}
		return tok(exprOp, 1)
	case '!':
		if next == '=' {
			return tok(exprOp, 2)
		}
		return exprToken{}, errorf(pos, "unexpected !").withHint("write != to compare, or NOT to negate")
	case '<', '>':
		if next == '=' {
			return tok(exprOp, 2)
		}
		return tok(exprOp, 1)
	}
	return exprToken{}, errorf(pos, "unexpected character").withHint("quote a value that holds it")
}

// exprParser đọc biểu thức bằng đệ quy xuống. tok là mẩu kế chưa đọc.
type exprParser struct {
	p   *parser
	tok exprToken
}

// newExprParser bắt đầu đọc từ byte pos của câu.
func newExprParser(p *parser, pos int) (*exprParser, error) {
	e := &exprParser{p: p, tok: exprToken{end: pos}}
	return e, e.advance()
}

// advance đọc mẩu kế.
func (e *exprParser) advance() error {
	t, err := lexExpr(e.p.src, e.tok.end)
	e.tok = t
	return err
}

// isKeyword báo mẩu kế là từ khoá kw.
func (e *exprParser) isKeyword(kw string) bool {
	return e.tok.kind == exprIdent && strings.EqualFold(e.tok.text, kw)
}

// isOp báo mẩu kế là một trong các ký hiệu ops.
func (e *exprParser) isOp(ops ...string) bool {
	return e.tok.kind == exprOp && slices.Contains(ops, e.tok.text)
}

// expression đọc một biểu thức trọn: OR của các AND. Như bộ lọc, AND và OR cùng một mức ngoặc thì không đoán mà từ
// chối.
func (e *exprParser) expression() (Node, error) {
	first, mixed, err := e.and()
	if err != nil || !e.isKeyword("or") {
		return first, err
	}
	args := []Node{first}
	for e.isKeyword("or") {
		pos := e.tok.pos
		if mixed {
			return nil, errorf(pos, "AND and OR mixed at the same level: add parentheses")
		}
		if err := e.advance(); err != nil {
			return nil, err
		}
		x, andChain, err := e.and()
		if err != nil {
			return nil, err
		}
		if andChain {
			return nil, errorf(pos, "AND and OR mixed at the same level: add parentheses")
		}
		args = append(args, x)
	}
	return &Logic{Or: true, Args: args}, nil
}

// and đọc một chuỗi nối bằng AND; chain = true khi có AND.
func (e *exprParser) and() (x Node, chain bool, err error) {
	x, err = e.not()
	if err != nil || !e.isKeyword("and") {
		return x, false, err
	}
	args := []Node{x}
	for e.isKeyword("and") {
		if err := e.advance(); err != nil {
			return nil, false, err
		}
		y, err := e.not()
		if err != nil {
			return nil, false, err
		}
		args = append(args, y)
	}
	return &Logic{Args: args}, true, nil
}

// not đọc "NOT x" hay một phép so.
func (e *exprParser) not() (Node, error) {
	if !e.isKeyword("not") {
		return e.comparison()
	}
	if err := e.p.enter(e.tok.pos); err != nil {
		return nil, err
	}
	defer func() { e.p.depth-- }()
	if err := e.advance(); err != nil {
		return nil, err
	}
	x, err := e.not()
	if err != nil {
		return nil, err
	}
	return &Negation{X: x}, nil
}

// comparison đọc "a" hay "a op b", nhiều nhất một phép so.
func (e *exprParser) comparison() (Node, error) {
	l, err := e.sum()
	if err != nil || !e.isOp("=", "!=", "<", "<=", ">", ">=") {
		return l, err
	}
	var op Op
	for i, s := range opText {
		if s == e.tok.text {
			op = Op(i) //nolint:gosec // G115: opText chỉ có sáu phần tử
		}
	}
	if err := e.advance(); err != nil {
		return nil, err
	}
	r, err := e.sum()
	if err != nil {
		return nil, err
	}
	if e.isOp("=", "!=", "<", "<=", ">", ">=") {
		return nil, errorf(e.tok.pos, "comparisons cannot be chained").withHint("join two comparisons with AND")
	}
	return &Cmp{Op: op, L: l, R: r}, nil
}

// sum đọc chuỗi cộng trừ, trái sang phải.
func (e *exprParser) sum() (Node, error) {
	return e.binary(e.product, "+", "-")
}

// product đọc chuỗi nhân chia, trái sang phải.
func (e *exprParser) product() (Node, error) {
	return e.binary(e.unary, "*", "/", "%")
}

// binary đọc "x { op x }" với op thuộc ops, ghép trái sang phải. Hằng chữ không phải số trong phép tính là lỗi biên
// dịch: nó sẽ luôn ra thiếu.
func (e *exprParser) binary(operand func() (Node, error), ops ...string) (Node, error) {
	l, err := operand()
	if err != nil {
		return nil, err
	}
	for depth := 0; e.isOp(ops...); depth++ {
		op, pos := e.tok.text[0], e.tok.pos
		// Cây của chuỗi trái sang phải sâu dần, nên cũng tính vào trần độ sâu.
		if depth >= maxDepth {
			return nil, errorf(pos, "query nests deeper than %d levels", maxDepth)
		}
		if err := e.advance(); err != nil {
			return nil, err
		}
		r, err := operand()
		if err != nil {
			return nil, err
		}
		for _, side := range []Node{l, r} {
			if lit, ok := side.(*Lit); ok && !isNumber(lit.Value) {
				return nil, errorf(pos, "%c needs numbers", op).withHint("to join text, use concat(a, b)")
			}
		}
		l = &Math{Op: op, L: l, R: r}
	}
	return l, nil
}

// unary đọc dấu trừ đứng trước hay một toán hạng.
func (e *exprParser) unary() (Node, error) {
	if !e.isOp("-") {
		return e.primary()
	}
	if err := e.p.enter(e.tok.pos); err != nil {
		return nil, err
	}
	defer func() { e.p.depth-- }()
	if err := e.advance(); err != nil {
		return nil, err
	}
	if t := e.tok; t.kind == exprNumber {
		if err := e.advance(); err != nil {
			return nil, err
		}
		return &Lit{Value: "-" + t.text, Number: isNumber(t.text)}, nil
	}
	x, err := e.unary()
	if err != nil {
		return nil, err
	}
	return &Neg{X: x}, nil
}

// primary đọc một hằng, một tên trường, một lời gọi hàm hay một biểu thức trong ngoặc.
func (e *exprParser) primary() (Node, error) {
	t := e.tok
	switch t.kind {
	case exprNumber:
		return &Lit{Value: t.text, Number: isNumber(t.text)}, e.advance()
	case exprString:
		if t.escape != 0 {
			return nil, errorf(t.escape, `only \" and \\ can be escaped inside a string`).withHint(`write \\ for a backslash`)
		}
		return &Lit{Value: t.text}, e.advance()
	case exprLParen:
		if err := e.p.enter(t.pos); err != nil {
			return nil, err
		}
		defer func() { e.p.depth-- }()
		if err := e.advance(); err != nil {
			return nil, err
		}
		x, err := e.expression()
		if err != nil {
			return nil, err
		}
		if e.tok.kind != exprRParen {
			return nil, errorf(e.tok.pos, "expected )")
		}
		return x, e.advance()
	case exprIdent:
		next, err := lexExpr(e.p.src, t.end)
		if err != nil {
			return nil, err
		}
		if next.kind == exprLParen {
			c, err := e.call()
			if err != nil {
				return nil, err
			}
			return c, e.advance()
		}
		f, err := e.p.lookup(token{kind: tokWord, text: t.text, pos: t.pos})
		if err != nil {
			return nil, err
		}
		return &Ref{Field: f}, e.advance()
	case exprEOF, exprOp, exprRParen, exprComma, exprPipe:
	}
	return nil, errorf(t.pos, "expected a value")
}

// call đọc "tên(tham số, …)"; mẩu kế là tên, và khi trả về mẩu kế là ")" đóng lời gọi. Số tham số và kiểu hằng được kiểm
// ở đây.
func (e *exprParser) call() (*Call, error) {
	name := e.tok
	fn := lookupFunction(name.text)
	if fn == nil {
		return nil, errorf(name.pos, "unknown function %q", name.text).withHint("see the query help page for the functions")
	}
	if err := e.p.enter(name.pos); err != nil {
		return nil, err
	}
	defer func() { e.p.depth-- }()
	if err := e.advance(); err != nil { // tên
		return nil, err
	}
	if err := e.advance(); err != nil { // "("
		return nil, err
	}
	c := &Call{fn: fn}
	var at []int // vị trí byte của từng tham số, để lỗi chỉ đúng chỗ
	for e.tok.kind != exprRParen {
		start := e.tok
		var x Node
		// Mẫu regex đọc như bộ lọc đọc: chỉ gỡ \", giữ mọi \ khác, để viết "\d+".
		if fn.isPattern(len(c.Args)) && start.kind == exprString {
			x = &Lit{Value: start.raw}
			if err := e.advance(); err != nil {
				return nil, err
			}
		} else {
			var err error
			if x, err = e.expression(); err != nil {
				return nil, err
			}
		}
		c.Args, at = append(c.Args, x), append(at, start.pos)
		if e.tok.kind == exprComma {
			if err := e.advance(); err != nil {
				return nil, err
			}
			continue
		}
		if e.tok.kind != exprRParen {
			return nil, errorf(e.tok.pos, "expected , or )")
		}
	}
	if n := len(c.Args); n < fn.min || (fn.max >= 0 && n > fn.max) {
		return nil, errorf(name.pos, "%s takes %s", fn.name, arity(fn.min, fn.max)).withHint(fn.sig)
	}
	if fn.check != nil {
		if i, msg := fn.check(c); msg != "" {
			return nil, errorf(at[i], "%s: %s", fn.name, msg).withHint(fn.sig)
		}
	}
	return c, nil // e.tok là ")": người gọi đọc tiếp theo chế độ của mình
}

// arity viết số tham số một hàm nhận, cho câu lỗi.
func arity(lo, hi int) string {
	words := func(n int) string {
		switch n {
		case 0:
			return "no arguments"
		case 1:
			return "1 argument"
		}
		return strings.Join([]string{strconv.Itoa(n), "arguments"}, " ")
	}
	switch {
	case hi < 0:
		return "at least " + words(lo)
	case lo == hi:
		return words(lo)
	}
	return strconv.Itoa(lo) + " to " + words(hi)
}
