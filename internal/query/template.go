package query

import (
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Biến của trang dashboard (LLD 11b mục 2.3). "$tên" không thuộc ngôn ngữ truy vấn của người dùng: chỉ CompileWith đọc
// nó, còn Compile, ô tìm kiếm, luật và siemctl vẫn coi "$" là lỗi như trước.
//
// Vì sao làm trong bộ phân tích chứ không thay chữ trong câu: câu được tách thành mẩu trước khi có giá trị, và giá trị
// đi vào cây như một mẩu chuỗi đã tách sẵn. Không có lúc nào chữ của người xem bị đọc lại như câu, nên không cách viết
// nào đổi được nghĩa câu (ADR-0032), và không cần hàm thoát ngoặc nào đúng.

// varSlot là một chỗ "trường=$tên" đã đọc: nút của nó trong cây, có phải bỏ đi vì biến trống không, có được đứng bất cứ
// đâu không (biến bắt buộc), và vị trí của "$".
type varSlot struct {
	node     Expr
	drop     bool
	anywhere bool
	pos      int
}

// variables là phần của parser chỉ có khi biên dịch có biến.
type variables struct {
	values   map[string]string // tên biến → giá trị; rỗng là bỏ điều kiện
	required []string          // biến mà nơi gọi bảo đảm có giá trị khi chạy câu
	slots    []varSlot
	// seen là vị trí của mọi "$tên" bộ tách từ đã trả. Chỗ nào không thành một varSlot là "$" đặt sai chỗ. Kiểm như vậy
	// thì không phải dặn từng lệnh một từ chối mẩu biến: quên một lệnh cũng không thành lỗ hổng.
	seen map[int]bool
}

// CompileWith như Compile, thêm "$tên" ở vế phải của "=": giá trị lấy từ vars và vào cây như một hằng viết trong ngoặc
// kép, qua đúng phép kiểm của trường. Giá trị rỗng thì cả điều kiện đó bị bỏ.
//
// "trường=$tên" chỉ được đứng làm một toán hạng AND của bộ lọc sự kiện (trước "|" đầu tiên, hay "where" gộp được vào
// đó): dưới OR, NOT hay sau stats thì "bỏ điều kiện" đổi nghĩa câu, nên bị từ chối. Biến không có trong vars, "$" ở chỗ
// khác, hay giá trị sai kiểu đều là *SyntaxError. Không sửa vars.
//
// required là những biến mà nơi gọi bảo đảm có giá trị trước khi chạy câu (biến "required" của trang hồ sơ). Chúng không
// bao giờ bị bỏ, nên được đứng bất cứ đâu một phép so đứng được, kể cả dưới OR: "src_endpoint.ip=$v OR
// dst_endpoint.ip=$v". Giá trị rỗng của chúng chỉ dùng để kiểm câu lúc nạp tệp: kế hoạch dựng với giá trị rỗng KHÔNG
// được đem chạy, vì "=" với rỗng nghĩa là "sự kiện thiếu trường đó", không phải "không sự kiện nào". Nơi chạy câu phải tự
// từ chối trước (dashboard.checkVars).
func CompileWith(src string, vars map[string]string, required ...string) (*Plan, error) {
	return compile(src, &variables{values: vars, required: required, seen: map[int]bool{}})
}

// varName lấy tên đứng sau "$" ở src[i] và vị trí sau nó. Tên theo luật tên cột (chữ thường, số, "_"), và phải dừng ở
// hết chữ trần, để "$May" hay "$may.x" là lỗi thay vì một biến "may" kèm phần thừa bị hiểu thành từ tìm.
func varName(src string, i int) (string, int, error) {
	j := i + 1
	for j < len(src) {
		r, size := utf8.DecodeRuneInString(src[j:])
		if !isWordRune(r) {
			break
		}
		j += size
	}
	name := src[i+1 : j]
	if !columnName.MatchString(name) {
		return "", 0, errorf(i, "a variable is $ followed by lowercase letters, digits and _")
	}
	return name, j, nil
}

// lexAt đọc mẩu kế từ byte from: như lexToken, cộng mẩu biến khi đang biên dịch có biến.
func (p *parser) lexAt(from int) (token, error) {
	if p.vars == nil {
		return lexToken(p.src, from)
	}
	i := from
	for i < len(p.src) {
		r, size := utf8.DecodeRuneInString(p.src[i:])
		if !unicode.IsSpace(r) {
			break
		}
		i += size
	}
	if i >= len(p.src) || p.src[i] != '$' {
		return lexToken(p.src, from)
	}
	name, end, err := varName(p.src, i)
	if err != nil {
		return token{}, err
	}
	p.vars.seen[i] = true
	return token{kind: tokVar, text: name, pos: i, end: end}, nil
}

// variable đọc vế phải "$tên" của một phép so trên field, sau khi compare đã đọc trường và phép so. ft là chữ trường,
// opTok là phép so, để câu lỗi chỉ đúng chỗ.
func (p *parser) variable(ft, opTok token, field Field, op Op) (Expr, error) {
	vt := p.next()
	if op != OpEq {
		return nil, errorf(opTok.pos, "a variable takes =")
	}
	value, ok := p.vars.values[vt.text]
	if !ok {
		return nil, errorf(vt.pos, "unknown variable $%s", vt.text).withHint("declare it under vars in the page file")
	}
	anywhere := slices.Contains(p.vars.required, vt.text)
	if value == "" {
		node := &Compare{Field: field, Op: OpEq}
		p.vars.slots = append(p.vars.slots, varSlot{node: node, drop: !anywhere, anywhere: anywhere, pos: vt.pos})
		return node, nil
	}
	// Mẩu chuỗi tự dựng: từ đây giá trị đi đúng đường của một hằng viết trong ngoặc kép ("*" là chữ thường, dải CIDR của
	// trường IP là dải).
	lit := token{kind: tokString, text: value, raw: value, pos: vt.pos, end: vt.end}
	var node Expr
	if strings.Contains(value, "/") && field.Kind() == KindIP {
		x, err := cidr(field, op, opTok.pos, lit)
		if err != nil {
			return nil, err
		}
		node = x
	} else {
		v, err := p.value(ft, field, op, opTok.pos, lit)
		if err != nil {
			return nil, err
		}
		node = &Compare{Field: field, Op: OpEq, Value: v}
	}
	p.vars.slots = append(p.vars.slots, varSlot{node: node, anywhere: anywhere, pos: vt.pos})
	return node, nil
}

// placeVariables kiểm mọi "$" đứng đúng chỗ rồi bỏ khỏi bộ lọc những điều kiện của biến trống. Gọi một lần, sau khi
// phân tích xong cả câu.
func (p *parser) placeVariables(plan *Plan) error {
	var top []Expr
	switch n := plan.Filter.(type) {
	case nil:
	case *And:
		top = n.Args
	default:
		top = []Expr{n}
	}
	drop := map[Expr]bool{}
	for _, s := range p.vars.slots {
		if !s.anywhere && !slices.Contains(top, s.node) {
			return errorf(s.pos, "a variable must be its own condition, joined by AND before the first |").
				withHint("not under OR or NOT, not after eval, rex or stats")
		}
		delete(p.vars.seen, s.pos)
		if s.drop {
			drop[s.node] = true
		}
	}
	if len(p.vars.seen) > 0 {
		first := len(p.src)
		for pos := range p.vars.seen {
			first = min(first, pos)
		}
		return errorf(first, "a variable is only allowed as field=$name")
	}
	if len(drop) == 0 {
		return nil
	}
	kept := slices.DeleteFunc(slices.Clone(top), func(e Expr) bool { return drop[e] })
	switch len(kept) {
	case 0:
		plan.Filter = nil // không còn điều kiện nào: như "*"
	case 1:
		plan.Filter = kept[0]
	default:
		plan.Filter = &And{Args: kept}
	}
	return nil
}

// ValidConstant báo value đọc được thành một hằng so bằng của field: phép kiểm cho giá trị biến, trước khi chạy câu nào.
// Lỗi là *SyntaxError nói trường đó nhận gì.
func ValidConstant(field Field, value string) error {
	if field.Kind() == KindIP && strings.Contains(value, "/") {
		if _, err := netip.ParsePrefix(value); err != nil {
			return errorf(0, "%q is not a CIDR range", value)
		}
		return nil
	}
	p := &parser{}
	_, err := p.value(token{text: field.String()}, field, OpEq, 0, token{kind: tokString, text: value})
	return err
}
