package sigma

import (
	"encoding/base64"
	"encoding/binary"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Tệp này là phần giá trị của Sigma: đọc chuỗi các modifier sau tên trường, tách ký tự đại diện, sinh biến thể mã hoá, và
// đổi một giá trị thành mẫu RE2 khi ba phép CONTAINS, STARTSWITH, ENDSWITH không diễn đạt được.

// maxPatternBytes là trần một mẫu regex của query.
const maxPatternBytes = 1 << 10

// modifiers là các modifier của một khoá, đã kiểm là đi được với nhau.
type modifiers struct {
	op        leafOp // opEq (giá trị trơn), opContains, opStarts hay opEnds
	compare   leafOp // opGt … opLe; 0 là không
	all       bool
	re        bool
	flags     string // cờ i, m, s của re
	cased     bool
	windash   bool
	neq       bool
	exists    bool
	cidr      bool
	encodings []string // theo thứ tự viết; rỗng hay kết thúc bằng base64, base64offset
}

// parseModifiers đọc các modifier theo thứ tự viết. Lỗi là *Skip: modifier không dịch được, hay một cặp không có nghĩa
// khi đi cùng nhau. Không đoán: một modifier bị bỏ qua là một luật khớp khác bản gốc.
func parseModifiers(names []string) (modifiers, error) {
	m := modifiers{op: opEq}
	bad := func(name string) (modifiers, error) {
		return modifiers{}, skipf(ReasonUnsupportedModifier, "|%s cannot be translated here", name)
	}
	matches := map[string]leafOp{"contains": opContains, "startswith": opStarts, "endswith": opEnds}
	compares := map[string]leafOp{"gt": opGt, "gte": opGe, "lt": opLt, "lte": opLe}
	for _, name := range names {
		switch name {
		case "contains", "startswith", "endswith":
			if m.op != opEq {
				return bad(name)
			}
			m.op = matches[name]
		case "gt", "gte", "lt", "lte":
			if m.compare != 0 {
				return bad(name)
			}
			m.compare = compares[name]
		case "all":
			m.all = true
		case "re":
			m.re = true
		case "i", "m", "s":
			if !m.re {
				return bad(name)
			}
			m.flags += name
		case "cased":
			m.cased = true
		case "windash":
			m.windash = true
		case "neq":
			m.neq = true
		case "exists":
			m.exists = true
		case "cidr":
			m.cidr = true
		case "base64", "base64offset", "utf16", "utf16le", "utf16be", "wide":
			// windash đổi chữ trước khi mã hoá, nên phải sinh từng biến thể rồi mã hoá; chưa luật nào cần.
			if m.windash || strings.HasPrefix(name, "base64") && slices.ContainsFunc(m.encodings, isBase64) {
				return bad(name)
			}
			m.encodings = append(m.encodings, name)
		default:
			return bad(name)
		}
	}
	exclusive := 0
	for _, on := range []bool{m.re, m.cidr, m.exists, m.compare != 0} {
		if on {
			exclusive++
		}
	}
	stringOps := m.op != opEq || m.windash || m.cased || len(m.encodings) > 0
	switch {
	case exclusive > 1, exclusive == 1 && stringOps && !m.re, m.re && (m.op != opEq || m.windash || len(m.encodings) > 0):
		return bad(strings.Join(names, "|"))
	case len(m.encodings) > 0 && !isBase64(m.encodings[len(m.encodings)-1]):
		// Chuỗi UTF-16 trơn không nằm trong log nào siem-go đọc; nó chỉ có nghĩa trước base64.
		return bad(strings.Join(names, "|"))
	}
	return m, nil
}

// isBase64 báo name là một trong hai phép mã hoá base64.
func isBase64(name string) bool { return name == "base64" || name == "base64offset" }

// partKind là loại một mẩu của giá trị.
type partKind uint8

// Ba loại mẩu.
const (
	partText partKind = iota + 1 // chữ thường
	partMany                     // "*": chuỗi bất kỳ
	partOne                      // "?": một ký tự
)

// part là một mẩu của giá trị đã tách ký tự đại diện.
type part struct {
	kind partKind
	text string // chỉ với partText
}

// splitWildcards tách s theo luật thoát của Sigma: \*, \? và \\ là ký tự thường; "\" đứng trước ký tự khác là chính nó,
// nên đường dẫn Windows viết được bằng một dấu "\".
func splitWildcards(s string) []part {
	var out []part
	var text strings.Builder
	flush := func() {
		if text.Len() > 0 {
			out = append(out, part{kind: partText, text: text.String()})
			text.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && i+1 < len(s) && (s[i+1] == '*' || s[i+1] == '?' || s[i+1] == '\\'):
			i++
			text.WriteByte(s[i])
		case c == '*':
			flush()
			out = append(out, part{kind: partMany})
		case c == '?':
			flush()
			out = append(out, part{kind: partOne})
		default:
			text.WriteByte(c)
		}
	}
	flush()
	return out
}

// wrap thêm "*" mà contains, startswith, endswith ngầm mang, rồi gộp các "*" liền nhau.
func wrap(parts []part, op leafOp) []part {
	if op == opContains || op == opEnds {
		parts = append([]part{{kind: partMany}}, parts...)
	}
	if op == opContains || op == opStarts {
		parts = append(slices.Clip(parts), part{kind: partMany})
	}
	return slices.CompactFunc(parts, func(a, b part) bool { return a.kind == partMany && b.kind == partMany })
}

// encode sinh các biến thể của một chữ qua chuỗi phép mã hoá; khớp một biến thể là khớp. base64offset cho ba biến thể:
// chữ cần tìm có thể bắt đầu ở bất kỳ byte nào trong một nhóm ba byte của đoạn lớn đã mã hoá, và mỗi vị trí cho một chuỗi
// base64 khác; những ký tự ở hai đầu phụ thuộc byte hàng xóm thì cắt đi.
func encode(s string, encodings []string) []string {
	variants := []string{s}
	for _, name := range encodings {
		var out []string
		for _, v := range variants {
			switch name {
			case "utf16le", "wide":
				out = append(out, utf16Bytes(v, false))
			case "utf16be":
				out = append(out, utf16Bytes(v, true))
			case "utf16":
				out = append(out, "\xff\xfe"+utf16Bytes(v, false))
			case "base64":
				out = append(out, base64.StdEncoding.EncodeToString([]byte(v)))
			case "base64offset":
				// Với i byte đệm đứng trước, số ký tự đầu phụ thuộc đệm; ở cuối, số ký tự phụ thuộc byte đi sau tuỳ độ
				// dài chia ba dư mấy.
				starts, ends := [3]int{0, 2, 3}, [3]int{0, 3, 2}
				for i := range 3 {
					full := base64.StdEncoding.EncodeToString([]byte(strings.Repeat(" ", i) + v))
					end := len(full) - ends[(len(v)+i)%3]
					if end > starts[i] {
						out = append(out, full[starts[i]:end])
					}
				}
			}
		}
		variants = out
	}
	return variants
}

// utf16Bytes mã hoá s thành UTF-16, byte cao trước khi big.
func utf16Bytes(s string, big bool) string {
	var order binary.AppendByteOrder = binary.LittleEndian
	if big {
		order = binary.BigEndian
	}
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = order.AppendUint16(b, u)
	}
	return string(b)
}

// dashClass là các ký tự mà dòng lệnh Windows nhận làm dấu mở tham số: "-", "/", gạch nối ngắn, dài và gạch ngang.
const dashClass = `[-/–—―]`

// dashAt báo byte i của chữ text là dấu mở một tham số: "-" hay "/" không đứng sau chữ, số hay "_", và đứng trước một.
// Đúng quy tắc của bộ dịch tham chiếu, để "-enc" đổi còn "x-enc" thì không.
func dashAt(text string, i int) bool {
	if text[i] != '-' && text[i] != '/' {
		return false
	}
	before, _ := utf8.DecodeLastRuneInString(text[:i])
	after, _ := utf8.DecodeRuneInString(text[i+1:])
	return (i == 0 || !isWordRune(before)) && i+1 < len(text) && isWordRune(after)
}

// isWordRune báo r là chữ, số hay "_".
func isWordRune(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }

// hasDash báo có dấu mở tham số trong các mẩu chữ, tức windash làm câu khác đi.
func hasDash(parts []part) bool {
	for _, p := range parts {
		for i := range len(p.text) {
			if dashAt(p.text, i) {
				return true
			}
		}
	}
	return false
}

// pattern đổi các mẩu thành mẫu RE2 cùng nghĩa trên cả giá trị. dash đổi mỗi dấu mở tham số thành dashClass. stem chỉ so
// phần đường dẫn của một URL: chỗ "hết giá trị" thành "hết giá trị hay tới dấu ?".
func pattern(parts []part, dash, stem bool) string {
	head := len(parts) > 0 && parts[0].kind == partMany
	tail := len(parts) > 0 && parts[len(parts)-1].kind == partMany
	if head {
		parts = parts[1:]
	}
	if tail && len(parts) > 0 {
		parts = parts[:len(parts)-1]
	}
	var b strings.Builder
	if slices.ContainsFunc(parts, func(p part) bool { return p.kind != partText }) {
		b.WriteString("(?s)") // "*" và "?" của Sigma khớp cả xuống dòng
	}
	if !head {
		b.WriteString(`\A`)
	}
	for _, p := range parts {
		switch p.kind {
		case partMany:
			b.WriteString(`.*`)
		case partOne:
			b.WriteString(`.`)
		case partText:
			last := 0
			for i := range len(p.text) {
				if dash && dashAt(p.text, i) {
					b.WriteString(regexp.QuoteMeta(p.text[last:i]))
					b.WriteString(dashClass)
					last = i + 1
				}
			}
			b.WriteString(regexp.QuoteMeta(p.text[last:]))
		}
	}
	if !tail {
		if stem {
			b.WriteString(`(?:\?|\z)`)
		} else {
			b.WriteString(`\z`)
		}
	}
	return b.String()
}

// hasASCIILetter báo có chữ A tới Z, tức phân biệt hoa thường có khác gì không phân biệt.
func hasASCIILetter(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < utf8.RuneSelf && unicode.IsLetter(r) })
}

// caseMatters báo mẫu re khớp khác đi khi không phân biệt A–Z: có chữ cái ASCII đứng ngoài "(?i)", hay một lớp ký tự chứa
// chữ hoa mà không chứa chữ thường của nó (hay ngược lại). Đọc trên cây của regexp/syntax nên "\d", "\\" hay "(?i)abc"
// không bị tính nhầm là phân biệt hoa thường. Chỉ hai loại nút mang chữ; các loại còn lại chỉ cần xét cây con.
func caseMatters(re *syntax.Regexp) bool {
	if re.Op == syntax.OpLiteral && re.Flags&syntax.FoldCase == 0 && hasASCIILetter(string(re.Rune)) {
		return true
	}
	if re.Op == syntax.OpCharClass && mixedCaseClass(re.Rune) {
		return true
	}
	return slices.ContainsFunc(re.Sub, caseMatters)
}

// mixedCaseClass báo lớp ký tự ranges (các cặp [lo, hi] như regexp/syntax ghi) nhận một chữ A–Z mà không nhận chữ kia
// của nó. caseMatters dùng cho nút lớp ký tự: "[a-zA-Z]" không đổi nghĩa khi bỏ phân biệt hoa thường, "[A-Z]" thì có.
func mixedCaseClass(ranges []rune) bool {
	// in báo lớp ký tự chứa c.
	in := func(c rune) bool {
		for i := 0; i+1 < len(ranges); i += 2 {
			if ranges[i] <= c && c <= ranges[i+1] {
				return true
			}
		}
		return false
	}
	for c := 'a'; c <= 'z'; c++ {
		if in(c) != in(c-'a'+'A') {
			return true
		}
	}
	return false
}
