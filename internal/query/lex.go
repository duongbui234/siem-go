package query

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// tokenKind là loại mẩu mà bộ tách từ trả cho bộ phân tích.
type tokenKind uint8

const (
	tokEOF    tokenKind = iota // hết câu; pos = len(câu)
	tokWord                    // chữ trần: từ khoá, tên trường, giá trị
	tokString                  // chuỗi trong ngoặc kép, text đã gỡ ngoặc và dãy thoát
	tokOp                      // = != > >= < <=
	tokMatch                   // =~ !~
	tokLParen
	tokRParen
	tokPipe
	tokComma
	tokVar // "$tên" của trang dashboard, text là tên; chỉ lexAt tạo, khi biên dịch có biến
)

// token là một mẩu của câu. pos là vị trí byte nơi nó bắt đầu, để lỗi chỉ đúng chỗ; end là byte ngay
// sau nó, nơi mẩu kế được đọc.
//
// Chuỗi có hai cách đọc. Chữ thường dùng text, chỉ nhận \" và \\; escape là vị trí byte của dãy thoát
// lạ đầu tiên, 0 khi không có (chuỗi không bắt đầu ở byte 0 của dãy thoát được). Regex dùng raw, chỉ
// gỡ \" và giữ mọi dấu \ khác, để viết "\d+" như mọi công cụ.
type token struct {
	kind   tokenKind
	text   string
	raw    string
	escape int
	pos    int
	end    int
}

// isWordRune báo r đứng được trong một chữ trần. "*" và "?" là ký tự đại diện, "+" cần cho múi giờ
// trong mốc RFC 3339. Dấu thanh (Mn) được nhận vì tiếng Việt gõ dạng tổ hợp (NFD) tách dấu thành ký
// tự riêng.
func isWordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) || strings.ContainsRune("_.:/@-*?+", r)
}

// lexToken đọc mẩu đầu tiên từ byte i của src, bỏ khoảng trắng đứng trước. Hết câu thì trả tokEOF ở
// len(src). Đọc từng mẩu chứ không cắt cả câu trước: phần sau "eval" và trong lời gọi hàm được tách từ
// theo luật của biểu thức (lexExpr), nên bộ này không được đụng vào những byte đó. Lỗi là *SyntaxError.
func lexToken(src string, i int) (token, error) {
	for i < len(src) {
		r, size := utf8.DecodeRuneInString(src[i:])
		switch {
		case unicode.IsSpace(r):
			i += size
			continue
		case r == '"':
			t, end, err := lexString(src, i)
			if err != nil {
				return token{}, err
			}
			t.end = end
			return t, nil
		case isWordRune(r):
			start := i
			for i < len(src) {
				r, size := utf8.DecodeRuneInString(src[i:])
				if !isWordRune(r) {
					break
				}
				i += size
			}
			return token{kind: tokWord, text: src[start:i], pos: start, end: i}, nil
		}
		return lexPunct(src, i)
	}
	return token{kind: tokEOF, pos: len(src), end: len(src)}, nil
}

// lexPunct đọc ngoặc, ống, phẩy hay phép so bắt đầu ở src[i]. Những cách viết của công cụ khác (==,
// <>, !) có câu lỗi riêng chỉ cách viết ở đây.
func lexPunct(src string, i int) (token, error) {
	next := byte(0)
	if i+1 < len(src) {
		next = src[i+1]
	}
	bad := func(pos int, msg, hint string) (token, error) {
		return token{}, &SyntaxError{Pos: pos, Msg: msg, Hint: hint}
	}
	tok := func(kind tokenKind, n int) (token, error) {
		return token{kind: kind, text: src[i : i+n], pos: i, end: i + n}, nil
	}
	switch src[i] {
	case '(':
		return tok(tokLParen, 1)
	case ')':
		return tok(tokRParen, 1)
	case '|':
		return tok(tokPipe, 1)
	case ',':
		return tok(tokComma, 1)
	case '=':
		switch next {
		case '=':
			return bad(i+1, "unexpected =", "use = to compare")
		case '~':
			return tok(tokMatch, 2)
		}
		return tok(tokOp, 1)
	case '!':
		switch next {
		case '=':
			return tok(tokOp, 2)
		case '~':
			return tok(tokMatch, 2)
		}
		return bad(i, "unexpected !", "write != to compare, or NOT to negate")
	case '>', '<':
		if next == '=' {
			return tok(tokOp, 2)
		}
		if src[i] == '<' && next == '>' {
			return bad(i, "unexpected <>", "use !=")
		}
		return tok(tokOp, 1)
	}
	return bad(i, "unexpected character", "quote a value that holds it")
}

// lexString đọc chuỗi trong ngoặc kép bắt đầu ở src[i], trả mẩu và vị trí sau dấu đóng. text gỡ \" và
// \\; dãy thoát khác giữ nguyên trong text và ghi vị trí vào escape, để bộ phân tích từ chối ở chỗ
// chuỗi là chữ, chứ không phải regex: sau này thêm dãy mới mà không đổi nghĩa câu nào. raw chỉ gỡ \".
// Mọi byte khác, kể cả xuống dòng và byte không phải UTF-8, giữ nguyên.
func lexString(src string, i int) (token, int, error) {
	var text, raw strings.Builder
	t := token{kind: tokString, pos: i}
	for j := i + 1; j < len(src); j++ {
		switch src[j] {
		case '"':
			t.text, t.raw = text.String(), raw.String()
			return t, j + 1, nil
		case '\\':
			if j+1 >= len(src) {
				break
			}
			switch c := src[j+1]; c {
			case '"':
				text.WriteByte(c)
				raw.WriteByte(c)
			case '\\':
				text.WriteByte(c)
				raw.WriteString(`\\`)
			default:
				if t.escape == 0 {
					t.escape = j
				}
				text.WriteByte('\\')
				text.WriteByte(c)
				raw.WriteByte('\\')
				raw.WriteByte(c)
			}
			j++
		default:
			text.WriteByte(src[j])
			raw.WriteByte(src[j])
		}
	}
	return token{}, 0, &SyntaxError{Pos: i, Msg: "unterminated string", Hint: `close it with "`}
}
