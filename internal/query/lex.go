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
	tokLParen
	tokRParen
	tokPipe
	tokComma
)

// token là một mẩu của câu. pos là vị trí byte nơi nó bắt đầu, để lỗi chỉ đúng chỗ.
type token struct {
	kind tokenKind
	text string
	pos  int
}

// isWordRune báo r đứng được trong một chữ trần. "*" được nhận ở đây để bộ phân tích báo đúng câu
// "chưa hỗ trợ ký tự đại diện" thay vì "ký tự lạ". Dấu thanh (Mn) được nhận vì tiếng Việt gõ dạng
// tổ hợp (NFD) tách dấu thành ký tự riêng.
func isWordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) || strings.ContainsRune("_.:/@-*", r)
}

// lex cắt cả câu thành mẩu, kết thúc bằng tokEOF. Cắt hết trước rồi mới phân tích để bộ phân tích
// nhìn trước được một mẩu mà không cần quay lui. Lỗi là *SyntaxError.
func lex(src string) ([]token, error) {
	var toks []token
	for i := 0; i < len(src); {
		r, size := utf8.DecodeRuneInString(src[i:])
		switch {
		case unicode.IsSpace(r):
			i += size
			continue
		case r == '"':
			text, next, err := lexString(src, i)
			if err != nil {
				return nil, err
			}
			toks, i = append(toks, token{tokString, text, i}), next
			continue
		case isWordRune(r):
			start := i
			for i < len(src) {
				r, size := utf8.DecodeRuneInString(src[i:])
				if !isWordRune(r) {
					break
				}
				i += size
			}
			toks = append(toks, token{tokWord, src[start:i], start})
			continue
		}
		op, err := lexPunct(src, i)
		if err != nil {
			return nil, err
		}
		toks, i = append(toks, op), i+len(op.text)
	}
	return append(toks, token{kind: tokEOF, pos: len(src)}), nil
}

// lexPunct đọc ngoặc, ống, phẩy hay phép so bắt đầu ở src[i]. Những cách viết của công cụ khác (==,
// =~, !~, <>, !) có câu lỗi riêng chỉ cách viết ở đây.
func lexPunct(src string, i int) (token, error) {
	next := byte(0)
	if i+1 < len(src) {
		next = src[i+1]
	}
	bad := func(pos int, msg, hint string) (token, error) {
		return token{}, &SyntaxError{Pos: pos, Msg: msg, Hint: hint}
	}
	tok := func(kind tokenKind, n int) (token, error) { return token{kind, src[i : i+n], i}, nil }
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
			return bad(i+1, "regular expressions are not supported yet", "")
		}
		return tok(tokOp, 1)
	case '!':
		switch next {
		case '=':
			return tok(tokOp, 2)
		case '~':
			return bad(i+1, "regular expressions are not supported yet", "")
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

// lexString đọc chuỗi trong ngoặc kép bắt đầu ở src[i], trả nội dung và vị trí sau dấu đóng. Chỉ có
// hai dãy thoát \" và \\; dấu \ khác là lỗi, để sau này thêm dãy mới mà không đổi nghĩa câu nào. Mọi
// byte khác, kể cả xuống dòng và byte không phải UTF-8, giữ nguyên.
func lexString(src string, i int) (string, int, error) {
	var b strings.Builder
	for j := i + 1; j < len(src); j++ {
		switch src[j] {
		case '"':
			return b.String(), j + 1, nil
		case '\\':
			if j+1 < len(src) && (src[j+1] == '"' || src[j+1] == '\\') {
				j++
				b.WriteByte(src[j])
				continue
			}
			return "", 0, &SyntaxError{Pos: j, Msg: `only \" and \\ can be escaped inside a string`, Hint: `write \\ for a backslash`}
		default:
			b.WriteByte(src[j])
		}
	}
	return "", 0, &SyntaxError{Pos: i, Msg: "unterminated string", Hint: `close it with "`}
}
