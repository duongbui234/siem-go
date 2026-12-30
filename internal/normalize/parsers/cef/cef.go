// Package cef đọc một dòng CEF (Common Event Format của ArcSight) thành danh sách trường cho parser khai báo (LLD 13 mục
// 3.1). Dạng: "CEF:0|hãng|sản phẩm|bản|mã|tên|mức|k=v k=v", giá trị của phần mở rộng chứa được dấu cách. Dòng do người
// ngoài viết.
package cef

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/duongbui234/siem-go/internal/normalize/parsers"
)

// errBad là lỗi của một dòng không có header CEF đủ, hay phần mở rộng không bắt đầu bằng một khoá. Nó không mang chữ nào
// của dòng (T-17).
var errBad = fmt.Errorf("%w: not a CEF line", parsers.ErrSyntax)

// marker mở đầu header CEF; theo sau là số phiên bản và "|".
var marker = []byte("CEF:")

// headerNames là tên sáu trường header sau số phiên bản, đúng thứ tự trong dòng.
var headerNames = [...]string{"deviceVendor", "deviceProduct", "deviceVersion", "signatureId", "name", "severity"}

// Read tìm header "CEF:<số>|" đầu tiên trong data (đứng sau được header syslog) và thêm vào dst sáu trường header rồi các
// khoá của phần mở rộng. Trong header "\|" và "\\" được giải; trong giá trị mở rộng "\=", "\\", "\n" và "\r" được giải.
// Một khoá mới chỉ bắt đầu sau dấu cách, nên "request=http://a/?x=1" là một giá trị.
//
// Lỗi bọc parsers.ErrSyntax khi không có header đủ trường, phần mở rộng có chữ mà không bắt đầu bằng khoá, hay vượt trần
// trường. Không sửa và không giữ data; dùng được từ nhiều goroutine với các dst khác nhau.
func Read(data []byte, dst *parsers.Fields) error {
	rest, ok := find(data)
	if !ok {
		return errBad
	}
	rest = bytes.TrimRight(rest, "\r\n")
	for i, name := range headerNames {
		value, after, closed := headerField(rest)
		// Trường cuối (mức) được thiếu dấu "|" khi không có phần mở rộng; năm trường trước thì không.
		if !closed && i < len(headerNames)-1 {
			return errBad
		}
		if err := dst.Add(name, value); err != nil {
			return err
		}
		rest = after
	}
	return extension(rest, dst)
}

// find trả phần đứng sau "CEF:<số>|" đầu tiên.
func find(data []byte) ([]byte, bool) {
	for {
		at := bytes.Index(data, marker)
		if at < 0 {
			return nil, false
		}
		data = data[at+len(marker):]
		digits := 0
		for digits < len(data) && data[digits] >= '0' && data[digits] <= '9' {
			digits++
		}
		if digits > 0 && digits < len(data) && data[digits] == '|' {
			return data[digits+1:], true
		}
	}
}

// headerField đọc một trường header tới "|" không thoát đầu tiên. closed báo có gặp "|" đó.
func headerField(data []byte) (value string, rest []byte, closed bool) {
	var b strings.Builder
	for i := 0; i < len(data); i++ {
		switch c := data[i]; {
		case c == '\\' && i+1 < len(data) && (data[i+1] == '|' || data[i+1] == '\\'):
			i++
			b.WriteByte(data[i])
		case c == '|':
			return b.String(), data[i+1:], true
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), nil, false
}

// pair là vị trí một khoá trong phần mở rộng: tên nằm ở [from, equal).
type pair struct{ from, equal int }

// extension đọc phần mở rộng. Hai bước: tìm mọi chỗ bắt đầu khoá, rồi giá trị của một khoá là đoạn tới khoá kế. Mỗi byte
// được xét một số lần cố định, nên thời gian tuyến tính theo độ dài dòng.
func extension(data []byte, dst *parsers.Fields) error {
	data = bytes.Trim(data, " ")
	if len(data) == 0 {
		return nil
	}
	var pairs []pair
	for i, c := range data {
		if c != '=' || escaped(data, i) {
			continue
		}
		from := i
		for from > 0 && isKeyByte(data[from-1]) {
			from--
		}
		if from == i || (from > 0 && data[from-1] != ' ') {
			continue // dấu "=" nằm trong giá trị
		}
		if pairs = append(pairs, pair{from, i}); len(pairs) > parsers.MaxFields {
			return errBad
		}
	}
	if len(pairs) == 0 || pairs[0].from != 0 {
		return errBad
	}
	for n, p := range pairs {
		end := len(data)
		if n+1 < len(pairs) {
			end = pairs[n+1].from
		}
		value := bytes.TrimRight(data[p.equal+1:end], " ")
		if err := dst.Add(string(data[p.from:p.equal]), unescape(value)); err != nil {
			return err
		}
	}
	return nil
}

// escaped báo byte thứ i bị thoát: đứng sau một số lẻ dấu "\".
func escaped(data []byte, i int) bool {
	n := 0
	for i > n && data[i-n-1] == '\\' {
		n++
	}
	return n%2 == 1
}

// isKeyByte báo c được có trong tên khoá của phần mở rộng.
func isKeyByte(c byte) bool {
	return c == '_' || c == '.' || c == '-' || c == '[' || c == ']' ||
		(c|0x20 >= 'a' && c|0x20 <= 'z') || (c >= '0' && c <= '9')
}

// unescape giải "\=", "\\", "\n", "\r" của một giá trị; dấu gạch chéo khác giữ nguyên.
func unescape(value []byte) string {
	if bytes.IndexByte(value, '\\') < 0 {
		return string(value)
	}
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c != '\\' || i+1 == len(value) {
			b.WriteByte(c)
			continue
		}
		switch next := value[i+1]; next {
		case '=', '\\':
			b.WriteByte(next)
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		default:
			b.WriteByte(c)
			continue
		}
		i++
	}
	return b.String()
}
