// Package leef đọc một dòng LEEF (Log Event Extended Format của QRadar) thành danh sách trường cho parser khai báo (LLD
// 13 mục 3.1). Dạng: "LEEF:1.0|hãng|sản phẩm|bản|mã|k=v<tab>k=v"; bản 2.0 khai được dấu cách thuộc tính trong một trường
// header nữa. Dòng do người ngoài viết.
package leef

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/duongbui234/siem-go/internal/normalize/parsers"
)

// errBad là lỗi của một dòng không có header LEEF đủ. Nó không mang chữ nào của dòng (T-17).
var errBad = fmt.Errorf("%w: not a LEEF line", parsers.ErrSyntax)

// marker mở đầu header LEEF; theo sau là số phiên bản và "|".
var marker = []byte("LEEF:")

// headerNames là tên bốn trường header sau số phiên bản, đúng thứ tự trong dòng.
var headerNames = [...]string{"vendor", "product", "productVersion", "eventId"}

// maxDelimiter là số byte nhiều nhất của trường khai dấu cách ở bản 2.0: một ký tự, hay "x09", "0x09".
const maxDelimiter = 6

// Read tìm header "LEEF:<phiên bản>|" đầu tiên trong data và thêm vào dst bốn trường header rồi các thuộc tính. Thuộc
// tính cách nhau bằng tab; bản 2.0 khai được dấu khác, viết thẳng hay dạng "x5E". LEEF không có luật thoát: mẩu không có
// "=" bị bỏ qua.
//
// Lỗi bọc parsers.ErrSyntax khi không có header đủ trường, trường dấu cách không hiểu được, hay vượt trần trường. Không
// sửa và không giữ data; dùng được từ nhiều goroutine với các dst khác nhau.
func Read(data []byte, dst *parsers.Fields) error {
	version, rest, ok := find(data)
	if !ok {
		return errBad
	}
	rest = bytes.TrimRight(rest, "\r\n")
	for i, name := range headerNames {
		value, after, closed := bytes.Cut(rest, []byte("|"))
		// Trường cuối (mã sự kiện) được thiếu dấu "|" khi không có thuộc tính nào.
		if !closed && i < len(headerNames)-1 {
			return errBad
		}
		if err := dst.Add(name, string(value)); err != nil {
			return err
		}
		rest = after
	}
	delimiter := "\t"
	if strings.HasPrefix(version, "2") {
		// Trường dấu cách là tuỳ chọn. Nó ngắn và không có "=", nên không lẫn được với thuộc tính đầu tiên.
		if declared, after, closed := bytes.Cut(rest, []byte("|")); closed && len(declared) <= maxDelimiter && !bytes.ContainsRune(declared, '=') {
			d, ok := delimiterOf(string(declared))
			if !ok {
				return errBad
			}
			delimiter, rest = d, after
		}
	}
	for part := range strings.SplitSeq(string(rest), delimiter) {
		key, value, found := strings.Cut(part, "=")
		if key = strings.TrimSpace(key); !found || key == "" {
			continue
		}
		if err := dst.Add(key, value); err != nil {
			return err
		}
	}
	return nil
}

// find trả phiên bản và phần đứng sau "LEEF:<phiên bản>|" đầu tiên.
func find(data []byte) (version string, rest []byte, ok bool) {
	for {
		at := bytes.Index(data, marker)
		if at < 0 {
			return "", nil, false
		}
		data = data[at+len(marker):]
		n := 0
		for n < len(data) && (data[n] == '.' || (data[n] >= '0' && data[n] <= '9')) {
			n++
		}
		if n > 0 && n < len(data) && data[n] == '|' {
			return string(data[:n]), data[n+1:], true
		}
	}
}

// delimiterOf đọc trường khai dấu cách: rỗng là tab; một ký tự là chính nó; "x09" hay "0x09" là mã của ký tự.
func delimiterOf(declared string) (string, bool) {
	switch {
	case declared == "":
		return "\t", true
	case utf8.RuneCountInString(declared) == 1:
		return declared, true
	}
	hex, ok := strings.CutPrefix(strings.ToLower(declared), "0x")
	if !ok {
		hex, ok = strings.CutPrefix(strings.ToLower(declared), "x")
	}
	if !ok {
		return "", false
	}
	code, err := strconv.ParseUint(hex, 16, 16)
	if err != nil || code == 0 {
		return "", false
	}
	return string(rune(code)), true
}
