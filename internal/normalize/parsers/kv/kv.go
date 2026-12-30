// Package kv đọc một dòng "khoá=giá-trị" (FortiGate, auditd, nhiều thiết bị khác) thành danh sách trường cho parser khai
// báo (LLD 13 mục 3.1). Dòng do người ngoài viết.
package kv

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/duongbui234/siem-go/internal/normalize/parsers"
)

// errBad là lỗi của một dòng không có cặp nào, hay có dấu nháy không đóng. Nó không mang chữ nào của dòng (T-17).
var errBad = fmt.Errorf("%w: not a line of key=value pairs", parsers.ErrSyntax)

// Read thêm vào dst mọi cặp khoá=giá-trị của data, các cặp cách nhau bằng byte sep. Giá trị bọc trong "…" hay '…' được
// chứa sep và, trong đó, \" (hay \') và \\ được giải; dấu gạch chéo khác giữ nguyên, để đường dẫn Windows không bị ăn mất.
// Mẩu không có "=" bị bỏ qua (dòng gốc vẫn còn ở raw_data), "<PRI>" đứng đầu cũng vậy.
//
// Lỗi bọc parsers.ErrSyntax khi không có cặp nào, dấu nháy không đóng, sau dấu nháy đóng còn chữ dính liền, hay vượt trần
// trường. Đoán chỗ giá trị kết thúc khi dấu nháy sai là để người viết được giá trị giấu trường đứng sau nó. Không sửa và
// không giữ data; dùng được từ nhiều goroutine với các dst khác nhau.
func Read(data []byte, sep byte, dst *parsers.Fields) error {
	data = bytes.TrimRight(skipPRI(data), "\r\n")
	found := false
	for i := 0; i < len(data); {
		if data[i] == sep {
			i++
			continue
		}
		equal := i
		for equal < len(data) && data[equal] != '=' && data[equal] != sep {
			equal++
		}
		if equal == len(data) || data[equal] == sep {
			i = equal // mẩu không có "="
			continue
		}
		key := strings.TrimSpace(string(data[i:equal]))
		value, next, err := readValue(data, equal+1, sep)
		if err != nil {
			return err
		}
		i = next
		if key == "" {
			continue
		}
		if err := dst.Add(key, value); err != nil {
			return err
		}
		found = true
	}
	if !found {
		return errBad
	}
	return nil
}

// skipPRI bỏ "<PRI>" của syslog ở đầu, thứ mà thiết bị gửi k=v không kèm header hay để lại.
func skipPRI(data []byte) []byte {
	if len(data) < 3 || data[0] != '<' {
		return data
	}
	end := bytes.IndexByte(data[:min(len(data), 5)], '>')
	if end < 2 {
		return data
	}
	for _, c := range data[1:end] {
		if c < '0' || c > '9' {
			return data
		}
	}
	return data[end+1:]
}

// readValue đọc giá trị bắt đầu ở at và trả vị trí của sep sau nó (hay cuối dòng).
func readValue(data []byte, at int, sep byte) (value string, next int, err error) {
	if at >= len(data) || (data[at] != '"' && data[at] != '\'') {
		end := bytes.IndexByte(data[at:], sep)
		if end < 0 {
			return string(data[at:]), len(data), nil
		}
		return string(data[at : at+end]), at + end, nil
	}
	quote := data[at]
	var b strings.Builder
	for i := at + 1; i < len(data); i++ {
		switch c := data[i]; {
		case c == '\\' && i+1 < len(data) && (data[i+1] == quote || data[i+1] == '\\'):
			i++
			b.WriteByte(data[i])
		case c == quote:
			if i+1 < len(data) && data[i+1] != sep {
				return "", 0, errBad
			}
			return b.String(), i + 1, nil
		default:
			b.WriteByte(c)
		}
	}
	return "", 0, errBad // dấu nháy không đóng
}
