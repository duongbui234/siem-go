package normalize

import (
	"bytes"
	"encoding/json"
	"strings"
)

// wrapperPrefix đứng trước mọi khoá của vỏ JSON khi đi vào unmapped, để chúng không đè khoá của
// parser và không bao giờ thành khoá hệ thống siem.* (INV-03).
const wrapperPrefix = "envelope."

// wrappedKeys là các khoá mà bộ chuyển log đặt dòng gốc vào, theo thứ tự xét: Vector dùng "message",
// Fluent Bit đọc tệp dùng "log".
var wrappedKeys = []string{"message", "log"}

// unwrap bóc vỏ JSON mà bộ chuyển log bọc quanh dòng gốc (ADR-0040, LLD 03 mục 3.10): line là một
// đối tượng JSON có "message", hay "log", là chuỗi. msg là chuỗi đó, bỏ đúng một LF ở cuối; extra là
// các khoá còn lại, tên thêm wrapperPrefix. Giá trị là chuỗi thì lấy chữ, còn lại giữ nguyên đoạn
// JSON, không bung khoá lồng nhau: nhờ vậy "a.b" và "a":{"b":…} trong cùng một dòng không đụng nhau.
//
// ok = false khi line không phải đối tượng như vậy, kể cả đối tượng bị cắt dở: người gọi đưa parser
// cả dòng. line do người gửi viết nên hàm phải chịu được mọi byte. Không sửa line, dùng đồng thời được.
func unwrap(line []byte) (msg []byte, extra map[string]string, ok bool) {
	// Đa số dòng không phải JSON: kiểm một byte trước khi giải mã.
	if t := bytes.TrimLeft(line, " \t\r\n"); len(t) == 0 || t[0] != '{' {
		return nil, nil, false
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(line, &object); err != nil {
		return nil, nil, false
	}
	var text, key string
	for _, k := range wrappedKeys {
		// Kiểm dấu nháy trước: Unmarshal nhận cả "null" vào chuỗi mà không báo lỗi.
		if v := object[k]; len(v) > 0 && v[0] == '"' && json.Unmarshal(v, &text) == nil {
			key = k
			break
		}
	}
	if key == "" {
		return nil, nil, false
	}
	delete(object, key)
	extra = make(map[string]string, len(object))
	for k, v := range object {
		value := string(v)
		if len(v) > 0 && v[0] == '"' {
			var s string
			if json.Unmarshal(v, &s) == nil {
				value = s
			}
		}
		extra[wrapperPrefix+k] = value
	}
	return []byte(strings.TrimSuffix(text, "\n")), extra, true
}
