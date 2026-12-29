package query

import (
	"encoding/json"
	"strings"
)

// unmappedValues tách từ đối tượng JSON raw các giá trị của names (mỗi tên là "unmapped.<khoá>") theo
// kiểu JSON (LLD 08 mục 3.5): chuỗi là chữ; số và true, false là chữ viết ra của nó; mảng là danh sách
// các phần tử đó; object, null, chuỗi rỗng hay không có khoá là thiếu (nil). JSON hỏng thì mọi khoá
// thiếu: cột này do siem-go ghi, hỏng là lỗi ở nơi khác và không được làm cả câu lỗi.
//
// names còn chứa tên các cột do câu tạo (không mở đầu bằng "unmapped."); ô của chúng để trống cho eval ghi vào, không
// bao giờ đọc từ JSON, kể cả khi JSON có khoá trùng tên.
func unmappedValues(raw string, names []string) [][]string {
	return unmappedPick(unmappedObject(raw), names)
}

// unmappedObject giải đối tượng JSON raw; rỗng hay hỏng thì nil, tức mọi khoá thiếu. Tách khỏi unmappedPick để một dòng
// thử qua nhiều câu (MatchRow) chỉ giải JSON một lần.
func unmappedObject(raw string) map[string]json.RawMessage {
	if raw == "" {
		return nil
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &obj) != nil {
		return nil
	}
	return obj
}

// unmappedPick lấy từ obj các giá trị của names, theo luật của unmappedValues; obj nil thì mọi ô trống.
func unmappedPick(obj map[string]json.RawMessage, names []string) [][]string {
	out := make([][]string, len(names))
	for i, name := range names {
		key, mine := strings.CutPrefix(name, unmappedPrefix)
		v, ok := obj[key]
		if !mine || !ok {
			continue
		}
		if len(v) > 0 && v[0] == '[' {
			var items []json.RawMessage
			if json.Unmarshal(v, &items) != nil {
				continue
			}
			for _, item := range items {
				if s := jsonText(item); s != "" {
					out[i] = append(out[i], s)
				}
			}
			continue
		}
		if s := jsonText(v); s != "" {
			out[i] = []string{s}
		}
	}
	return out
}

// jsonText đổi một giá trị JSON không phải mảng thành chữ: chuỗi được giải mã, số và true, false giữ
// nguyên chữ viết; object, mảng lồng và null là "".
func jsonText(v json.RawMessage) string {
	if len(v) == 0 {
		return ""
	}
	switch v[0] {
	case '"':
		var s string
		if json.Unmarshal(v, &s) != nil {
			return ""
		}
		return s
	case '{', '[', 'n':
		return ""
	}
	return string(v)
}
