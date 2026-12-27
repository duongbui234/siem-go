package query

import (
	"encoding/json"
	"maps"
	"slices"
	"time"
)

// Record là một sự kiện đầy đủ như kho đang giữ, cho trang xem một sự kiện (LLD 08 mục 3.10). Gói này không đọc kho:
// kiểu nằm ở đây vì kho, gói search và trang đều biết query, và nó chỉ là Row cộng phần không tìm theo được.
type Record struct {
	// Row mang giờ và mọi trường mà câu gọi tên được (Fields()), cùng FieldDNSQuery và FieldUnmapped, theo đúng hợp
	// đồng của Row: trường thiếu là "".
	Row Row
	// ReceivedAt là lúc cửa nhận cầm sự kiện; IngestedAt là lúc nó vào kho.
	ReceivedAt, IngestedAt time.Time
	// Others là các cột chỉ để xem, theo thứ tự hiện; giá trị rỗng nghĩa là không có.
	Others []Column
}

// Column là một cột chỉ để xem: tên cột của kho và chữ của nó.
type Column struct{ Name, Value string }

// UnmappedKey là một khoá của unmapped_json như trang hiện nó.
type UnmappedKey struct {
	Key string
	// Values là các giá trị mà câu "unmapped.<khoá>=…" so được (một chuỗi, hay từng phần tử của mảng).
	Values []string
	// JSON là chữ JSON thô khi câu không so được gì: object, null, chuỗi rỗng, mảng rỗng. Rỗng khi có Values.
	JSON string
}

// UnmappedKeys tách đối tượng JSON raw theo đúng cách bộ tính đọc nó (unmappedValues), xếp theo khoá để trang lần nào
// cũng như nhau. Khác bộ tính, khoá không so được vẫn được trả kèm chữ JSON, vì người xem cần thấy mọi thứ đã ghi.
// ok = false khi raw không phải một đối tượng JSON; người gọi khi đó hiện nguyên raw. raw rỗng là không có khoá nào.
func UnmappedKeys(raw string) (keys []UnmappedKey, ok bool) {
	if raw == "" {
		return nil, true
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &obj) != nil {
		return nil, false
	}
	for _, key := range slices.Sorted(maps.Keys(obj)) {
		k := UnmappedKey{Key: key, Values: unmappedValues(raw, []string{unmappedPrefix + key})[0]}
		if k.Values == nil {
			k.JSON = string(obj[key])
		}
		keys = append(keys, k)
	}
	return keys, true
}
