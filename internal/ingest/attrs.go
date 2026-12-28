package ingest

import (
	"strings"
	"unicode/utf8"
)

// Trần của phần vỏ (LLD 10 mục 5, T-65). Trần mỗi bản ghi chặn một bản ghi phình; trần cả lô chặn phần vỏ dùng chung
// (tham số của HEC /raw, resource của OTLP) nhân lên theo số dòng, thứ mà trần thân không chặn được.
const (
	maxAttributes          = 256
	maxAttributeBytes      = 64 << 10 // tổng tên và giá trị của một bản ghi
	maxBatchAttributeBytes = 32 << 20 // tổng của mọi bản ghi trong một lô
)

// attributeOverhead là số byte giữ chỗ thêm cho mỗi thuộc tính ngoài chữ của nó: một mục trong map tốn vài chục byte,
// nhiều hơn chính tên và giá trị khi chúng ngắn.
const attributeOverhead = 48

// Lý do của phần vỏ hỏng, đi vào RawRecord.envelope_error. Là hằng tiếng Anh, không bao giờ chép nội dung của người
// gửi: nó vào log của event-sink và vào kho.
const (
	problemNoEvent    = "no event field"
	problemBlankEvent = "blank event"
	problemBadTime    = "invalid time"
	problemBadFields  = "fields is not an object"
	problemAttrLimit  = "envelope attributes exceed the limit"
	problemBatchLimit = "batch envelope attributes exceed the limit"
)

// attributes gom thuộc tính vỏ của một bản ghi trong hai trần mỗi bản ghi. Thêm theo thứ tự người gọi chọn, nên người
// gọi phải thêm theo thứ tự cố định để cùng một thân luôn bị cắt cùng một chỗ. Giá trị zero dùng được. Không dùng
// đồng thời được.
type attributes struct {
	m map[string]string
	// size là tổng byte của tên và giá trị đã giữ.
	size int
	// cut là đã có thuộc tính bị bỏ hay cắt vì trần.
	cut bool
}

// cost là số byte phải giữ chỗ trong ngân sách cho các thuộc tính đã gom.
func (a *attributes) cost() int64 { return int64(a.size) + int64(len(a.m))*attributeOverhead }

// add thêm thuộc tính name. Giá trị dài quá phần còn lại bị cắt ở ranh giới ký tự; không còn chỗ cho cả tên thì bỏ.
// name và value được đổi thành UTF-8 hợp lệ, vì protobuf không mã hoá được chuỗi hỏng, và một bản ghi không mã hoá
// được sẽ làm cả lô thành 503 mãi mãi. Tên trùng thì giá trị sau thắng, như JSON.
func (a *attributes) add(name, value string) {
	name, value = strings.ToValidUTF8(name, "\uFFFD"), strings.ToValidUTF8(value, "\uFFFD")
	if old, ok := a.m[name]; ok {
		a.size -= len(name) + len(old)
		delete(a.m, name)
	}
	room := maxAttributeBytes - a.size - len(name)
	if len(a.m) == maxAttributes || room < 0 {
		a.cut = true
		return
	}
	if len(value) > room {
		a.cut = true
		for room > 0 && !utf8.RuneStart(value[room]) {
			room--
		}
		value = value[:room]
	}
	if a.m == nil {
		a.m = make(map[string]string)
	}
	a.m[name] = value
	a.size += len(name) + len(value)
}
