package ingest

import (
	"bytes"
	"encoding/json"
	"errors"
	"mime"
)

// jsonSpace là bốn ký tự trắng của JSON (RFC 8259 mục 2).
const jsonSpace = " \t\r\n"

var (
	// errTooManyRecords báo lô có nhiều bản ghi hơn trần.
	errTooManyRecords = errors.New("too many records")
	// errBadArray báo thân không phải đúng một mảng JSON. Cố ý không bọc lỗi của encoding/json: câu
	// đó chép một ký tự của thân, mà lỗi này đi vào log (T-17).
	errBadArray = errors.New("not a well formed JSON array")
)

// splitBody tách thân thành bản ghi theo một trong hai cách của LLD 03 mục 3.8. Mảng JSON chỉ khi
// Content-Type là application/json VÀ ký tự khác trống đầu tiên là "["; mọi trường hợp khác tách
// theo dòng. Đòi cả hai vì dòng log thường cũng hay mở đầu bằng "[", còn NDJSON cũng hay khai
// application/json. Vector và Fluent Bit với cấu hình JSON mặc định gửi một mảng trên một dòng: tách
// theo dòng thì cả lô thành một sự kiện bị cắt mà vẫn trả 200.
//
// Trả errTooManyRecords hoặc errBadArray; khi có lỗi thì không trả bản ghi nào (ADR-0029).
func splitBody(contentType string, body []byte, limit int) ([]line, error) {
	// Tham số hỏng (ví dụ "; charset") vẫn trả về đúng kiểu, nên bỏ qua lỗi: kiểu không đọc được là
	// chuỗi rỗng và đi đường tách dòng.
	mediaType, _, _ := mime.ParseMediaType(contentType)
	if mediaType == "application/json" && bytes.HasPrefix(bytes.TrimLeft(body, jsonSpace), []byte{'['}) {
		return splitArray(body, limit)
	}
	lines, ok := splitLines(body, limit)
	if !ok {
		return nil, errTooManyRecords
	}
	return lines, nil
}

// splitArray trả mỗi phần tử của mảng JSON trong body, nguyên từng byte, số là vị trí trong mảng.
// Đọc hết mảng và kiểm phần đuôi trước khi trả, vì mảng đứt giữa chừng chỉ lộ ra ở cuối: không
// được giao nửa đầu cho Kafka rồi mới báo 400.
//
// Đọc từng phần tử bằng json.Decoder thay vì json.Unmarshal vào một slice, để dừng ngay khi quá
// limit: "[1,1,1,…]" 4 MiB là hai triệu phần tử. encoding/json tự chặn ở 10.000 mức lồng nhau.
func splitArray(body []byte, limit int) ([]line, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	if open, err := dec.Token(); err != nil || open != json.Delim('[') {
		return nil, errBadArray
	}
	var items []line
	var raw json.RawMessage // dùng lại giữa các phần tử: Decode ghi đè lên cùng vùng nhớ
	for dec.More() {
		if err := dec.Decode(&raw); err != nil {
			return nil, errBadArray
		}
		if len(items) == limit {
			return nil, errTooManyRecords
		}
		// raw là bản sao; lấy đúng đoạn đó trong body để không giữ hai bản của cả lô.
		end := int(dec.InputOffset())
		items = append(items, line{no: uint64(len(items)), data: body[end-len(raw) : end]})
	}
	if last, err := dec.Token(); err != nil || last != json.Delim(']') {
		return nil, errBadArray
	}
	// Decoder dừng ở "]" và không nhìn phần còn lại.
	if len(bytes.TrimLeft(body[dec.InputOffset():], jsonSpace)) != 0 {
		return nil, errBadArray
	}
	return items, nil
}
