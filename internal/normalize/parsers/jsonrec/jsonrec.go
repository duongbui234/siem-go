// Package jsonrec đọc một dòng log là một đối tượng JSON thành danh sách trường cho parser khai báo (LLD 13 mục 3.1).
//
// Đọc theo từng token, không dựng cây: thứ tự khoá trong dòng được giữ, hai cách viết trùng tên ({"a.b":1,"a":{"b":2}})
// không đè nhau, và trần về độ sâu và số trường được xét ngay trong lúc đọc. Dòng do người ngoài viết.
package jsonrec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/duongbui234/siem-go/internal/normalize/parsers"
)

// MaxElements là số phần tử nhiều nhất của một mảng được tách (ADR-0057).
const MaxElements = 1000

// errBad là lỗi của một dòng không phải đúng một đối tượng JSON trong trần. Nó không mang chữ nào của dòng và không bọc
// lỗi của encoding/json, vì lỗi đó chép ký tự lấy từ dòng (T-17).
var errBad = fmt.Errorf("%w: not one JSON object within the limits", parsers.ErrSyntax)

// Read đọc đúng một đối tượng JSON trong data và thêm từng trường vào dst, theo thứ tự trong dòng. Đối tượng lồng nối tên
// bằng "."; mảng giữ nguyên đoạn JSON của nó; null là vắng; số, true, false giữ nguyên chữ đã viết. Lỗi bọc
// parsers.ErrSyntax khi data không phải đối tượng JSON, còn chữ sau nó, sâu quá parsers.MaxDepth, hay vượt trần trường.
// Không sửa và không giữ data; dùng được từ nhiều goroutine với các dst khác nhau.
func Read(data []byte, dst *parsers.Fields) error {
	_, _, err := read(data, "", dst)
	return err
}

// ReadSplit như Read, nhưng mảng ở trường split không vào dst: trả từng phần tử của nó, mỗi phần tử là một đoạn của data.
// found = false khi trường vắng mặt hay không phải mảng. Mảng quá MaxElements phần tử thì trả parsers.ErrSplitLimit.
func ReadSplit(data []byte, split string, dst *parsers.Fields) (elements [][]byte, found bool, err error) {
	return read(data, split, dst)
}

// Element đọc một phần tử đã tách: đối tượng thì như Read, giá trị khác (chuỗi, số, mảng) thành một trường tên split.
func Element(data []byte, split string, dst *parsers.Fields) error {
	if len(data) > 0 && data[0] == '{' {
		return Read(data, dst)
	}
	r := reader{data: data, dst: dst}
	return r.scalar(split, data)
}

// reader là trạng thái của một lần đọc.
type reader struct {
	data  []byte
	dec   *json.Decoder
	dst   *parsers.Fields
	split string // tên trường mảng cần tách, rỗng khi không tách
	array []byte // đoạn byte của mảng đó, nil khi chưa gặp
}

// read là thân chung của Read và ReadSplit.
func read(data []byte, split string, dst *parsers.Fields) (elements [][]byte, found bool, err error) {
	r := reader{data: data, dec: json.NewDecoder(bytes.NewReader(data)), dst: dst, split: split}
	if tok, err := r.dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, false, errBad
	}
	if err := r.object("", 1); err != nil {
		return nil, false, err
	}
	// Sau đối tượng gốc chỉ được còn khoảng trắng: hai đối tượng dính trên một dòng mà chỉ đọc cái đầu là làm mất cái sau
	// trong im lặng.
	if _, err := r.dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false, errBad
	}
	if r.array == nil {
		return nil, false, nil
	}
	elements, err = split1(r.array)
	return elements, true, err
}

// split1 cắt đoạn byte của một mảng đã đọc được thành đoạn của từng phần tử.
func split1(array []byte) ([][]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(array))
	if _, err := dec.Token(); err != nil {
		return nil, errBad
	}
	var out [][]byte
	for dec.More() {
		if len(out) == MaxElements {
			return nil, parsers.ErrSplitLimit
		}
		start := valueStart(array, dec.InputOffset())
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, errBad
		}
		out = append(out, array[start:dec.InputOffset()])
	}
	return out, nil
}

// valueStart trả vị trí byte đầu của giá trị kế tiếp: bỏ khoảng trắng, "," và ":" mà Decoder chưa đọc qua.
func valueStart(data []byte, offset int64) int64 {
	for offset < int64(len(data)) {
		switch data[offset] {
		case ' ', '\t', '\r', '\n', ',', ':':
			offset++
		default:
			return offset
		}
	}
	return offset
}

// object đọc ruột của một đối tượng mà dấu "{" đã qua; prefix là tên của các tầng ngoài, kết thúc bằng "."; depth là độ
// sâu của đối tượng này, gốc là 1.
func (r *reader) object(prefix string, depth int) error {
	for r.dec.More() {
		tok, err := r.dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok {
			return errBad
		}
		name := prefix + key
		// Xét ngay ở đây chứ không đợi Add: đối tượng lồng ghép tên qua từng tầng, khoá dài thì mỗi tầng một chuỗi lớn.
		if len(name) > parsers.MaxName {
			return errBad
		}
		if err := r.value(name, depth); err != nil {
			return err
		}
	}
	if _, err := r.dec.Token(); err != nil { // dấu "}"
		return errBad
	}
	return nil
}

// value đọc giá trị của khoá name.
func (r *reader) value(name string, depth int) error {
	start := valueStart(r.data, r.dec.InputOffset())
	if start < int64(len(r.data)) && r.data[start] == '{' {
		if depth == parsers.MaxDepth {
			return errBad
		}
		if _, err := r.dec.Token(); err != nil {
			return errBad
		}
		return r.object(name+".", depth+1)
	}
	var raw json.RawMessage
	if err := r.dec.Decode(&raw); err != nil {
		return errBad
	}
	if len(raw) > 0 && raw[0] == '[' && r.array == nil && r.split != "" && name == r.split {
		r.array = r.data[start:r.dec.InputOffset()] // đoạn của data, không phải bản chép raw
		return nil
	}
	return r.scalar(name, raw)
}

// scalar thêm một giá trị không phải đối tượng: chuỗi thì giải mã, null thì bỏ, còn lại giữ nguyên đoạn JSON.
func (r *reader) scalar(name string, raw []byte) error {
	if len(raw) == 0 {
		return errBad
	}
	switch raw[0] {
	case 'n':
		return nil
	case '"':
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return errBad
		}
		return r.dst.Add(name, s)
	}
	return r.dst.Add(name, string(raw))
}
