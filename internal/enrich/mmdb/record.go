package mmdb

import "errors"

// errNoRecord là lỗi khi gọi hàm trên Record rỗng, ví dụ Record mà Lookup trả cùng found=false.
var errNoRecord = errors.New("mmdb: empty record")

// Record là một bản ghi chưa giải mã của một Reader. Là giá trị nhỏ, so được bằng ==, dùng chung giữa goroutine được:
// mỗi lần gọi tự giải mã từ đầu với đủ trần của nó.
type Record struct {
	r      *Reader
	offset int // vị trí trong phần dữ liệu
}

// Offset là vị trí của bản ghi trong phần dữ liệu. Nhiều mạng trỏ chung một bản ghi, nên nó là khoá tốt cho một bộ
// nhớ đệm kết quả giải mã (ticket 15). Chỉ có nghĩa với đúng Reader đã sinh ra Record.
func (rec Record) Offset() int { return rec.offset }

// Decode giải mã cả bản ghi. Kiểu của từng giá trị xem ở decoder.value. Kết quả không còn trỏ vào tệp.
func (rec Record) Decode() (any, error) {
	if rec.r == nil {
		return nil, errNoRecord
	}
	v, _, err := newDecoder(rec.r.data).value(rec.offset, 0)
	return v, err
}

// get đi tới giá trị ở path (tên khoá của các map lồng nhau) và giải mã đúng nó. Việc đi và việc giải mã dùng chung một
// bộ trần. ok=false, không lỗi, khi không có giá trị đó.
func (rec Record) get(path []string) (any, bool, error) {
	if rec.r == nil {
		return nil, false, errNoRecord
	}
	d := newDecoder(rec.r.data)
	pos, depth, ok, err := d.find(rec.offset, path)
	if err != nil || !ok {
		return nil, false, err
	}
	v, _, err := d.value(pos, depth)
	if err != nil {
		return nil, false, err
	}
	return v, true, nil
}

// String lấy một trường chữ, ví dụ String("country", "iso_code"). ok=false khi bản ghi không có trường đó; lỗi khi
// trường có nhưng không phải chuỗi, để một đổi lược đồ của nhà cung cấp không thành chuỗi rỗng im lặng.
func (rec Record) String(path ...string) (string, bool, error) {
	v, ok, err := rec.get(path)
	if !ok || err != nil {
		return "", false, err
	}
	s, isString := v.(string)
	if !isString {
		return "", false, corrupt("value at %q is %T, want a string", path, v)
	}
	return s, true, nil
}

// Uint lấy một số không dấu (uint16, uint32 hay uint64 của tệp), ví dụ số hiệu ASN. Quy ước lỗi như String.
func (rec Record) Uint(path ...string) (uint64, bool, error) {
	v, ok, err := rec.get(path)
	if !ok || err != nil {
		return 0, false, err
	}
	n, isUint := v.(uint64)
	if !isUint {
		return 0, false, corrupt("value at %q is %T, want an unsigned integer", path, v)
	}
	return n, true, nil
}

// Float lấy một số thực (float hay double của tệp), ví dụ vĩ độ. Quy ước lỗi như String.
func (rec Record) Float(path ...string) (float64, bool, error) {
	v, ok, err := rec.get(path)
	if !ok || err != nil {
		return 0, false, err
	}
	f, isFloat := v.(float64)
	if !isFloat {
		return 0, false, corrupt("value at %q is %T, want a floating point number", path, v)
	}
	return f, true, nil
}
