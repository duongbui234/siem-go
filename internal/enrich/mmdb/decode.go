package mmdb

import (
	"encoding/binary"
	"math"
	"math/big"
	"unicode/utf8"
)

// Trần cho một lần giải mã (một Decode, một lần lấy trường, hay mở metadata), theo gợi ý của đặc tả. Con trỏ cho phép
// vài trăm byte mô tả một cấu trúc nở ra hàng tỉ giá trị, nên đếm theo giá trị chứ không theo byte tệp. maxValues cũng
// là trần của TỔNG số chỗ cấp trước cho mọi map và mảng trong lần đó.
const (
	maxDepth   = 512     // map, mảng và con trỏ lồng nhau
	maxValues  = 1 << 16 // giá trị giải mã hay nhảy qua, mỗi map, mảng, khoá, phần tử tính một
	maxPayload = 2 << 20 // byte chữ và byte thô được chép ra
)

// kind là loại của một giá trị, đúng số của đặc tả.
type kind int

const (
	kindPointer   kind = 1
	kindString    kind = 2
	kindDouble    kind = 3
	kindBytes     kind = 4
	kindUint16    kind = 5
	kindUint32    kind = 6
	kindMap       kind = 7
	kindInt32     kind = 8 // từ đây là loại mở rộng
	kindUint64    kind = 9
	kindUint128   kind = 10
	kindArray     kind = 11
	kindContainer kind = 12 // đã bỏ trong đặc tả
	kindEndMarker kind = 13 // đã bỏ trong đặc tả
	kindBool      kind = 14
	kindFloat     kind = 15
)

// decoder giải mã một phần dữ liệu (hay khối metadata) và giữ phần còn lại của ba trần cho một lần gọi. Không dùng
// chung giữa goroutine: mỗi lần gọi công khai tạo một cái mới.
type decoder struct {
	buf        []byte
	values     int  // số giá trị còn được đọc
	slots      int  // số chỗ map và mảng còn được cấp trước
	payload    int  // số byte chữ và byte thô còn được chép
	uniqueKeys bool // map lặp khoá là lỗi (chỉ metadata)
}

// newDecoder tạo bộ giải mã cho buf với đủ trần.
func newDecoder(buf []byte) *decoder {
	return &decoder{buf: buf, values: maxValues, slots: maxValues, payload: maxPayload}
}

// header đọc byte điều khiển ở pos (cùng byte loại mở rộng và byte kích thước) và trả loại, kích thước và vị trí bắt
// đầu phần thân. Với con trỏ, size là vị trí đích trong phần dữ liệu và next là ngay sau con trỏ.
//
// Không kiểm phần thân nằm trong buf; việc đó của take.
func (d *decoder) header(pos int) (k kind, size, next int, err error) {
	ctrl, pos, err := d.take(pos, 1)
	if err != nil {
		return 0, 0, 0, err
	}
	k = kind(ctrl[0] >> 5)
	if k == 0 { // loại mở rộng: byte sau mang loại − 7
		ext, after, err := d.take(pos, 1)
		if err != nil {
			return 0, 0, 0, err
		}
		if ext[0] < 1 || ext[0] > 8 {
			return 0, 0, 0, corrupt("invalid extended type byte %d", ext[0])
		}
		k, pos = kind(7+int(ext[0])), after
	}

	if k == kindPointer {
		// 001SSVVV: SS chọn độ rộng, VVV là các bit cao của giá trị (trừ dạng 4 byte).
		width := int(ctrl[0]>>3&3) + 1
		b, after, err := d.take(pos, width)
		if err != nil {
			return 0, 0, 0, err
		}
		value := int(ctrl[0] & 7)
		if width == 4 {
			value = 0
		}
		for _, c := range b {
			value = value<<8 | int(c)
		}
		switch width {
		case 2:
			value += 2048
		case 3:
			value += 526336
		}
		return kindPointer, value, after, nil
	}

	size = int(ctrl[0] & 0x1f)
	if size >= 29 { // kích thước dài: 1, 2 hay 3 byte thêm, cộng một mốc
		extra := size - 28
		b, after, err := d.take(pos, extra)
		if err != nil {
			return 0, 0, 0, err
		}
		value := 0
		for _, c := range b {
			value = value<<8 | int(c)
		}
		size, pos = []int{29, 285, 65821}[extra-1]+value, after
	}
	return k, size, pos, nil
}

// take trả n byte từ pos và vị trí ngay sau chúng, hoặc lỗi khi đoạn đó ra ngoài buf. Mọi lần đọc byte đi qua đây.
func (d *decoder) take(pos, n int) ([]byte, int, error) {
	if pos < 0 || n < 0 || pos > len(d.buf) || n > len(d.buf)-pos {
		return nil, 0, corrupt("data runs past the end of the section")
	}
	return d.buf[pos : pos+n], pos + n, nil
}

// spend trừ một giá trị khỏi trần.
func (d *decoder) spend() error {
	d.values--
	if d.values < 0 {
		return corrupt("more than %d values in one entry", maxValues)
	}
	return nil
}

// charge trừ n byte khỏi trần chép. Gọi trước khi chép.
func (d *decoder) charge(n int) error {
	d.payload -= n
	if d.payload < 0 {
		return corrupt("more than %d bytes of strings in one entry", maxPayload)
	}
	return nil
}

// follow đi qua một con trỏ: target là vị trí đích trong phần dữ liệu. Trả header ở đích.
//
// Con trỏ tới con trỏ bị đặc tả cấm, và chính lệnh cấm đó chặn vòng lặp: mọi đường đệ quy đều phải đi qua một map hay
// mảng, nơi container kiểm độ sâu (mỗi con trỏ cũng tính một mức). Vì vậy ở đây không kiểm độ sâu lần nữa.
func (d *decoder) follow(target int) (kind, int, int, error) {
	k, size, next, err := d.header(target)
	if err != nil {
		return 0, 0, 0, err
	}
	if k == kindPointer {
		return 0, 0, 0, corrupt("pointer to a pointer")
	}
	return k, size, next, nil
}

// value giải mã giá trị ở pos và trả vị trí ngay sau nó trong dòng đang đọc (với con trỏ là ngay sau con trỏ, không
// phải sau đích). depth là số map, mảng và con trỏ đang bao ngoài.
//
// Kiểu trả ra: map[string]any, []any, string, []byte, bool, float64 (cả float và double), uint64 (uint16, 32, 64),
// int64 (int32), *big.Int (uint128). Chuỗi và byte được chép ra khỏi buf.
func (d *decoder) value(pos, depth int) (any, int, error) {
	k, size, next, err := d.header(pos)
	if err != nil {
		return nil, 0, err
	}
	if k != kindPointer {
		return d.body(k, size, next, depth)
	}
	tk, tsize, tnext, err := d.follow(size)
	if err != nil {
		return nil, 0, err
	}
	v, _, err := d.body(tk, tsize, tnext, depth+1)
	return v, next, err
}

// body giải mã phần thân của một giá trị không phải con trỏ, bắt đầu ở pos. Trả giá trị và vị trí ngay sau thân.
func (d *decoder) body(k kind, size, pos, depth int) (any, int, error) {
	if err := d.spend(); err != nil {
		return nil, 0, err
	}
	switch k {
	case kindString:
		b, next, err := d.copyBytes(pos, size)
		if err != nil {
			return nil, 0, err
		}
		if !utf8.Valid(b) {
			return nil, 0, corrupt("string is not valid UTF-8")
		}
		return string(b), next, nil
	case kindBytes:
		b, next, err := d.copyBytes(pos, size)
		return b, next, err
	case kindDouble:
		b, next, err := d.number(pos, size, 8, true)
		return math.Float64frombits(b), next, err
	case kindFloat:
		b, next, err := d.number(pos, size, 4, true)
		return float64(math.Float32frombits(uint32(b))), next, err //nolint:gosec // đúng 4 byte
	case kindUint16:
		b, next, err := d.number(pos, size, 2, false)
		return b, next, err
	case kindUint32:
		b, next, err := d.number(pos, size, 4, false)
		return b, next, err
	case kindUint64:
		b, next, err := d.number(pos, size, 8, false)
		return b, next, err
	case kindInt32:
		// Ngắn hơn 4 byte thì luôn dương; đủ 4 byte thì bit cao là dấu, đúng như ép uint32 sang int32.
		b, next, err := d.number(pos, size, 4, false)
		return int64(int32(uint32(b))), next, err //nolint:gosec // tối đa 4 byte
	case kindUint128:
		if size > 16 {
			return nil, 0, corrupt("uint128 of %d bytes", size)
		}
		b, next, err := d.take(pos, size)
		if err != nil {
			return nil, 0, err
		}
		return new(big.Int).SetBytes(b), next, nil
	case kindBool:
		if size > 1 {
			return nil, 0, corrupt("boolean of size %d", size)
		}
		return size == 1, pos, nil
	case kindMap:
		return d.mapBody(size, pos, depth)
	case kindArray:
		return d.arrayBody(size, pos, depth)
	case kindPointer, kindContainer, kindEndMarker:
		// Con trỏ đã xử lý ở value và follow; hai loại kia đặc tả đã bỏ.
		return nil, 0, corrupt("unsupported data type %d", k)
	default:
		return nil, 0, corrupt("unknown data type %d", k)
	}
}

// copyBytes chép size byte từ pos, sau khi trừ trần chép.
func (d *decoder) copyBytes(pos, size int) ([]byte, int, error) {
	b, next, err := d.take(pos, size)
	if err != nil {
		return nil, 0, err
	}
	if err := d.charge(size); err != nil {
		return nil, 0, err
	}
	return append([]byte{}, b...), next, nil
}

// number đọc size byte big-endian thành uint64. size không được quá width; exact bắt đúng bằng width (số thực).
func (d *decoder) number(pos, size, width int, exact bool) (uint64, int, error) {
	if size > width || (exact && size != width) {
		return 0, 0, corrupt("number of %d bytes, want %d", size, width)
	}
	b, next, err := d.take(pos, size)
	if err != nil {
		return 0, 0, err
	}
	var full [8]byte
	copy(full[8-size:], b)
	return binary.BigEndian.Uint64(full[:]), next, nil
}

// container kiểm một map hay mảng trước khi cấp bộ nhớ cho nó: độ sâu, số phần tử khai có chứa nổi trong phần còn lại
// không (mỗi phần tử ít nhất minBytes byte), và trừ số đó khỏi ngân sách chỗ cấp trước.
//
// Vì sao cần ngân sách riêng, không chỉ so với d.values: giá trị chỉ bị trừ khi ĐỌC tới, còn bộ nhớ cấp ngay theo lời
// khai. Vài trăm tầng lồng nhau, mỗi tầng khai 60.000 phần tử và phần tử đầu là tầng kế, sẽ cấp vài GB từ một tệp trăm
// KB trước khi d.values kịp cạn. Một bản ghi hợp lệ không bao giờ khai nhiều chỗ hơn số giá trị nó có, nên không bản
// ghi nào bị từ chối nhầm.
func (d *decoder) container(size, pos, depth, minBytes int) error {
	if depth >= maxDepth {
		return corrupt("nesting deeper than %d", maxDepth)
	}
	if size > (len(d.buf)-pos)/minBytes {
		return corrupt("container declares %d entries, more than the data can hold", size)
	}
	if size > d.slots {
		return corrupt("more than %d values in one entry", maxValues)
	}
	d.slots -= size
	return nil
}

// mapBody giải mã size cặp khoá và giá trị bắt đầu từ pos.
func (d *decoder) mapBody(size, pos, depth int) (any, int, error) {
	// Một cặp ít nhất 2 byte: byte điều khiển của khoá rỗng và của giá trị.
	if err := d.container(size, pos, depth, 2); err != nil {
		return nil, 0, err
	}
	m := make(map[string]any, size)
	for range size {
		raw, after, err := d.key(pos)
		if err != nil {
			return nil, 0, err
		}
		if err := d.spend(); err != nil {
			return nil, 0, err
		}
		if err := d.charge(len(raw)); err != nil {
			return nil, 0, err
		}
		if !utf8.Valid(raw) {
			return nil, 0, corrupt("map key is not valid UTF-8")
		}
		v, next, err := d.value(after, depth+1)
		if err != nil {
			return nil, 0, err
		}
		name := string(raw)
		if _, dup := m[name]; !dup {
			m[name] = v // khoá lặp: giữ bản đầu, giống find
		} else if d.uniqueKeys {
			return nil, 0, corrupt("duplicate key in metadata")
		}
		pos = next
	}
	return m, pos, nil
}

// arrayBody giải mã size phần tử bắt đầu từ pos.
func (d *decoder) arrayBody(size, pos, depth int) (any, int, error) {
	if err := d.container(size, pos, depth, 1); err != nil {
		return nil, 0, err
	}
	out := make([]any, size)
	for i := range size {
		v, next, err := d.value(pos, depth+1)
		if err != nil {
			return nil, 0, err
		}
		out[i], pos = v, next
	}
	return out, pos, nil
}

// key đọc một khoá map ở pos: một chuỗi, hoặc con trỏ tới một chuỗi. Trả byte của khoá, trỏ thẳng vào tệp (chưa chép,
// người gọi quyết định), và vị trí ngay sau khoá trong dòng đang đọc. Khoá loại khác là tệp hỏng.
func (d *decoder) key(pos int) ([]byte, int, error) {
	k, size, next, err := d.header(pos)
	if err != nil {
		return nil, 0, err
	}
	after := -1
	if k == kindPointer {
		after = next // chỉ đọc tiếp sau con trỏ, không sau đích
		k, size, next, err = d.header(size)
		if err != nil {
			return nil, 0, err
		}
	}
	if k != kindString {
		return nil, 0, corrupt("map key is not a string")
	}
	b, end, err := d.take(next, size)
	if err != nil {
		return nil, 0, err
	}
	if after < 0 {
		after = end
	}
	return b, after, nil
}

// skip nhảy qua giá trị ở pos mà không theo con trỏ và không chép gì, để đi tới một khoá đứng sau trong map. Trả vị
// trí ngay sau giá trị.
func (d *decoder) skip(pos, depth int) (int, error) {
	k, size, next, err := d.header(pos)
	if err != nil {
		return 0, err
	}
	if err := d.spend(); err != nil {
		return 0, err
	}
	switch k {
	case kindPointer:
		return next, nil
	case kindMap, kindArray:
		items := size
		if k == kindMap {
			items = 2 * size
		}
		if depth >= maxDepth {
			return 0, corrupt("nesting deeper than %d", maxDepth)
		}
		for range items { // size lớn vô lý thì spend hay take dừng vòng lặp
			if next, err = d.skip(next, depth+1); err != nil {
				return 0, err
			}
		}
		return next, nil
	case kindBool:
		if size > 1 {
			return 0, corrupt("boolean of size %d", size)
		}
		return next, nil
	case kindString, kindBytes, kindDouble, kindFloat, kindUint16, kindUint32, kindUint64, kindUint128, kindInt32:
		_, end, err := d.take(next, size)
		return end, err
	case kindContainer, kindEndMarker:
		return 0, corrupt("unsupported data type %d", k)
	default:
		return 0, corrupt("unknown data type %d", k)
	}
}

// find đi từ giá trị ở pos theo path qua các map, không giải mã phần không cần. Trả vị trí của giá trị cuối (có thể là
// con trỏ, value sẽ theo) và độ sâu tới đó. found=false khi thiếu khoá, hay đường đi qua thứ không phải map.
func (d *decoder) find(pos int, path []string) (int, int, bool, error) {
	depth := 0
	for _, want := range path {
		k, size, next, err := d.header(pos)
		if err != nil {
			return 0, 0, false, err
		}
		if k == kindPointer {
			if k, size, next, err = d.follow(size); err != nil {
				return 0, 0, false, err
			}
			depth++
		}
		if err := d.spend(); err != nil {
			return 0, 0, false, err
		}
		if k != kindMap {
			return 0, 0, false, nil
		}
		if depth >= maxDepth {
			return 0, 0, false, corrupt("nesting deeper than %d", maxDepth)
		}
		depth++

		pos = next
		found := false
		for range size {
			raw, after, err := d.key(pos)
			if err != nil {
				return 0, 0, false, err
			}
			if err := d.spend(); err != nil {
				return 0, 0, false, err
			}
			if string(raw) == want { // so sánh không cấp phát
				pos, found = after, true
				break
			}
			if pos, err = d.skip(after, depth); err != nil {
				return 0, 0, false, err
			}
		}
		if !found {
			return 0, 0, false, nil
		}
	}
	return pos, depth, true, nil
}
