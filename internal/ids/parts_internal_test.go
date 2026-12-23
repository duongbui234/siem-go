package ids

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// decodeParts tách b thành các phần theo đúng cách appendPart ghép; ok = false khi b không phải
// chuỗi ghép hợp lệ. Chỉ test dùng: đọc ngược được đúng dãy đã ghép nghĩa là không dãy nào khác ra
// cùng chuỗi byte.
func decodeParts(b []byte) (parts [][]byte, ok bool) {
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, false
		}
		n := binary.BigEndian.Uint32(b)
		if b = b[4:]; uint64(n) > uint64(len(b)) {
			return nil, false
		}
		parts, b = append(parts, b[:n]), b[n:]
	}
	return parts, true
}

// FuzzParts_Unambiguous_T27: hai dãy phần khác nhau không bao giờ ra cùng chuỗi byte, dù giá trị
// trong phần có giả dạng dấu phân cách hay độ dài. Mẫu gốc là các cặp dễ nhầm nhất.
func FuzzParts_Unambiguous_T27(f *testing.F) {
	f.Add([]byte("a|b"), []byte("c"), []byte("a"), []byte("b|c"))
	f.Add([]byte("ab"), []byte(""), []byte("a"), []byte("b"))
	f.Add([]byte(""), []byte(""), []byte(""), []byte(""))
	f.Add([]byte("a\x00\x00\x00\x01b"), []byte(""), []byte("a"), []byte("b"))
	f.Fuzz(func(t *testing.T, a, b, c, d []byte) {
		ab := appendPart(appendPart(nil, a), b)
		cd := appendPart(appendPart(nil, c), d)
		if same := bytes.Equal(a, c) && bytes.Equal(b, d); bytes.Equal(ab, cd) != same {
			t.Fatalf("(%q, %q) và (%q, %q): byte bằng nhau là %v, muốn %v", a, b, c, d, !same, same)
		}
		if bytes.Equal(ab, appendPart(nil, c)) {
			t.Fatalf("hai phần (%q, %q) và một phần %q ra cùng byte", a, b, c)
		}
		parts, ok := decodeParts(ab)
		if !ok || len(parts) != 2 || !bytes.Equal(parts[0], a) || !bytes.Equal(parts[1], b) {
			t.Fatalf("đọc ngược (%q, %q) ra %q, ok=%v", a, b, parts, ok)
		}
	})
}
