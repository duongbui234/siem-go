//nolint:gosec // bộ ghi của test: mọi phép ép kiểu là cắt byte có chủ ý, đầu vào đều nhỏ và do bài test đặt
package mmdb

import (
	"encoding/binary"
	"math"
	"net/netip"
	"testing"
)

// Tệp này là một bộ ghi MMDB tí hon chỉ dùng trong test. Tệp thử của MaxMind phủ các ca thường; bộ ghi dựng những ca
// mà không tệp nào có sẵn: độ sâu và số giá trị đúng bằng trần, con trỏ vòng, con trỏ tới con trỏ, loại lạ. Nó cố ý
// viết bằng tay theo đặc tả thay vì dùng lại hằng số của bộ đọc, để một lỗi hiểu sai đặc tả không tự khớp với chính nó.

// encCtrl ghi byte điều khiển (và byte loại mở rộng, byte kích thước) của một giá trị loại kind, kích thước size.
// kind từ 8 trở lên là loại mở rộng: byte đầu mang loại 0, byte sau mang kind − 7.
func encCtrl(kind, size int) []byte {
	var lead, ext []byte
	first := byte(kind << 5)
	if kind >= 8 {
		first = 0
		ext = []byte{byte(kind - 7)}
	}
	var sizeBytes []byte
	switch {
	case size < 29:
		first |= byte(size)
	case size < 285:
		first |= 29
		sizeBytes = []byte{byte(size - 29)}
	case size < 65821:
		first |= 30
		sizeBytes = []byte{byte((size - 285) >> 8), byte(size - 285)}
	default:
		first |= 31
		v := size - 65821
		sizeBytes = []byte{byte(v >> 16), byte(v >> 8), byte(v)}
	}
	lead = append(lead, first)
	lead = append(lead, ext...)
	return append(lead, sizeBytes...)
}

// encString ghi một chuỗi UTF-8 (loại 2). Nhận cả byte không phải UTF-8 để dựng ca hỏng.
func encString(s string) []byte { return append(encCtrl(2, len(s)), s...) }

// encUint ghi số không dấu với loại kind (5: uint16, 6: uint32, 9: uint64), bỏ các byte 0 đứng đầu như bộ ghi thật.
func encUint(kind int, v uint64) []byte {
	var raw [8]byte
	binary.BigEndian.PutUint64(raw[:], v)
	skip := 0
	for skip < 8 && raw[skip] == 0 {
		skip++
	}
	return append(encCtrl(kind, 8-skip), raw[skip:]...)
}

// encDouble ghi một số thực 64 bit (loại 3).
func encDouble(f float64) []byte {
	return binary.BigEndian.AppendUint64(encCtrl(3, 8), math.Float64bits(f))
}

// encPointer ghi con trỏ dạng 4 byte (SS = 3) tới vị trí offset trong phần dữ liệu. Các dạng ngắn hơn được thử
// riêng ở TestDecoder_PointerSizes.
func encPointer(offset int) []byte {
	return binary.BigEndian.AppendUint32([]byte{0x20 | 0x18}, uint32(offset))
}

// encMap ghi một map có các cặp đã mã hoá sẵn, xen kẽ khoá và giá trị.
func encMap(keysAndValues ...[]byte) []byte {
	out := encCtrl(7, len(keysAndValues)/2)
	for _, part := range keysAndValues {
		out = append(out, part...)
	}
	return out
}

// encArray ghi một mảng có các phần tử đã mã hoá sẵn.
func encArray(items ...[]byte) []byte {
	out := encCtrl(11, len(items))
	for _, item := range items {
		out = append(out, item...)
	}
	return out
}

// encMetadata ghi khối metadata đủ các khoá mà bộ đọc đòi.
func encMetadata(recordSize, ipVersion, nodeCount int) []byte {
	return encMap(
		encString("binary_format_major_version"), encUint(5, 2),
		encString("binary_format_minor_version"), encUint(5, 0),
		encString("build_epoch"), encUint(9, 1_796_000_000),
		encString("database_type"), encString("siem-go-test"),
		encString("ip_version"), encUint(5, uint64(ipVersion)),
		encString("node_count"), encUint(6, uint64(nodeCount)),
		encString("record_size"), encUint(5, uint64(recordSize)),
	)
}

// assembleFile ghép cây, 16 byte phân cách, phần dữ liệu, dấu và metadata thành một tệp.
func assembleFile(tree, data, metadata []byte) []byte {
	out := append([]byte{}, tree...)
	out = append(out, make([]byte, 16)...)
	out = append(out, data...)
	out = append(out, "\xab\xcd\xefMaxMind.com"...)
	return append(out, metadata...)
}

// trieNode là một nút của cây đang dựng. leaf ≥ 0 nghĩa là đây là lá trỏ tới vị trí leaf trong phần dữ liệu.
type trieNode struct {
	child [2]*trieNode
	leaf  int
}

// buildDB dựng cả tệp: cây cho các mạng trong nets (giá trị là vị trí trong data), phần dữ liệu data và metadata.
// Mạng IPv4 trong tệp ip_version 6 nằm ở ::/96 như bộ ghi của MaxMind. Các mạng không được lồng nhau: bài test không cần.
func buildDB(t testing.TB, recordSize, ipVersion int, data []byte, nets map[string]int) []byte {
	t.Helper()
	root := &trieNode{leaf: -1}
	for cidr, offset := range nets {
		prefix := netip.MustParsePrefix(cidr)
		addr := prefix.Addr()
		bits := prefix.Bits()
		raw := addr.AsSlice()
		if addr.Is4() && ipVersion == 6 {
			raw = append(make([]byte, 12), raw...)
			bits += 96
		}
		node := root
		for i := range bits {
			bit := raw[i/8] >> (7 - i%8) & 1
			if node.child[bit] == nil {
				node.child[bit] = &trieNode{leaf: -1}
			}
			node = node.child[bit]
		}
		node.leaf = offset
	}

	// Đánh số nút theo chiều rộng: gốc là 0. Lá không thành nút, nó thành giá trị của bản ghi cha.
	queue := []*trieNode{root}
	for i := 0; i < len(queue); i++ {
		for _, child := range queue[i].child {
			if child != nil && child.leaf < 0 {
				queue = append(queue, child)
			}
		}
	}
	index := map[*trieNode]int{}
	for i, node := range queue {
		index[node] = i
	}
	nodeCount := len(queue)

	var tree []byte
	for _, node := range queue {
		var records [2]uint32
		for bit, child := range node.child {
			switch {
			case child == nil:
				records[bit] = uint32(nodeCount)
			case child.leaf >= 0:
				records[bit] = uint32(nodeCount + 16 + child.leaf)
			default:
				records[bit] = uint32(index[child])
			}
		}
		tree = appendNode(tree, recordSize, records[0], records[1])
	}
	return assembleFile(tree, data, encMetadata(recordSize, ipVersion, nodeCount))
}

// appendNode ghi một nút theo bố cục của đặc tả cho record_size 24, 28 hay 32.
func appendNode(tree []byte, recordSize int, left, right uint32) []byte {
	switch recordSize {
	case 24:
		return append(tree, byte(left>>16), byte(left>>8), byte(left), byte(right>>16), byte(right>>8), byte(right))
	case 28:
		// Nửa byte giữa: 4 bit cao của bản ghi trái ở nửa trên, của bản ghi phải ở nửa dưới.
		return append(tree, byte(left>>16), byte(left>>8), byte(left), byte(left>>24)<<4|byte(right>>24)&0x0f,
			byte(right>>16), byte(right>>8), byte(right))
	default:
		tree = binary.BigEndian.AppendUint32(tree, left)
		return binary.BigEndian.AppendUint32(tree, right)
	}
}

// buildOne dựng tệp IPv4 nhỏ nhất: một nút, mọi địa chỉ 0.0.0.0/1 trỏ tới vị trí offset của data.
func buildOne(t testing.TB, data []byte, offset int) []byte {
	t.Helper()
	return buildDB(t, 24, 4, data, map[string]int{"0.0.0.0/1": offset})
}
