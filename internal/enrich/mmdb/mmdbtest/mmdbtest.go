// Package mmdbtest dựng tệp MMDB nhỏ cho bài thử của những gói dùng enrich/mmdb: cần một tệp có đúng bản ghi mình muốn,
// kể cả giá trị xấu, mà tệp thử của MaxMind không có. Viết theo đặc tả
// https://maxmind.github.io/MaxMind-DB/ và không dùng lại bộ ghi trong test của gói mmdb: hai bộ độc lập để một chỗ
// hiểu sai đặc tả không tự khớp với chính nó.
//
// Chỉ test dùng gói này. Đầu vào sai (dải lồng nhau, kiểu lạ) là lỗi của bài thử nên panic.
package mmdbtest

import (
	"encoding/binary"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// File là tệp cần dựng: cây IPv6, bản ghi 24 bit; dải IPv4 nằm ở ::/96 như tệp thật.
type File struct {
	Type     string    // database_type, ví dụ "DBIP-City-Lite"
	Built    time.Time // build_epoch
	Networks []Network // không được lồng nhau
}

// Network là một dải và bản ghi của nó. Giá trị trong bản ghi: map[string]any, []any, string, bool, uint16, uint32,
// uint64 hay float64.
type Network struct {
	Prefix string
	Record map[string]any
}

// Build trả byte của tệp.
func Build(f File) []byte {
	root := &node{data: -1}
	var data []byte
	seen := map[string]int{} // bản ghi giống nhau trỏ chung một chỗ, như tệp thật
	for _, n := range f.Networks {
		record := encode(n.Record)
		at, ok := seen[string(record)]
		if !ok {
			at = len(data)
			data = append(data, record...)
			seen[string(record)] = at
		}
		insert(root, netip.MustParsePrefix(n.Prefix), at)
	}

	// Đánh số các nút trong theo chiều rộng, gốc là 0.
	order := []*node{root}
	for i := 0; i < len(order); i++ {
		for _, c := range order[i].child {
			if c != nil && c.data < 0 {
				c.id = len(order)
				order = append(order, c)
			}
		}
	}
	count := len(order)
	tree := make([]byte, 0, count*6)
	for _, n := range order {
		for _, c := range n.child {
			v := count // "không có"
			switch {
			case c == nil:
			case c.data >= 0:
				v = count + 16 + c.data
			default:
				v = c.id
			}
			if v >= 1<<24 {
				panic("mmdbtest: file too large for 24 bit records")
			}
			tree = append(tree, byte(v>>16), byte(v>>8), byte(v)) //nolint:gosec // cắt byte có chủ ý
		}
	}

	tree = append(tree, make([]byte, 16)...) // 16 byte 0 ngăn cây với phần dữ liệu
	tree = append(tree, data...)
	tree = append(tree, "\xab\xcd\xefMaxMind.com"...)
	return append(tree, encode(map[string]any{
		"binary_format_major_version": uint16(2),
		"binary_format_minor_version": uint16(0),
		"build_epoch":                 uint64(f.Built.Unix()), //nolint:gosec // giờ dựng của bài thử luôn dương
		"database_type":               f.Type,
		"ip_version":                  uint16(6),
		"node_count":                  uint32(count), //nolint:gosec // đã chặn trên 2^24
		"record_size":                 uint16(24),
	})...)
}

// Write dựng tệp rồi ghi vào dir/name, bằng tệp tạm và đổi tên như trình tải thật, và trả đường dẫn.
func Write(t testing.TB, dir, name string, f File) string {
	t.Helper()
	path := filepath.Join(dir, name)
	WriteBytes(t, path, Build(f))
	return path
}

// WriteBytes thay nội dung path bằng data một cách nguyên tử.
func WriteBytes(t testing.TB, path string, data []byte) {
	t.Helper()
	tmp, err := os.CreateTemp(filepath.Dir(path), "mmdbtest-*.tmp")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tmp.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		t.Fatal(err)
	}
}

// node là một nút của cây đang dựng; data ≥ 0 nghĩa là lá trỏ tới vị trí đó trong phần dữ liệu.
type node struct {
	child [2]*node
	data  int
	id    int
}

// insert đặt lá data ở dải p. Dải IPv4 được viết trong ::/96.
func insert(root *node, p netip.Prefix, data int) {
	raw, bits := p.Addr().AsSlice(), p.Bits()
	if p.Addr().Is4() {
		raw, bits = append(make([]byte, 12), raw...), bits+96
	}
	n := root
	for i := range bits {
		bit := raw[i/8] >> (7 - i%8) & 1
		if n.child[bit] == nil {
			n.child[bit] = &node{data: -1}
		}
		n = n.child[bit]
		if n.data >= 0 {
			panic(fmt.Sprintf("mmdbtest: %s is inside another network", p))
		}
	}
	if n.child != [2]*node{} {
		panic(fmt.Sprintf("mmdbtest: %s contains another network", p))
	}
	n.data = data
}

// encode ghi một giá trị theo phần dữ liệu của đặc tả.
func encode(v any) []byte {
	switch v := v.(type) {
	case string:
		return append(control(2, len(v)), v...)
	case float64:
		return binary.BigEndian.AppendUint64(control(3, 8), math.Float64bits(v))
	case uint16:
		return unsigned(5, uint64(v))
	case uint32:
		return unsigned(6, uint64(v))
	case uint64:
		return unsigned(9, v)
	case bool:
		size := 0
		if v {
			size = 1
		}
		return control(14, size)
	case []any:
		out := control(11, len(v))
		for _, item := range v {
			out = append(out, encode(item)...)
		}
		return out
	case map[string]any:
		out := control(7, len(v))
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys) // cùng đầu vào thì cùng byte
		for _, k := range keys {
			out = append(append(out, encode(k)...), encode(v[k])...)
		}
		return out
	default:
		panic(fmt.Sprintf("mmdbtest: unsupported type %T", v))
	}
}

// unsigned ghi số không dấu loại kind, bỏ các byte 0 đứng đầu như bộ ghi thật.
func unsigned(kind int, v uint64) []byte {
	raw := binary.BigEndian.AppendUint64(nil, v)
	for len(raw) > 0 && raw[0] == 0 {
		raw = raw[1:]
	}
	return append(control(kind, len(raw)), raw...)
}

// control ghi byte điều khiển: loại (8 trở lên là loại mở rộng, ghi ở byte kế) và kích thước.
func control(kind, size int) []byte {
	out := []byte{byte(kind << 5)} //nolint:gosec // kind từ 1 tới 7
	if kind >= 8 {
		out = []byte{0, byte(kind - 7)} //nolint:gosec // kind tối đa 15
	}
	switch {
	case size < 29:
		out[0] |= byte(size) //nolint:gosec // nhỏ hơn 29
	case size < 285:
		out[0] |= 29
		out = append(out, byte(size-29)) //nolint:gosec // nhỏ hơn 256
	case size < 65821:
		out[0] |= 30
		out = append(out, byte((size-285)>>8), byte(size-285)) //nolint:gosec // cắt byte có chủ ý
	default:
		panic("mmdbtest: value too large")
	}
	return out
}
