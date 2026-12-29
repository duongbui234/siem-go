package mmdb

import (
	"encoding/json"
	"errors"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// openTest mở một tệp trong testdata/maxmind và dừng bài nếu không mở được.
func openTest(t testing.TB, name string) *Reader {
	t.Helper()
	r, err := Open(filepath.Join("testdata", "maxmind", name))
	if err != nil {
		t.Fatalf("Open(%s): %v", name, err)
	}
	return r
}

// viaJSON đưa một giá trị qua JSON để so được kết quả của bộ đọc này với kết quả ghi sẵn: hai bên cùng đi qua một
// phép đổi kiểu số (float64), nên khác nhau về kiểu Go không làm bài đỏ, khác nhau về giá trị thì có.
func viaJSON(t testing.TB, v any) any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal(%v): %v", v, err)
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("json.Unmarshal(%s): %v", raw, err)
	}
	return out
}

// TestMMDB_Known tra 30 địa chỉ trên các tệp thử của MaxMind (ba cỡ bản ghi, IPv4, IPv6, IPv4 viết dạng IPv6, thành
// phố, nhà mạng) và so với kết quả ghi sẵn do một bộ đọc khác (maxminddb của Python) sinh ra. Đây là bài "hai bộ đọc
// độc lập cùng một tệp" nên một chỗ hiểu sai đặc tả của riêng bộ này lộ ra.
func TestMMDB_Known(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "known.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		DB     string `json:"db"`
		IP     string `json:"ip"`
		Record any    `json:"record"` // null: không tìm thấy
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) != 30 {
		t.Fatalf("known.json có %d ca, muốn 30", len(cases))
	}
	readers := map[string]*Reader{}
	for _, c := range cases {
		t.Run(c.DB+"/"+c.IP, func(t *testing.T) {
			r := readers[c.DB]
			if r == nil {
				r = openTest(t, c.DB)
				readers[c.DB] = r
			}
			rec, found, err := r.Lookup(netip.MustParseAddr(c.IP))
			if err != nil {
				t.Fatalf("Lookup(%s): %v", c.IP, err)
			}
			if !found {
				if c.Record != nil {
					t.Fatalf("Lookup(%s): không tìm thấy, muốn %v", c.IP, c.Record)
				}
				return
			}
			got, err := rec.Decode()
			if err != nil {
				t.Fatalf("Decode(%s): %v", c.IP, err)
			}
			if diff := cmp.Diff(c.Record, viaJSON(t, got)); diff != "" {
				t.Errorf("Decode(%s) lệch (-muốn +nhận):\n%s", c.IP, diff)
			}
		})
	}
}

// TestRecord_Layouts đọc hai bản ghi của một nút ở cả ba cỡ từ byte viết tay. Ca 28 bit là chỗ dễ sai nhất (nửa byte
// cao của mỗi con trỏ nằm ở byte giữa) mà tệp thử nhỏ không bao giờ lộ, vì giá trị của chúng chưa vượt 2^24.
func TestRecord_Layouts(t *testing.T) {
	cases := []struct {
		name        string
		recordSize  int
		node        []byte
		left, right uint
	}{
		{name: "24 bit", recordSize: 24, node: []byte{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc}, left: 0x123456, right: 0x789abc},
		{
			name: "28 bit", recordSize: 28,
			node: []byte{0x12, 0x34, 0x56, 0xab, 0x78, 0x9a, 0xbc},
			left: 0xa123456, right: 0xb789abc,
		},
		{
			name: "32 bit", recordSize: 32,
			node: []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef},
			left: 0x01234567, right: 0x89abcdef,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// Hai nút giống nhau: đọc nút thứ hai để lỗi tính vị trí nút cũng lộ.
			r := &Reader{tree: append(make([]byte, len(c.node)), c.node...), meta: Metadata{RecordSize: c.recordSize}}
			if got := r.record(1, 0); got != c.left {
				t.Errorf("record(1, 0) = %#x, muốn %#x", got, c.left)
			}
			if got := r.record(1, 1); got != c.right {
				t.Errorf("record(1, 1) = %#x, muốn %#x", got, c.right)
			}
		})
	}
}

// TestMMDB_AllTypes đọc tệp thử của MaxMind có đủ mọi loại giá trị của đặc tả.
func TestMMDB_AllTypes(t *testing.T) {
	rec, found, err := openTest(t, "MaxMind-DB-test-decoder.mmdb").Lookup(netip.MustParseAddr("1.1.1.0"))
	if err != nil || !found {
		t.Fatalf("Lookup = (found %v, err %v)", found, err)
	}
	got, err := rec.Decode()
	if err != nil {
		t.Fatal(err)
	}
	record, ok := got.(map[string]any)
	if !ok {
		t.Fatalf("Decode trả %T, muốn map", got)
	}
	u128, ok := record["uint128"].(*big.Int)
	if !ok || u128.String() != "1329227995784915872903807060280344576" {
		t.Errorf("uint128 = %v (%T)", record["uint128"], record["uint128"])
	}
	delete(record, "uint128")
	want := map[string]any{
		"array":   []any{uint64(1), uint64(2), uint64(3)},
		"boolean": true,
		"bytes":   []byte{0, 0, 0, 42},
		"double":  42.123456,
		"float":   float64(float32(1.1)),
		"int32":   int64(-268435456),
		"map": map[string]any{"mapX": map[string]any{
			"arrayX": []any{uint64(7), uint64(8), uint64(9)}, "utf8_stringX": "hello",
		}},
		"uint16":      uint64(100),
		"uint32":      uint64(268435456),
		"uint64":      uint64(1152921504606846976),
		"utf8_string": "unicode! ☯ - ♫",
	}
	if diff := cmp.Diff(want, record); diff != "" {
		t.Errorf("bản ghi lệch (-muốn +nhận):\n%s", diff)
	}
}

// TestRecord_Accessors lấy từng trường như ticket 15 sẽ làm, gồm các ca không có khoá, đi qua thứ không phải map, sai
// kiểu và Record rỗng.
func TestRecord_Accessors(t *testing.T) {
	city, found, err := openTest(t, "GeoIP2-City-Test.mmdb").Lookup(netip.MustParseAddr("81.2.69.142"))
	if err != nil || !found {
		t.Fatalf("Lookup city = (found %v, err %v)", found, err)
	}
	asn, found, err := openTest(t, "GeoLite2-ASN-Test.mmdb").Lookup(netip.MustParseAddr("1.128.0.1"))
	if err != nil || !found {
		t.Fatalf("Lookup asn = (found %v, err %v)", found, err)
	}

	stringCases := []struct {
		name    string
		rec     Record
		path    []string
		want    string
		ok      bool
		wantErr bool
	}{
		{name: "nước", rec: city, path: []string{"country", "iso_code"}, want: "GB", ok: true},
		{name: "thành phố", rec: city, path: []string{"city", "names", "en"}, want: "London", ok: true},
		{name: "nhà mạng", rec: asn, path: []string{"autonomous_system_organization"}, want: "Telstra Pty Ltd", ok: true},
		{name: "không có khoá", rec: city, path: []string{"country", "nope"}},
		{name: "khoá cha không có", rec: city, path: []string{"nope", "iso_code"}},
		{name: "đi qua một chuỗi", rec: city, path: []string{"country", "iso_code", "x"}},
		{name: "cuối là map", rec: city, path: []string{"country"}, wantErr: true},
		{name: "cuối là số", rec: city, path: []string{"location", "latitude"}, wantErr: true},
		{name: "record rỗng", rec: Record{}, path: []string{"a"}, wantErr: true},
	}
	for _, c := range stringCases {
		t.Run(c.name, func(t *testing.T) {
			got, ok, err := c.rec.String(c.path...)
			if (err != nil) != c.wantErr || got != c.want || ok != c.ok {
				t.Errorf("String(%v) = (%q, %v, %v), muốn (%q, %v, lỗi=%v)", c.path, got, ok, err, c.want, c.ok, c.wantErr)
			}
		})
	}

	if got, ok, err := city.Float("location", "latitude"); err != nil || !ok || got != 51.5142 {
		t.Errorf("Float(latitude) = (%v, %v, %v), muốn 51.5142", got, ok, err)
	}
	if got, ok, err := asn.Uint("autonomous_system_number"); err != nil || !ok || got != 1221 {
		t.Errorf("Uint(asn) = (%v, %v, %v), muốn 1221", got, ok, err)
	}
	if _, _, err := city.Uint("country", "iso_code"); err == nil {
		t.Error("Uint trên một chuỗi phải lỗi")
	}
	if _, _, err := city.Float("country", "iso_code"); err == nil {
		t.Error("Float trên một chuỗi phải lỗi")
	}
	if _, ok, err := city.Float("location", "nope"); err != nil || ok {
		t.Errorf("Float(khoá không có) = (ok %v, err %v), muốn không có và không lỗi", ok, err)
	}
}

// TestLookup_Addresses kiểm ba nhánh của địa chỉ mà tệp thử không tự lộ: địa chỉ không hợp lệ, IPv6 thật trong tệp
// chỉ có IPv4, và cùng một địa chỉ viết dạng IPv4 hay dạng ::ffff: cho cùng bản ghi.
func TestLookup_Addresses(t *testing.T) {
	v4 := openTest(t, "MaxMind-DB-test-ipv4-24.mmdb")
	if _, _, err := v4.Lookup(netip.Addr{}); err == nil {
		t.Error("Lookup(địa chỉ rỗng) phải lỗi")
	}
	if _, found, err := v4.Lookup(netip.MustParseAddr("2001:db8::1")); err != nil || found {
		t.Errorf("IPv6 trong tệp IPv4 = (found %v, err %v), muốn không tìm thấy", found, err)
	}
	plain, found, err := v4.Lookup(netip.MustParseAddr("1.1.1.1"))
	if err != nil || !found {
		t.Fatalf("Lookup = (found %v, err %v)", found, err)
	}
	mapped, found, err := v4.Lookup(netip.MustParseAddr("::ffff:1.1.1.1"))
	if err != nil || !found {
		t.Fatalf("Lookup(mapped) = (found %v, err %v)", found, err)
	}
	if plain.Offset() != mapped.Offset() {
		t.Errorf("vị trí khác nhau: %d và %d", plain.Offset(), mapped.Offset())
	}
	// Lookup nằm trên đường của từng sự kiện: nó không được cấp phát.
	ip := netip.MustParseAddr("1.1.1.1")
	if n := testing.AllocsPerRun(100, func() { _, _, _ = v4.Lookup(ip) }); n != 0 {
		t.Errorf("Lookup cấp phát %v lần", n)
	}
}

// TestDecoder_PointerSizes giải bốn độ rộng của con trỏ theo đúng công thức của đặc tả, gồm phần cộng thêm của cỡ 2 và 3.
func TestDecoder_PointerSizes(t *testing.T) {
	cases := []struct {
		name  string
		input []byte
		want  int
		next  int
	}{
		{name: "11 bit", input: []byte{0x20 | 0x05, 0x34}, want: 0x534, next: 2},
		{name: "19 bit", input: []byte{0x28 | 0x05, 0x34, 0x56}, want: 0x53456 + 2048, next: 3},
		{name: "27 bit", input: []byte{0x30 | 0x05, 0x34, 0x56, 0x78}, want: 0x5345678 + 526336, next: 4},
		{name: "32 bit", input: []byte{0x38 | 0x07, 0x01, 0x23, 0x45, 0x67}, want: 0x01234567, next: 5},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := newDecoder(c.input)
			k, got, next, err := d.header(0)
			if err != nil {
				t.Fatal(err)
			}
			if k != kindPointer || got != c.want || next != c.next {
				t.Errorf("header = (%v, %d, %d), muốn (con trỏ, %d, %d)", k, got, next, c.want, c.next)
			}
		})
	}
}

// TestDecoder_Sizes giải ba dạng kích thước dài (29, 30, 31) ở đúng biên của từng dạng.
func TestDecoder_Sizes(t *testing.T) {
	for _, size := range []int{0, 28, 29, 284, 285, 65820, 65821, 70000} {
		buf := append(encCtrl(4, size), make([]byte, size)...)
		v, next, err := newDecoder(buf).value(0, 0)
		if err != nil {
			t.Fatalf("kích thước %d: %v", size, err)
		}
		b, ok := v.([]byte)
		if !ok || len(b) != size || next != len(buf) {
			t.Errorf("kích thước %d: nhận %d byte, next %d/%d", size, len(b), next, len(buf))
		}
	}
}

// nested dựng n mảng lồng nhau, mỗi mảng một phần tử, trong cùng là một số.
func nested(n int) []byte {
	out := encUint(5, 7)
	for range n {
		out = encArray(out)
	}
	return out
}

// pointerChain dựng n mảng nối nhau bằng con trỏ: mảng i chứa con trỏ tới mảng i+1. Mỗi mắt xích tính hai mức sâu
// (một mảng, một con trỏ). Trả dữ liệu và vị trí của mắt xích đầu.
func pointerChain(n int) ([]byte, int) {
	out := encUint(5, 7)
	prev := 0
	for range n {
		start := len(out)
		out = append(out, encArray(encPointer(prev))...)
		prev = start
	}
	return out, prev
}

// decodeAt giải mã cả bản ghi của địa chỉ 0.0.0.1 trên tệp một nút dựng từ data.
func decodeAt(t testing.TB, data []byte, offset int) (any, error) {
	t.Helper()
	r, err := New(buildOne(t, data, offset))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	rec, found, err := r.Lookup(netip.MustParseAddr("0.0.0.1"))
	if err != nil || !found {
		t.Fatalf("Lookup = (found %v, err %v)", found, err)
	}
	return rec.Decode()
}

// TestMMDB_PointerDepth: con trỏ lồng nhau dừng ở trần độ sâu thay vì đệ quy mãi. Đúng 512 mức thì đọc được, 513 thì
// lỗi; vòng con trỏ và con trỏ tới con trỏ là lỗi ngay.
func TestMMDB_PointerDepth(t *testing.T) {
	cases := []struct {
		name    string
		build   func() ([]byte, int)
		wantErr bool
	}{
		{name: "512 mảng", build: func() ([]byte, int) { return nested(512), 0 }},
		{name: "513 mảng", build: func() ([]byte, int) { return nested(513), 0 }, wantErr: true},
		{name: "256 mắt xích con trỏ (512 mức)", build: func() ([]byte, int) { return pointerChain(256) }},
		{name: "257 mắt xích con trỏ (514 mức)", build: func() ([]byte, int) { return pointerChain(257) }, wantErr: true},
		{
			name: "mảng trỏ về chính nó",
			// Mảng ở vị trí 0 chứa con trỏ về vị trí 0.
			build:   func() ([]byte, int) { return encArray(encPointer(0)), 0 },
			wantErr: true,
		},
		{
			name: "map trỏ vòng qua giá trị",
			build: func() ([]byte, int) {
				return encMap(encString("a"), encPointer(0)), 0
			},
			wantErr: true,
		},
		{
			name: "con trỏ tới con trỏ",
			build: func() ([]byte, int) {
				target := encUint(5, 1)                                // vị trí 0
				middle := encPointer(0)                                // vị trí len(target)
				data := append(append([]byte{}, target...), middle...) // bản ghi trỏ tới con trỏ tới con trỏ
				start := len(data)
				return append(data, encPointer(len(target))...), start
			},
			wantErr: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			data, offset := c.build()
			_, err := decodeAt(t, data, offset)
			if (err != nil) != c.wantErr {
				t.Errorf("Decode: err = %v, muốn lỗi=%v", err, c.wantErr)
			}
			if c.wantErr && !errors.Is(err, ErrCorrupt) {
				t.Errorf("err = %v, muốn ErrCorrupt", err)
			}
		})
	}
}

// TestMMDB_Limits kiểm trần số giá trị (65.536) và số byte chữ được chép (2 MiB), mỗi trần ở đúng biên.
func TestMMDB_Limits(t *testing.T) {
	// Một mảng n−1 số tính n giá trị (cả mảng).
	values := func(total int) []byte {
		items := make([][]byte, total-1)
		for i := range items {
			items[i] = encUint(5, 1)
		}
		return encArray(items...)
	}
	// Một mảng 32 con trỏ tới cùng một chuỗi 64 KiB đúng bằng 2 MiB; thêm một byte nữa thì vượt.
	payload := func(extra int) ([]byte, int) {
		shared := encString(strings.Repeat("a", 1<<16))
		items := make([][]byte, 32)
		for i := range items {
			items[i] = encPointer(0)
		}
		if extra > 0 {
			items = append(items, encString(strings.Repeat("b", extra)))
		}
		return append(shared, encArray(items...)...), len(shared)
	}

	cases := []struct {
		name    string
		data    []byte
		offset  int
		wantErr bool
	}{
		{name: "đúng 65.536 giá trị", data: values(1 << 16)},
		{name: "65.537 giá trị", data: values(1<<16 + 1), wantErr: true},
	}
	for _, extra := range []int{0, 1} {
		data, offset := payload(extra)
		cases = append(cases, struct {
			name    string
			data    []byte
			offset  int
			wantErr bool
		}{name: "byte chữ 2 MiB thêm " + strconv.Itoa(extra), data: data, offset: offset, wantErr: extra > 0})
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := decodeAt(t, c.data, c.offset)
			if (err != nil) != c.wantErr {
				t.Errorf("Decode: err = %v, muốn lỗi=%v", err, c.wantErr)
			}
		})
	}
}

// TestMMDB_DeclaredSizes: map và mảng khai số phần tử lớn hơn dữ liệu còn lại bị từ chối trước khi cấp bộ nhớ.
func TestMMDB_DeclaredSizes(t *testing.T) {
	cases := map[string][]byte{
		"mảng khai 60.000, có 0":     encCtrl(11, 60000),
		"map khai 60.000, có 0":      encCtrl(7, 60000),
		"chuỗi dài hơn phần còn lại": append(encCtrl(2, 100), 'a'),
		"double 7 byte":              append(encCtrl(3, 7), make([]byte, 7)...),
		"uint16 3 byte":              append(encCtrl(5, 3), 1, 2, 3),
		"bool kích thước 2":          encCtrl(14, 2),
		"loại mở rộng 0":             {0x00, 0x00},
		"loại mở rộng 16":            {0x00, 0x09},
		"loại container":             encCtrl(12, 0),
		"loại end marker":            encCtrl(13, 0),
		"khoá không phải chuỗi":      encMap(encUint(5, 1), encString("x")),
		"chuỗi không phải UTF-8":     encString("\xff\xfe"),
		"rỗng":                       {},
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := newDecoder(data).value(0, 0); !errors.Is(err, ErrCorrupt) {
				t.Errorf("err = %v, muốn ErrCorrupt", err)
			}
		})
	}
}

// TestMMDB_Preallocation_T09: mỗi tầng khai số phần tử lớn nhưng vẫn lọt phép kiểm "còn đủ byte", và phần tử đầu
// của nó lại là tầng kế. Cấp bộ nhớ theo lời khai của từng tầng thì 400 tầng × 60.000 chỗ là hàng trăm MB tới vài GB
// cho một tệp chừng 100 KB, trước khi trần số giá trị kịp chạm. Đo tổng byte cấp phát để bắt đúng điều đó.
func TestMMDB_Preallocation_T09(t *testing.T) {
	const levels, declared = 400, 60000
	// build nối levels tầng, mỗi tầng là open (đầu của một container khai declared phần tử, cùng khoá nếu là map), rồi
	// đệm đủ byte để lời khai của mọi tầng đều "chứa nổi".
	build := func(open []byte, padding int) []byte {
		var out []byte
		for range levels {
			out = append(out, open...)
		}
		return append(out, make([]byte, padding)...)
	}
	cases := map[string][]byte{
		"mảng": build(encCtrl(11, declared), declared),
		"map":  build(append(encCtrl(7, declared), encString("a")...), 2*declared),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, _, err := newDecoder(data).value(0, 0)
			runtime.ReadMemStats(&after)
			if !errors.Is(err, ErrCorrupt) {
				t.Errorf("err = %v, muốn ErrCorrupt", err)
			}
			if got := after.TotalAlloc - before.TotalAlloc; got > 16<<20 {
				t.Errorf("tệp %d byte làm cấp %d MiB, muốn dưới 16 MiB", len(data), got>>20)
			}
		})
	}
}

// TestMMDB_Truncated: metadata nằm cuối tệp nên cắt ở bất kỳ đâu thì mở lỗi. Ticket 16 dựa vào điều này để giữ tệp cũ.
func TestMMDB_Truncated(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "maxmind", "GeoLite2-ASN-Test.mmdb"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(data); err != nil {
		t.Fatalf("tệp nguyên phải mở được: %v", err)
	}
	for n := range len(data) {
		if _, err := New(data[:n:n]); err == nil {
			t.Fatalf("cắt còn %d/%d byte mà vẫn mở được", n, len(data))
		}
	}
}

// TestOpen_Limits: đường dẫn sai, không phải tệp thường, tệp quá trần. Tệp quá trần là tệp thưa nên không tốn đĩa.
func TestOpen_Limits(t *testing.T) {
	dir := t.TempDir()
	huge := filepath.Join(dir, "huge.mmdb")
	f, err := os.Create(huge) //nolint:gosec // đường dẫn trong thư mục tạm của bài
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(f.Truncate(maxFileBytes+1), f.Close()); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"không có tệp": filepath.Join(dir, "nope.mmdb"),
		"là thư mục":   dir,
		"quá 512 MiB":  huge,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Open(path); err == nil {
				t.Errorf("Open(%s) phải lỗi", path)
			}
		})
	}
}

// TestReader_Concurrent: một Reader dùng chung giữa nhiều goroutine, mỗi goroutine vẫn đọc đúng; chạy với -race.
func TestReader_Concurrent(t *testing.T) {
	r := openTest(t, "GeoIP2-City-Test.mmdb")
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 200 {
				rec, found, err := r.Lookup(netip.MustParseAddr("81.2.69.142"))
				if err != nil || !found {
					t.Errorf("Lookup = (found %v, err %v)", found, err)
					return
				}
				if got, _, err := rec.String("city", "names", "en"); err != nil || got != "London" {
					t.Errorf("String = (%q, %v)", got, err)
					return
				}
			}
		})
	}
	wg.Wait()
}

// BenchmarkLookup đo một lần tra cộng sáu trường mà ticket 15 sẽ lấy. Mặc định dùng tệp thử nhỏ; đặt
// SIEM_BENCH_MMDB=<đường dẫn tệp DB-IP City> để đo trên tệp thật.
func BenchmarkLookup(b *testing.B) {
	path := os.Getenv("SIEM_BENCH_MMDB")
	ip := netip.MustParseAddr("81.2.69.142")
	if path == "" {
		path = filepath.Join("testdata", "maxmind", "GeoIP2-City-Test.mmdb")
	} else {
		ip = netip.MustParseAddr("113.160.0.1")
	}
	r, err := Open(path)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		rec, found, err := r.Lookup(ip)
		if err != nil || !found {
			b.Fatalf("Lookup = (found %v, err %v)", found, err)
		}
		if _, _, err := rec.String("country", "iso_code"); err != nil {
			b.Fatal(err)
		}
		if _, _, err := rec.String("city", "names", "en"); err != nil {
			b.Fatal(err)
		}
		if _, _, err := rec.Float("location", "latitude"); err != nil {
			b.Fatal(err)
		}
		if _, _, err := rec.Float("location", "longitude"); err != nil {
			b.Fatal(err)
		}
	}
}
