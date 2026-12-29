package mmdb

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// FuzzMMDB_T09: tệp bất kỳ không được làm panic, không lặp vô hạn (T-09). Đi cả đường của người gọi thật: mở, tra vài
// địa chỉ (IPv4, IPv6, IPv4 viết dạng IPv6), giải mã cả bản ghi và lấy từng trường. Mầm là các tệp nhỏ thật và hỏng,
// cộng vài tệp dựng bằng bộ ghi, để bộ fuzz bắt đầu từ những hình gần đúng thay vì byte ngẫu nhiên.
func FuzzMMDB_T09(f *testing.F) {
	for _, dir := range []string{"maxmind", filepath.Join("maxmind", "bad-data")} {
		names, err := filepath.Glob(filepath.Join("testdata", dir, "*.mmdb"))
		if err != nil {
			f.Fatal(err)
		}
		for _, name := range names {
			raw, err := os.ReadFile(name) //nolint:gosec // tệp trong testdata của gói
			if err != nil {
				f.Fatal(err)
			}
			if len(raw) <= 32<<10 { // mầm lớn làm mỗi lượt fuzz chậm mà không thêm nhánh mới
				f.Add(raw)
			}
		}
	}
	city := encMap(
		encString("country"), encMap(encString("iso_code"), encString("VN")),
		encString("location"), encMap(encString("latitude"), encDouble(21.0278), encString("longitude"), encDouble(105.834)),
		encString("autonomous_system_number"), encUint(6, 45899),
	)
	for _, size := range []int{24, 28, 32} {
		f.Add(buildDB(f, size, 6, city, map[string]int{"0.0.0.0/1": 0, "2001:db8::/32": 0}))
	}
	f.Add(buildOne(f, encArray(encPointer(0)), 0))
	f.Add(buildOne(f, nested(600), 0))

	ips := []netip.Addr{
		netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("81.2.69.142"), netip.MustParseAddr("255.255.255.255"),
		netip.MustParseAddr("::ffff:1.2.3.4"), netip.MustParseAddr("2001:db8::1"),
	}
	f.Fuzz(func(_ *testing.T, data []byte) {
		r, err := New(data)
		if err != nil {
			return
		}
		for _, ip := range ips {
			rec, found, err := r.Lookup(ip)
			if err != nil || !found {
				continue
			}
			_, _ = rec.Decode()
			_, _, _ = rec.String("country", "iso_code")
			_, _, _ = rec.String("city", "names", "en")
			_, _, _ = rec.Float("location", "latitude")
			_, _, _ = rec.Uint("autonomous_system_number")
		}
	})
}
