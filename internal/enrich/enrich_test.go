package enrich

import (
	"log/slog"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/enrich/mmdb"
	"github.com/duongbui234/siem-go/internal/enrich/mmdb/mmdbtest"
)

// Hai tệp thử của MaxMind đi kèm gói mmdb: dải nhỏ, giá trị cố định, nên bài thử khẳng định được đúng từng giá trị.
const (
	cityFile = "mmdb/testdata/maxmind/GeoIP2-City-Test.mmdb"
	asnFile  = "mmdb/testdata/maxmind/GeoLite2-ASN-Test.mmdb"
)

// built là giờ dựng của những tệp bài thử tự viết.
var built = time.Date(2026, 12, 1, 2, 42, 0, 0, time.UTC)

// newMetrics trả số đo đăng ký vào một registry riêng, để mỗi bài thử đếm từ 0, cùng registry để đọc lại.
func newMetrics(t testing.TB) (*Metrics, *prometheus.Registry) {
	t.Helper()
	reg := prometheus.NewRegistry()
	m, err := NewMetrics(reg)
	if err != nil {
		t.Fatal(err)
	}
	return m, reg
}

// metricValue đọc số đo name của loại db trong reg, bộ đếm hay đồng hồ. Đọc qua Gather, là đúng thứ /metrics trả.
func metricValue(t testing.TB, reg *prometheus.Registry, name, db string) float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		for _, m := range f.GetMetric() {
			if f.GetName() == name && m.GetLabel()[0].GetValue() == db {
				return m.GetCounter().GetValue() + m.GetGauge().GetValue()
			}
		}
	}
	t.Fatalf("no metric %s{db=%q}", name, db)
	return 0
}

// load mở files với log bỏ đi và trả bản chụp đầu, cho những bài không xét dòng log hay việc thay tệp.
func load(t testing.TB, files Files) *Snapshot {
	t.Helper()
	m, _ := newMetrics(t)
	return Open(files, slog.New(slog.DiscardHandler), m).Current()
}

// catchAll là những dải phủ mọi địa chỉ IPv4, cùng dải nội bộ IPv6, đều trỏ tới record. Dùng để chứng minh một địa chỉ
// bị bỏ qua vì siem-go lọc nó, không phải vì tệp không có nó.
func catchAll(record map[string]any) []mmdbtest.Network {
	var out []mmdbtest.Network
	for _, prefix := range []string{"0.0.0.0/1", "128.0.0.0/1", "fc00::/7", "fe80::/10"} {
		out = append(out, mmdbtest.Network{Prefix: prefix, Record: record})
	}
	return out
}

// TestEnrich_Known tra những địa chỉ mẫu trong tệp thử của MaxMind và so từng trường, gồm cả địa chỉ chỉ có ở một tệp và
// địa chỉ không tệp nào có.
func TestEnrich_Known(t *testing.T) {
	s := load(t, Files{City: cityFile, ASN: asnFile})
	const both = "geoip2-2026-10-22,geolite2-2026-10-22"

	tests := []struct {
		name, addr string
		want       Info
		ok         bool
	}{
		{
			name: "thành phố và toạ độ, không có nhà mạng",
			addr: "81.2.69.142",
			want: Info{Country: "GB", City: "London", Lat: 51.5142, Lon: -0.0931, HasPosition: true, Version: both},
			ok:   true,
		},
		{
			name: "cả hai tệp đều có",
			addr: "89.160.20.112",
			want: Info{Country: "SE", City: "Linköping", Lat: 58.4167, Lon: 15.6167, HasPosition: true, ASN: 29518, ASOrg: "Bredband2 AB", Version: both},
			ok:   true,
		},
		{
			name: "số hiệu nhà mạng không có tên",
			addr: "216.160.83.56",
			want: Info{Country: "US", City: "Milton", Lat: 47.2513, Lon: -122.3149, HasPosition: true, ASN: 209, Version: both},
			ok:   true,
		},
		{
			name: "IPv6 không có thành phố",
			addr: "2001:218::1",
			want: Info{Country: "JP", Lat: 35.68536, Lon: 139.75309, HasPosition: true, Version: both},
			ok:   true,
		},
		{
			name: "chỉ có nhà mạng",
			addr: "1.128.0.1",
			want: Info{ASN: 1221, ASOrg: "Telstra Pty Ltd", Version: both},
			ok:   true,
		},
		{
			name: "IPv4 viết dạng IPv6 tra như IPv4",
			addr: "::ffff:1.128.0.1",
			want: Info{ASN: 1221, ASOrg: "Telstra Pty Ltd", Version: both},
			ok:   true,
		},
		{name: "không tệp nào có", addr: "1.1.1.1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Tra hai lần: lần đầu giải mã, lần sau lấy từ bộ nhớ đệm, và hai lần phải giống nhau.
			for range 2 {
				got, ok := s.Lookup(netip.MustParseAddr(tt.addr))
				if ok != tt.ok || got != tt.want {
					t.Fatalf("Lookup(%s) = %+v, %v; want %+v, %v", tt.addr, got, ok, tt.want, tt.ok)
				}
			}
		})
	}
}

// TestEnrich_PrivateSkipped dùng tệp có bản ghi cho mọi địa chỉ, rồi kiểm địa chỉ nội bộ, loopback, link-local,
// multicast và địa chỉ rỗng vẫn không nhận gì. Hai địa chỉ công khai ở cuối chứng minh tệp thật sự trả lời được.
func TestEnrich_PrivateSkipped(t *testing.T) {
	dir := t.TempDir()
	s := load(t, Files{
		City: mmdbtest.Write(t, dir, "city.mmdb", mmdbtest.File{Type: "DBIP-City-Lite", Built: built, Networks: catchAll(map[string]any{
			"country": map[string]any{"iso_code": "US"},
		})}),
		ASN: mmdbtest.Write(t, dir, "asn.mmdb", mmdbtest.File{Type: "DBIP-ASN-Lite", Built: built, Networks: catchAll(map[string]any{
			"autonomous_system_number": uint32(64500),
		})}),
	})

	for _, addr := range []string{
		"10.1.2.3", "172.16.0.9", "172.31.255.254", "192.168.1.1", // RFC 1918
		"127.0.0.1", "::1", // loopback
		"169.254.1.1", "fe80::1", // link-local
		"fd00::1", "fc00::1", // IPv6 nội bộ
		"100.64.0.1", "100.127.255.254", // NAT của nhà mạng, Tailscale
		"0.0.0.0", "0.1.2.3", "::", // "mạng này"
		"224.0.0.1", "239.255.255.250", // multicast
		"240.0.0.1", "255.255.255.255", // dành riêng và broadcast
		"::ffff:10.0.0.1", "::ffff:127.0.0.1", // địa chỉ nội bộ viết dạng IPv6
	} {
		if got, ok := s.Lookup(netip.MustParseAddr(addr)); ok {
			t.Errorf("Lookup(%s) = %+v, want nothing", addr, got)
		}
	}
	if got, ok := s.Lookup(netip.Addr{}); ok {
		t.Errorf("Lookup(zero) = %+v, want nothing", got)
	}
	want := Info{Country: "US", ASN: 64500, Version: "dbip-2026-12"}
	for _, addr := range []string{"8.8.8.8", "::ffff:8.8.8.8"} {
		if got, ok := s.Lookup(netip.MustParseAddr(addr)); !ok || got != want {
			t.Errorf("Lookup(%s) = %+v, %v; want %+v", addr, got, ok, want)
		}
	}
}

// TestEnrich_Sanitize_T73 nạp những giá trị mà một tệp ngoài có thể chứa nhưng sự kiện không được mang: mã nước sai dạng,
// toạ độ ngoài Trái Đất hay NaN, chữ không phải UTF-8 hay dài vô lý, số hiệu quá 32 bit.
func TestEnrich_Sanitize_T73(t *testing.T) {
	// position dựng bản ghi chỉ có toạ độ, cùng một mã nước hợp lệ để phân biệt "bỏ toạ độ" với "bỏ cả bản ghi".
	position := func(lat, lon float64) map[string]any {
		return map[string]any{
			"country":  map[string]any{"iso_code": "VN"},
			"location": map[string]any{"latitude": lat, "longitude": lon},
		}
	}
	// country dựng bản ghi chỉ có mã nước và một thành phố để bản ghi không rỗng.
	country := func(code string) map[string]any {
		return map[string]any{
			"country": map[string]any{"iso_code": code},
			"city":    map[string]any{"names": map[string]any{"en": "X"}},
		}
	}
	// city dựng bản ghi chỉ có tên thành phố.
	city := func(name string) map[string]any {
		return map[string]any{"city": map[string]any{"names": map[string]any{"en": name}}}
	}
	tests := []struct {
		name   string
		record map[string]any
		want   Info
	}{
		{"mã nước chữ thường", country("vn"), Info{City: "X"}},
		{"mã nước ba chữ", country("VNM"), Info{City: "X"}},
		{"mã nước có số", country("V1"), Info{City: "X"}},
		{"mã ZZ là không rõ", country("ZZ"), Info{City: "X"}},
		{"điểm 0,0 vẫn là một điểm", position(0, 0), Info{Country: "VN", HasPosition: true}},
		{"vĩ độ quá 90", position(90.5, 10), Info{Country: "VN"}},
		{"kinh độ quá 180", position(10, -180.5), Info{Country: "VN"}},
		{"vĩ độ NaN", position(math.NaN(), 10), Info{Country: "VN"}},
		{"kinh độ vô cùng", position(10, math.Inf(1)), Info{Country: "VN"}},
		// "á" dài 2 byte: 1 + 2×127 = 255 byte vừa, thêm một "á" nữa là 257 nên bị cắt ở ranh giới ký tự.
		{"tên dài cắt không đôi ký tự", city("x" + strings.Repeat("á", 200)), Info{City: "x" + strings.Repeat("á", 127)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := load(t, Files{City: mmdbtest.Write(t, t.TempDir(), "city.mmdb", mmdbtest.File{
				Type: "DBIP-City-Lite", Built: built,
				Networks: []mmdbtest.Network{{Prefix: "8.0.0.0/8", Record: tt.record}},
			})})
			got, ok := s.Lookup(netip.MustParseAddr("8.8.8.8"))
			want := tt.want
			want.Version = "dbip-2026-12"
			if !ok || got != want {
				t.Fatalf("Lookup = %+v, %v; want %+v", got, ok, want)
			}
			if !utf8.ValidString(got.City) || len(got.City) > maxTextBytes {
				t.Fatalf("city %q is not a valid name", got.City)
			}
		})
	}

	// Chuỗi không phải UTF-8 bị bộ đọc MMDB từ chối, nên không bao giờ tới sự kiện: protobuf sẽ không mã hoá được nó.
	t.Run("chữ không phải UTF-8", func(t *testing.T) {
		m, reg := newMetrics(t)
		s := Open(Files{City: mmdbtest.Write(t, t.TempDir(), "city.mmdb", mmdbtest.File{
			Type: "DBIP-City-Lite", Built: built,
			Networks: []mmdbtest.Network{{Prefix: "8.0.0.0/8", Record: city("Ha\xffNoi")}},
		})}, slog.New(slog.DiscardHandler), m).Current()
		if got, ok := s.Lookup(netip.MustParseAddr("8.8.8.8")); ok {
			t.Fatalf("Lookup = %+v, want nothing", got)
		}
		if n := metricValue(t, reg, "siem_geoip_lookup_errors_total", "city"); n != 1 {
			t.Errorf("city lookup errors = %v, want 1", n)
		}
	})

	t.Run("nhà mạng", func(t *testing.T) {
		s := load(t, Files{ASN: mmdbtest.Write(t, t.TempDir(), "asn.mmdb", mmdbtest.File{
			Type: "DBIP-ASN-Lite", Built: built,
			Networks: []mmdbtest.Network{{Prefix: "8.0.0.0/8", Record: map[string]any{
				"autonomous_system_number":       uint64(1) << 33,
				"autonomous_system_organization": strings.Repeat("a", 1000),
			}}},
		})})
		got, _ := s.Lookup(netip.MustParseAddr("8.8.8.8"))
		if got.ASN != 0 || got.ASOrg != strings.Repeat("a", maxTextBytes) {
			t.Fatalf("Lookup = ASN %d, org of %d bytes; want 0 and %d bytes", got.ASN, len(got.ASOrg), maxTextBytes)
		}
	})
}

// TestEnrich_WrongType_INV15 kiểm một bản ghi có trường sai kiểu: loại đó để trống, lỗi được đếm mỗi lần tra (không cất
// vào bộ nhớ đệm), và tệp kia vẫn trả lời.
func TestEnrich_WrongType_INV15(t *testing.T) {
	dir := t.TempDir()
	m, reg := newMetrics(t)
	s := Open(Files{
		City: mmdbtest.Write(t, dir, "city.mmdb", mmdbtest.File{Type: "DBIP-City-Lite", Built: built, Networks: []mmdbtest.Network{
			{Prefix: "8.0.0.0/8", Record: map[string]any{"country": map[string]any{"iso_code": uint32(1)}}},
		}}),
		ASN: asnFile,
	}, slog.New(slog.DiscardHandler), m).Current()

	for range 2 {
		got, ok := s.Lookup(netip.MustParseAddr("8.8.8.8"))
		if ok {
			t.Fatalf("Lookup = %+v, want nothing", got)
		}
	}
	if n := metricValue(t, reg, "siem_geoip_lookup_errors_total", "city"); n != 2 {
		t.Errorf("city lookup errors = %v, want 2", n)
	}
	if got, ok := s.Lookup(netip.MustParseAddr("1.128.0.1")); !ok || got.ASN != 1221 {
		t.Errorf("ASN lookup = %+v, %v; want AS1221", got, ok)
	}
}

// TestEnrich_Load_INV15 mở tệp thiếu, tệp rác, tệp đổi chỗ cho nhau và không tệp nào: không lỗi nào dừng được việc nhận
// log, loại nạp được vẫn dùng, và số đo giờ dựng là 0 cho loại không có.
func TestEnrich_Load_INV15(t *testing.T) {
	dir := t.TempDir()
	junk := filepath.Join(dir, "junk.mmdb")
	if err := os.WriteFile(junk, []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.mmdb")

	tests := []struct {
		name      string
		files     Files
		city, asn bool // loại nào phải nạp được
		logs      []string
	}{
		{name: "không khai tệp nào"},
		{name: "thiếu cả hai", files: Files{City: missing, ASN: missing}, logs: []string{"geoip file is missing"}},
		{name: "tệp rác", files: Files{City: junk, ASN: asnFile}, asn: true, logs: []string{"geoip file cannot be used"}},
		{name: "đổi chỗ hai tệp", files: Files{City: asnFile, ASN: cityFile}, logs: []string{"is not a city database", "is not a asn database"}},
		{name: "chỉ tệp thành phố", files: Files{City: cityFile}, city: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var log strings.Builder
			m, reg := newMetrics(t)
			// Chỉ xét cảnh báo: nạp được cũng ghi một dòng mức Info.
			s := Open(tt.files, slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn})), m).Current()

			if got := s.city != nil; got != tt.city {
				t.Errorf("city loaded = %v, want %v", got, tt.city)
			}
			if got := s.asn != nil; got != tt.asn {
				t.Errorf("asn loaded = %v, want %v", got, tt.asn)
			}
			for db, loaded := range map[string]bool{"city": tt.city, "asn": tt.asn} {
				if got := metricValue(t, reg, "siem_geoip_build_timestamp_seconds", db) != 0; got != loaded {
					t.Errorf("build gauge of %s is set = %v, want %v", db, got, loaded)
				}
			}
			for _, want := range tt.logs {
				if !strings.Contains(log.String(), want) {
					t.Errorf("log lacks %q:\n%s", want, log.String())
				}
			}
			if tt.logs == nil && log.Len() > 0 {
				t.Errorf("unexpected log:\n%s", log.String())
			}
		})
	}
}

// TestEnrich_NilSnapshot kiểm Snapshot nil dùng được, để chỗ gọi không phải kiểm nil.
func TestEnrich_NilSnapshot(t *testing.T) {
	var s *Snapshot
	if got, ok := s.Current().Lookup(netip.MustParseAddr("8.8.8.8")); ok {
		t.Fatalf("Lookup = %+v, want nothing", got)
	}
}

// TestEnrich_Concurrent tra cùng lúc từ nhiều goroutine qua một bộ nhớ đệm chung; chạy với -race để bắt đua dữ liệu.
func TestEnrich_Concurrent(t *testing.T) {
	s := load(t, Files{City: cityFile, ASN: asnFile})
	addrs := []netip.Addr{
		netip.MustParseAddr("81.2.69.142"), netip.MustParseAddr("89.160.20.112"),
		netip.MustParseAddr("216.160.83.56"), netip.MustParseAddr("1.128.0.1"), netip.MustParseAddr("2001:218::1"),
	}
	want := make([]Info, len(addrs))
	for i, a := range addrs {
		want[i], _ = s.Lookup(a)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for n := range 2000 {
				i := n % len(addrs)
				if got, _ := s.Lookup(addrs[i]); got != want[i] {
					t.Errorf("Lookup(%s) = %+v, want %+v", addrs[i], got, want[i])
					return
				}
			}
		})
	}
	wg.Wait()
}

// TestCache kiểm ô trùng: bản mới đè bản cũ, và không bao giờ trả giá trị của vị trí khác.
func TestCache(t *testing.T) {
	c := new(cache[string])
	if v, ok := c.get(0); ok {
		t.Fatalf("empty cache returned %q", v)
	}
	// Tìm một vị trí khác rơi cùng ô với 100.
	other := 101
	for slot(other) != slot(100) {
		other++
	}
	c.put(100, "a")
	if _, ok := c.get(other); ok {
		t.Fatalf("offset %d returned the value of offset 100", other)
	}
	c.put(other, "b")
	if _, ok := c.get(100); ok {
		t.Fatal("offset 100 still cached after its slot was taken")
	}
	if v, ok := c.get(other); !ok || v != "b" {
		t.Fatalf("get(%d) = %q, %v; want b", other, v, ok)
	}
}

// TestCheckType kiểm tên loại thật của DB-IP và MaxMind, gồm cả tên DB-IP ghi kèm "compat=".
func TestCheckType(t *testing.T) {
	tests := []struct {
		kind Kind
		typ  string
		ok   bool
	}{
		{City, "DBIP-City-Lite", true},
		{City, "GeoLite2-City", true},
		{City, "GeoLite2-Country", true},
		{City, "GeoIP2-City", true},
		{City, "DBIP-ASN-Lite (compat=GeoLite2-ASN)", false},
		{City, "", false},
		{ASN, "DBIP-ASN-Lite (compat=GeoLite2-ASN)", true},
		{ASN, "GeoLite2-ASN", true},
		{ASN, "GeoIP2-ISP", true},
		{ASN, "GeoLite2-City", false},
		{Kind("other"), "GeoLite2-City", false},
	}
	for _, tt := range tests {
		if err := CheckType(tt.kind, tt.typ); (err == nil) != tt.ok {
			t.Errorf("CheckType(%s, %q) = %v, want ok=%v", tt.kind, tt.typ, err, tt.ok)
		}
	}
}

// TestEdition kiểm tên bản ghi vào geo_version theo nhà cung cấp, và tệp không ghi giờ dựng.
func TestEdition(t *testing.T) {
	at := time.Date(2026, 12, 27, 23, 30, 0, 0, time.FixedZone("", -5*3600)) // 28/12 theo UTC
	tests := []struct {
		typ   string
		built time.Time
		want  string
	}{
		{"DBIP-City-Lite", at, "dbip-2026-12"},
		{"GeoLite2-ASN", at, "geolite2-2026-12-28"},
		{"GeoIP2-City", at, "geoip2-2026-12-28"},
		{"Something-City", at, "mmdb-2026-12-28"},
		{"DBIP-City-Lite", time.Time{}, "dbip"},
	}
	for _, tt := range tests {
		if got := Edition(mmdb.Metadata{DatabaseType: tt.typ, Built: tt.built}); got != tt.want {
			t.Errorf("Edition(%q) = %q, want %q", tt.typ, got, tt.want)
		}
	}
}

// BenchmarkLookup đo một lần tra trúng bộ nhớ đệm, là đường thường gặp: log của một nguồn lặp lại vài địa chỉ.
func BenchmarkLookup(b *testing.B) {
	s := load(b, Files{City: cityFile, ASN: asnFile})
	addr := netip.MustParseAddr("89.160.20.112")
	b.ReportAllocs()
	for b.Loop() {
		if _, ok := s.Lookup(addr); !ok {
			b.Fatal("not found")
		}
	}
}
