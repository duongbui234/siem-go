package normalize_test

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/enrich"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
)

// geoTest nạp hai tệp thử của MaxMind đi kèm gói mmdb, là GeoIP của các bài thử dưới đây.
func geoTest(t testing.TB) *enrich.Snapshot {
	t.Helper()
	return geoFiles(t, "../enrich/mmdb/testdata/maxmind/GeoIP2-City-Test.mmdb", "../enrich/mmdb/testdata/maxmind/GeoLite2-ASN-Test.mmdb")
}

// geoFiles nạp hai tệp GeoIP ở đường dẫn cho trước.
func geoFiles(t testing.TB, city, asn string) *enrich.Snapshot {
	t.Helper()
	m, err := enrich.NewMetrics(prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	return enrich.Open(enrich.Files{City: city, ASN: asn}, slog.New(slog.DiscardHandler), m).Current()
}

// endpoint là phần của một đầu kết nối trong ocsf_json mà các bài thử đọc.
type endpoint struct {
	IP       string
	Port     uint32
	Location *struct {
		City, Country string
		Lat, Long     *float32
	}
	AutonomousSystem *struct {
		Number uint32
		Name   string
	} `json:"autonomous_system"`
}

// endpoints đọc hai đầu kết nối từ ocsf_json của một sự kiện.
func endpoints(t *testing.T, ev *eventv1.NormalizedEvent) (src, dst *endpoint) {
	t.Helper()
	var o struct {
		Src *endpoint `json:"src_endpoint"`
		Dst *endpoint `json:"dst_endpoint"`
	}
	if err := json.Unmarshal(ev.GetOcsfJson(), &o); err != nil {
		t.Fatalf("ocsf_json: %v", err)
	}
	return o.Src, o.Dst
}

// failedFrom là một dòng đăng nhập sai sshd từ địa chỉ addr.
func failedFrom(addr string) []byte {
	return []byte("<86>1 2026-11-25T02:15:15Z web01 sshd 1 - - Failed password for root from " + addr + " port 51234 ssh2")
}

// geoColumns là các cột GeoIP của một sự kiện, để so một lần cả nhóm. Toạ độ giữ dạng con trỏ: nil là NULL trong kho.
type geoColumns struct {
	SrcCountry, SrcCity string
	SrcASN              uint32
	SrcASOrg            string
	SrcLat, SrcLon      *float32
	DstCountry, DstCity string
	DstASN              uint32
	DstASOrg            string
	DstLat, DstLon      *float32
	Version             string
}

// geoOf lấy các cột GeoIP của một sự kiện.
func geoOf(ev *eventv1.NormalizedEvent) geoColumns {
	c := ev.GetColumns()
	return geoColumns{
		SrcCountry: c.GetSrcCountry(), SrcCity: c.GetSrcCity(), SrcASN: c.GetSrcAsn(), SrcASOrg: c.GetSrcAsOrg(),
		SrcLat: c.SrcLat, SrcLon: c.SrcLon,
		DstCountry: c.GetDstCountry(), DstCity: c.GetDstCity(), DstASN: c.GetDstAsn(), DstASOrg: c.GetDstAsOrg(),
		DstLat: c.DstLat, DstLon: c.DstLon,
		Version: c.GetGeoVersion(),
	}
}

// TestProcess_GeoIP đưa một dòng sshd qua normalizer có GeoIP và so cả cột lẫn ocsf_json: địa chỉ công khai có vị trí và
// nhà mạng, địa chỉ chỉ có nhà mạng để toạ độ là NULL, địa chỉ nội bộ và địa chỉ lạ để trống hoàn toàn.
func TestProcess_GeoIP(t *testing.T) {
	t.Parallel()
	const version = "geoip2-2026-10-22,geolite2-2026-10-22"
	n := newNormalizer(t, normalize.WithGeoIP(geoTest(t)))
	lat, lon := float32(58.4167), float32(15.6167)
	tests := []struct {
		addr string
		want geoColumns
	}{
		{"89.160.20.112", geoColumns{
			SrcCountry: "SE", SrcCity: "Linköping", SrcASN: 29518, SrcASOrg: "Bredband2 AB",
			SrcLat: &lat, SrcLon: &lon, Version: version,
		}},
		{"1.128.0.1", geoColumns{SrcASN: 1221, SrcASOrg: "Telstra Pty Ltd", Version: version}},
		{"10.0.0.5", geoColumns{}},
		{"1.1.1.1", geoColumns{}},
	}
	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			ev := process(t, n, record(t, envelope(t, "web01", 0, failedFrom(tt.addr)))).Event
			if ev == nil {
				t.Fatal("Process không ra sự kiện")
			}
			if diff := cmp.Diff(tt.want, geoOf(ev)); diff != "" {
				t.Errorf("cột GeoIP (-muốn +được):\n%s", diff)
			}
			src, _ := endpoints(t, ev)
			if src == nil || src.IP != tt.addr {
				t.Fatalf("src_endpoint = %+v", src)
			}
			// ocsf_json phải nói đúng điều cột nói.
			switch {
			case tt.want.SrcCountry == "":
				if src.Location != nil {
					t.Errorf("location = %+v, muốn không có", src.Location)
				}
			case src.Location == nil || src.Location.Country != tt.want.SrcCountry || src.Location.City != tt.want.SrcCity ||
				src.Location.Lat == nil || *src.Location.Lat != *tt.want.SrcLat || *src.Location.Long != *tt.want.SrcLon:
				t.Errorf("location = %+v", src.Location)
			}
			switch {
			case tt.want.SrcASN == 0:
				if src.AutonomousSystem != nil {
					t.Errorf("autonomous_system = %+v, muốn không có", src.AutonomousSystem)
				}
			case src.AutonomousSystem == nil || src.AutonomousSystem.Number != tt.want.SrcASN || src.AutonomousSystem.Name != tt.want.SrcASOrg:
				t.Errorf("autonomous_system = %+v", src.AutonomousSystem)
			}
		})
	}
}

// forgingParser ghi cả hai đầu kết nối và tự khai vị trí, như một parser lấy "vị trí" từ nội dung log.
type forgingParser struct{}

func (forgingParser) Name() string           { return "sshd" }
func (forgingParser) Version() string        { return "1.0.0" }
func (forgingParser) Format() parsers.Format { return parsers.Text }
func (forgingParser) Parse(context.Context, parsers.Input) (ocsf.Event, error) {
	lie := func() *ocsf.Location { return &ocsf.Location{City: "Forged", Country: "XX"} }
	return ocsf.Event{
		ClassUID:    ocsf.ClassAuthentication,
		SrcEndpoint: &ocsf.Endpoint{IP: "81.2.69.142", Port: 1000, Location: lie()},
		DstEndpoint: &ocsf.Endpoint{IP: "89.160.20.112", Port: 22, Location: lie(), AutonomousSystem: &ocsf.AutonomousSystem{Number: 1}},
	}, nil
}

// TestProcess_LocationOnlyFromGeoIP_T19: parser khai vị trí gì cũng bị bỏ. Có GeoIP thì cả hai đầu lấy từ tệp, và cột
// đích (dst_ip, dst_port) được điền; không nối GeoIP thì không có vị trí nào.
func TestProcess_LocationOnlyFromGeoIP_T19(t *testing.T) {
	t.Parallel()
	line := record(t, envelope(t, "web01", 0, []byte("x")))

	t.Run("có GeoIP", func(t *testing.T) {
		ev := process(t, newNormalizer(t, normalize.WithParser(forgingParser{}), normalize.WithGeoIP(geoTest(t))), line).Event
		c := ev.GetColumns()
		if dst, want := netip.AddrFrom16([16]byte(c.GetDstIp())).Unmap().String(), "89.160.20.112"; dst != want || c.GetDstPort() != 22 {
			t.Errorf("dst = %s:%d, muốn %s:22", dst, c.GetDstPort(), want)
		}
		got := geoOf(ev)
		if got.SrcCountry != "GB" || got.SrcCity != "London" || got.DstCountry != "SE" || got.DstASN != 29518 {
			t.Errorf("cột GeoIP = %+v", got)
		}
		src, dst := endpoints(t, ev)
		if src.Location.City != "London" || src.AutonomousSystem != nil || dst.Location.City != "Linköping" || dst.AutonomousSystem.Number != 29518 {
			t.Errorf("ocsf_json = %s", ev.GetOcsfJson())
		}
	})

	t.Run("không GeoIP", func(t *testing.T) {
		ev := process(t, newNormalizer(t, normalize.WithParser(forgingParser{})), line).Event
		if diff := cmp.Diff(geoColumns{}, geoOf(ev)); diff != "" {
			t.Errorf("cột GeoIP (-muốn +được):\n%s", diff)
		}
		src, dst := endpoints(t, ev)
		if src.Location != nil || dst.Location != nil || dst.AutonomousSystem != nil {
			t.Errorf("ocsf_json còn vị trí do parser khai: %s", ev.GetOcsfJson())
		}
	})
}

// BenchmarkProcess_GeoIP đo phần GeoIP thêm vào một lần Process của dòng sshd đăng nhập sai (LLD 11d mục 9): "off" là
// không GeoIP, "test" là hai tệp thử nhỏ. Có biến SIEM_BENCH_GEOIP_DIR trỏ tới thư mục chứa dbip-city-lite.mmdb và
// dbip-asn-lite.mmdb thật thì đo thêm hai ca trên tệp thật: "dbip-hit" một địa chỉ lặp lại (trúng bộ nhớ đệm), và
// "dbip-miss" mỗi lần một địa chỉ khác, là ca xấu nhất.
func BenchmarkProcess_GeoIP(b *testing.B) {
	cases := []struct {
		name string
		geo  *enrich.Snapshot
		many bool
	}{
		{name: "off"},
		{name: "test", geo: geoTest(b)},
	}
	if dir := os.Getenv("SIEM_BENCH_GEOIP_DIR"); dir != "" {
		dbip := geoFiles(b, filepath.Join(dir, "dbip-city-lite.mmdb"), filepath.Join(dir, "dbip-asn-lite.mmdb"))
		cases = append(cases, []struct {
			name string
			geo  *enrich.Snapshot
			many bool
		}{{name: "dbip-hit", geo: dbip}, {name: "dbip-miss", geo: dbip, many: true}}...)
	}
	for _, c := range cases {
		b.Run(c.name, func(b *testing.B) {
			opts := []normalize.Option{}
			if c.geo != nil {
				opts = append(opts, normalize.WithGeoIP(c.geo))
			}
			n := newNormalizer(b, opts...)
			// Dựng sẵn các bản ghi, để vòng đo chỉ có Process. Bước nhảy là số nguyên tố, rải địa chỉ khắp không gian IPv4.
			records := []normalize.Record{record(b, envelope(b, "web01", 0, failedFrom("89.160.20.112")))}
			if c.many {
				records = records[:0]
				for i := range uint32(100_000) {
					v := 0x01000000 + i*39_916
					addr := netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, v)))
					records = append(records, record(b, envelope(b, "web01", uint64(i), failedFrom(addr.String()))))
				}
			}
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				if _, err := n.Process(b.Context(), records[i%len(records)]); err != nil {
					b.Fatal(err)
				}
				i++
			}
		})
	}
}

// TestEnrich_TruncatedFile_INV15 cắt tệp thành phố ở hai mươi chỗ, từ rỗng tới thiếu đúng một byte cuối, như một lần chép
// đè dở. Ở mỗi chỗ cắt, tiến trình đang chạy giữ bản cũ nên sự kiện vẫn đủ vị trí; tiến trình khởi động đúng lúc đó vẫn
// ra sự kiện, chỉ thiếu phần của tệp cụt. Không lần nào dòng log bị mất.
func TestEnrich_TruncatedFile_INV15(t *testing.T) {
	t.Parallel()
	const asn = "../enrich/mmdb/testdata/maxmind/GeoLite2-ASN-Test.mmdb"
	whole, err := os.ReadFile("../enrich/mmdb/testdata/maxmind/GeoIP2-City-Test.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "city.mmdb")
	// overwrite chép đè tại chỗ, không đổi tên: đúng cách một người vận hành dùng cp.
	overwrite := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0o600); err != nil { //nolint:gosec // G703: đường dẫn trong thư mục tạm của bài thử
			t.Fatal(err)
		}
	}
	overwrite(whole)
	m, err := enrich.NewMetrics(prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	store := enrich.Open(enrich.Files{City: path, ASN: asn}, slog.New(slog.DiscardHandler), m)
	running := newNormalizer(t, normalize.WithGeoIP(store))

	// line đưa cùng một dòng sshd qua n và trả hai trường cho biết tệp nào đã trả lời.
	line := func(n *normalize.Normalizer) (city string, number uint32) {
		t.Helper()
		ev := process(t, n, record(t, envelope(t, "web01", 0, failedFrom("89.160.20.112")))).Event
		if ev == nil {
			t.Fatal("Process không ra sự kiện")
		}
		return ev.GetColumns().GetSrcCity(), ev.GetColumns().GetSrcAsn()
	}

	const cuts = 20
	for i := range cuts {
		cut := i * (len(whole) - 1) / (cuts - 1)
		overwrite(whole[:cut])
		store.Reload()
		if city, number := line(running); city != "Linköping" || number != 29518 {
			t.Errorf("cắt còn %d byte, tiến trình đang chạy: %q AS%d, muốn bản cũ", cut, city, number)
		}
		if st := store.Status(); st[0].Problem != enrich.ProblemBroken {
			t.Errorf("cắt còn %d byte: problem = %q, muốn broken", cut, st[0].Problem)
		}
		fresh := newNormalizer(t, normalize.WithGeoIP(geoFiles(t, path, asn)))
		if city, number := line(fresh); city != "" || number != 29518 {
			t.Errorf("cắt còn %d byte, tiến trình mới: %q AS%d, muốn chỉ có nhà mạng", cut, city, number)
		}
	}

	overwrite(whole)
	store.Reload()
	if st := store.Status(); st[0].Problem != enrich.ProblemNone {
		t.Errorf("chép lại tệp đủ: problem = %q", st[0].Problem)
	}
}
