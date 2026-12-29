// Package enrich tra vị trí và nhà mạng của một địa chỉ IP trong hai tệp GeoIP (thành phố và ASN) để normalizer ghi vào
// sự kiện lúc chuẩn hoá (LLD 11d). Gói không gọi mạng: tải tệp là việc của gói geoupdate. Nó chỉ đọc byte đã nằm trong
// RAM và không bao giờ ghi địa chỉ trong sự kiện vào log.
package enrich

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math"
	"net/netip"
	"strings"
	"unicode/utf8"

	"github.com/duongbui234/siem-go/internal/enrich/mmdb"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Kind là một trong hai tệp GeoIP siem-go dùng.
type Kind string

// Hai loại tệp. Giá trị của chúng là nhãn "db" của metric và trường "geoip_db" của log.
const (
	City Kind = "city" // nước, thành phố, toạ độ
	ASN  Kind = "asn"  // số hiệu và tên nhà mạng
)

// Kinds là cả hai tệp, theo thứ tự dùng ở mọi nơi.
var Kinds = [...]Kind{City, ASN}

// maxTextBytes là độ dài tối đa của tên thành phố và tên nhà mạng lấy từ tệp (LLD 11d mục 7). Tệp đến từ ngoài, nên
// một chuỗi dài vô lý không được đi vào mọi sự kiện có địa chỉ đó.
const maxTextBytes = 256

// Files là đường dẫn hai tệp. Chuỗi rỗng là không dùng loại đó.
type Files struct {
	City string
	ASN  string
}

// Info là những gì GeoIP biết về một địa chỉ. Trường rỗng hay 0 là không có. So được bằng ==.
type Info struct {
	Country     string  // ISO 3166-1 alpha-2
	City        string  // tên tiếng Anh
	Lat, Lon    float32 // chỉ có nghĩa khi HasPosition
	HasPosition bool    // phân biệt "không có toạ độ" với điểm 0,0
	ASN         uint32  // số hiệu nhà mạng
	ASOrg       string  // tên nhà mạng
	Version     string  // bản dữ liệu đã cho các giá trị trên, ví dụ "dbip-2026-12"
}

// notPublic là những dải không phải Internet mà các hàm Is… của netip không nói tới: "mạng này", NAT của nhà mạng (cũng
// là dải của Tailscale) và dải dành riêng cuối IPv4.
var notPublic = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// Public báo a là địa chỉ công khai, đáng tra GeoIP. Địa chỉ nội bộ, loopback, link-local, multicast và địa chỉ rỗng
// trả false: một tệp ngoài có bản ghi cho chúng cũng không được gắn "ở nước X" cho máy trong nhà. Hàm thuần.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	// IsGlobalUnicast loại địa chỉ không hợp lệ, loopback, link-local, multicast và 0.0.0.0, ::; nó vẫn nhận mạng riêng.
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// CheckType báo lỗi khi loại cơ sở dữ liệu ghi trong metadata không phải loại mà kind cần. Đổi chỗ hai tệp trong cấu
// hình là lỗi dễ gõ; không kiểm thì mọi trường trống im lặng. Nhận tên của DB-IP ("DBIP-City-Lite",
// "DBIP-ASN-Lite (compat=GeoLite2-ASN)") và của MaxMind ("GeoLite2-City", "GeoLite2-Country", "GeoLite2-ASN",
// "GeoIP2-ISP").
func CheckType(kind Kind, databaseType string) error {
	var want []string
	switch kind {
	case City:
		want = []string{"City", "Country"}
	case ASN:
		want = []string{"ASN", "ISP"}
	}
	for _, w := range want {
		if strings.Contains(databaseType, w) {
			return nil
		}
	}
	// Loại là chữ của tệp ngoài: cắt ngắn và trích dẫn để nó không làm méo log hay trang sức khoẻ.
	return fmt.Errorf("database type %q is not a %s database", clean(databaseType), kind)
}

// Edition là tên bản dữ liệu của một tệp, ghi vào geo_version: "dbip-2026-12" cho DB-IP, vốn ra mỗi tháng một bản;
// "geolite2-2026-12-27" hay "geoip2-…" cho MaxMind, vốn ra vài lần một tuần; "mmdb-…" cho tệp khác. Tệp ghi giờ dựng vô
// lý thì chỉ còn tên. Hàm thuần.
func Edition(m mmdb.Metadata) string {
	name, layout := "mmdb", "2006-01-02"
	switch {
	case strings.HasPrefix(m.DatabaseType, "DBIP"):
		name, layout = "dbip", "2006-01"
	case strings.HasPrefix(m.DatabaseType, "GeoLite2"):
		name = "geolite2"
	case strings.HasPrefix(m.DatabaseType, "GeoIP2"):
		name = "geoip2"
	}
	if m.Built.IsZero() {
		return name
	}
	return name + "-" + m.Built.UTC().Format(layout)
}

// open đọc một tệp và kiểm đúng loại.
func open(kind Kind, path string) (*mmdb.Reader, error) {
	r, err := mmdb.Open(path)
	if err != nil {
		return nil, err
	}
	if err := CheckType(kind, r.Metadata().DatabaseType); err != nil {
		return nil, fmt.Errorf("open mmdb %s: %w", path, err)
	}
	return r, nil
}

// Load đọc hai tệp một lần và trả bản chụp của chúng. Không trả lỗi: tệp thiếu hay hỏng chỉ được ghi log, loại đó để
// trống, và log vẫn được nhận (INV-15). Chặn khi đọc đĩa, hàng trăm mili giây với tệp thành phố.
func Load(files Files, log *slog.Logger, m *Metrics) *Snapshot {
	var readers [len(Kinds)]*mmdb.Reader
	for i, path := range [...]string{files.City, files.ASN} {
		if path == "" {
			continue
		}
		r, err := open(Kinds[i], path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			log.Warn("geoip file is missing; events will carry no data from it", logging.KeyGeoIP, Kinds[i], logging.KeyPath, path)
		case err != nil:
			log.Warn("geoip file cannot be used; events will carry no data from it", logging.KeyGeoIP, Kinds[i], logging.KeyPath, path, logging.KeyError, err)
		default:
			readers[i] = r
		}
	}
	return newSnapshot(readers[0], readers[1], m)
}

// Snapshot là hai tệp đã mở ở một thời điểm, cùng bộ nhớ đệm của chúng. Bất biến trừ bộ nhớ đệm, mà bộ đệm dùng được từ
// nhiều goroutine không cần khoá; đổi tệp là tạo Snapshot mới, nên không bao giờ trả giá trị của tệp cũ.
type Snapshot struct {
	city, asn *mmdb.Reader // nil là không có
	version   string
	cities    *cache[place]
	networks  *cache[network]
	metrics   *Metrics
}

// newSnapshot dựng một bản chụp từ hai bộ đọc đã kiểm loại; cái nào cũng được nil.
func newSnapshot(city, asn *mmdb.Reader, m *Metrics) *Snapshot {
	s := &Snapshot{city: city, asn: asn, metrics: m}
	var versions []string
	if city != nil {
		s.cities = new(cache[place])
		versions = append(versions, Edition(city.Metadata()))
	}
	if asn != nil {
		s.networks = new(cache[network])
		// Cùng bản thì ghi một lần; một tệp cập nhật hỏng làm hai bản lệch nhau, khi đó ghi cả hai.
		if v := Edition(asn.Metadata()); len(versions) == 0 || versions[0] != v {
			versions = append(versions, v)
		}
	}
	s.version = strings.Join(versions, ",")
	for i, r := range [...]*mmdb.Reader{city, asn} {
		var built float64
		if r != nil && !r.Metadata().Built.IsZero() {
			built = float64(r.Metadata().Built.Unix())
		}
		m.built.WithLabelValues(string(Kinds[i])).Set(built)
	}
	return s
}

// Current trả chính bản này: một bản chụp cố định cũng là một nguồn bản chụp.
func (s *Snapshot) Current() *Snapshot { return s }

// Lookup trả vị trí và nhà mạng của addr. ok=false khi địa chỉ không công khai, không tệp nào có nó, hay chưa có tệp
// nào. Lỗi của tệp (hỏng giữa chừng) được đếm, không trả ra: thiếu vị trí không bao giờ chặn một sự kiện (INV-15). Gọi
// đồng thời được; Snapshot nil trả false.
func (s *Snapshot) Lookup(addr netip.Addr) (Info, bool) {
	if s == nil || !Public(addr) {
		return Info{}, false
	}
	var out Info
	if s.city != nil {
		if p, ok := lookup(s.city, s.cities, addr, decodePlace, s.failed(City)); ok {
			out.Country, out.City, out.Lat, out.Lon, out.HasPosition = p.country, p.city, p.lat, p.lon, p.hasPosition
		}
	}
	if s.asn != nil {
		if n, ok := lookup(s.asn, s.networks, addr, decodeNetwork, s.failed(ASN)); ok {
			out.ASN, out.ASOrg = n.number, n.org
		}
	}
	if out == (Info{}) {
		return Info{}, false
	}
	out.Version = s.version
	return out, true
}

// failed trả hàm đếm một lỗi tra của loại kind.
func (s *Snapshot) failed(kind Kind) func() {
	return func() { s.metrics.lookupErrors.WithLabelValues(string(kind)).Inc() }
}

// lookup tra addr trong r rồi lấy kết quả giải mã từ bộ nhớ đệm, hay giải mã và cất. Lỗi gọi failed và không cất, để
// lần sau vẫn đếm.
func lookup[T any](r *mmdb.Reader, c *cache[T], addr netip.Addr, decode func(mmdb.Record) (T, error), failed func()) (T, bool) {
	var zero T
	rec, found, err := r.Lookup(addr)
	if err != nil {
		failed()
		return zero, false
	}
	if !found {
		return zero, false
	}
	if v, ok := c.get(rec.Offset()); ok {
		return v, true
	}
	v, err := decode(rec)
	if err != nil {
		failed()
		return zero, false
	}
	c.put(rec.Offset(), v)
	return v, true
}

// place là phần của một bản ghi thành phố mà sự kiện dùng, đã làm sạch.
type place struct {
	country, city string
	lat, lon      float32
	hasPosition   bool
}

// decodePlace đọc đúng bốn giá trị của bản ghi thành phố, không giải mã tên bằng các thứ tiếng khác. Trường vắng là
// bình thường; trường sai kiểu là tệp hỏng.
func decodePlace(rec mmdb.Record) (place, error) {
	country, _, err := rec.String("country", "iso_code")
	if err != nil {
		return place{}, err
	}
	city, _, err := rec.String("city", "names", "en")
	if err != nil {
		return place{}, err
	}
	lat, hasLat, err := rec.Float("location", "latitude")
	if err != nil {
		return place{}, err
	}
	lon, hasLon, err := rec.Float("location", "longitude")
	if err != nil {
		return place{}, err
	}
	out := place{country: countryCode(country), city: clean(city)}
	if hasLat && hasLon && validPosition(lat, lon) {
		out.lat, out.lon, out.hasPosition = float32(lat), float32(lon), true
	}
	return out, nil
}

// network là phần của một bản ghi ASN mà sự kiện dùng, đã làm sạch.
type network struct {
	number uint32
	org    string
}

// decodeNetwork đọc số hiệu và tên nhà mạng.
func decodeNetwork(rec mmdb.Record) (network, error) {
	number, _, err := rec.Uint("autonomous_system_number")
	if err != nil {
		return network{}, err
	}
	org, _, err := rec.String("autonomous_system_organization")
	if err != nil {
		return network{}, err
	}
	out := network{org: clean(org)}
	if number <= math.MaxUint32 {
		out.number = uint32(number)
	}
	return out, nil
}

// countryCode giữ mã nước hai chữ A–Z. "ZZ" là mã "không rõ" nên bỏ.
func countryCode(s string) string {
	if len(s) != 2 || s == "ZZ" || s[0] < 'A' || s[0] > 'Z' || s[1] < 'A' || s[1] > 'Z' {
		return ""
	}
	return s
}

// validPosition báo lat, lon là một điểm trên Trái Đất. NaN làm mọi phép so trả false nên cũng bị loại, mà NaN lọt
// xuống thì encoding/json từ chối cả sự kiện.
func validPosition(lat, lon float64) bool {
	return lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180
}

// clean cắt s còn tối đa maxTextBytes mà không cắt đôi ký tự. Không cần kiểm UTF-8 lần nữa: bộ đọc MMDB coi một chuỗi
// không phải UTF-8 là tệp hỏng (mmdb/decode.go), nên mọi chuỗi tới đây đều hợp lệ và protobuf luôn mã hoá được (T-73).
func clean(s string) string {
	if len(s) <= maxTextBytes {
		return s
	}
	n := maxTextBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
