package config

import (
	"fmt"
	"net/url"
	"path/filepath"
)

// Enrich là mục enrich.*: dữ liệu normalizer thêm vào sự kiện.
type Enrich struct {
	GeoIP GeoIP `koanf:"geoip"`
}

// GeoIP là mục enrich.geoip.* (LLD 11d mục 3.5).
type GeoIP struct {
	// CityFile và ASNFile là tệp MMDB của riêng người vận hành, ví dụ GeoLite2 của MaxMind. Để trống thì dùng tệp DB-IP
	// mà siem-go quản trong <state_dir>/geoip.
	CityFile string `koanf:"city_file"`
	ASNFile  string `koanf:"asn_file"`
	// Download bật việc tải DB-IP mỗi tháng. Mặc định tắt, để chạy thử, lab và CI không tự gọi ra Internet;
	// `siemctl install` ghi true và nói rõ (LLD 11d mục 3.5).
	Download bool `koanf:"download"`
	// URL là gốc nơi tải tệp, phải là https.
	URL string `koanf:"url"`
}

// Tên hai tệp DB-IP trong <state_dir>/geoip.
const (
	geoipCityName = "dbip-city-lite.mmdb"
	geoipASNName  = "dbip-asn-lite.mmdb"
)

// GeoIPFiles trả đường dẫn hai tệp GeoIP đang dùng: tệp người vận hành khai, hay tệp mặc định trong <state_dir>/geoip.
// Không có state_dir thì loại chưa khai trả "" (không dùng).
func (c Config) GeoIPFiles() (city, asn string) {
	city, asn = c.Enrich.GeoIP.CityFile, c.Enrich.GeoIP.ASNFile
	if c.StateDir == "" {
		return city, asn
	}
	if city == "" {
		city = filepath.Join(c.StateDir, "geoip", geoipCityName)
	}
	if asn == "" {
		asn = filepath.Join(c.StateDir, "geoip", geoipASNName)
	}
	return city, asn
}

// ManagedGeoIPFiles trả những tệp siem-go được phép tải đè: tệp mặc định trong <state_dir>/geoip mà người vận hành không
// khai thay. Khai city_file hay asn_file là nói "tệp này của tôi", nên loại đó trả "" và không bao giờ bị ghi.
func (c Config) ManagedGeoIPFiles() (city, asn string) {
	city, asn = c.GeoIPFiles()
	if c.Enrich.GeoIP.CityFile != "" {
		city = ""
	}
	if c.Enrich.GeoIP.ASNFile != "" {
		asn = ""
	}
	return city, asn
}

// validate kiểm enrich.geoip.url. Kiểm cả khi download tắt, vì `siemctl content update geoip` vẫn dùng nó. Câu lỗi không
// lặp lại địa chỉ: địa chỉ của một máy chủ riêng có thể mang mật khẩu.
func (g GeoIP) validate() []error {
	u, err := url.Parse(g.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return []error{fmt.Errorf("enrich.geoip.url (SIEM_ENRICH_GEOIP_URL): want https://host/path, without user, query or fragment")}
	}
	return nil
}
