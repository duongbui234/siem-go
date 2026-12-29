package config

import "path/filepath"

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
