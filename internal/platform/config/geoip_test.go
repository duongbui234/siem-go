package config_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/platform/config"
)

// TestGeoIPFiles kiểm đường dẫn hai tệp GeoIP: mặc định trong <state_dir>/geoip, tệp người vận hành khai thắng (bằng YAML
// hay biến môi trường), và không state_dir thì không tự đặt đường dẫn.
func TestGeoIPFiles(t *testing.T) {
	state := filepath.FromSlash("/var/lib/siem-go")
	tests := []struct {
		name      string
		env       []string
		yaml      string
		city, asn string
	}{
		{name: "không state_dir thì không dùng"},
		{
			name: "mặc định trong state_dir",
			yaml: "state_dir: /var/lib/siem-go\n",
			city: filepath.Join(state, "geoip", "dbip-city-lite.mmdb"),
			asn:  filepath.Join(state, "geoip", "dbip-asn-lite.mmdb"),
		},
		{
			name: "tệp riêng trong YAML, loại kia vẫn mặc định",
			yaml: "state_dir: /var/lib/siem-go\nenrich:\n  geoip:\n    city_file: /srv/GeoLite2-City.mmdb\n",
			city: "/srv/GeoLite2-City.mmdb",
			asn:  filepath.Join(state, "geoip", "dbip-asn-lite.mmdb"),
		},
		{
			name: "biến môi trường",
			env:  []string{"SIEM_ENRICH_GEOIP_CITY_FILE=/srv/city.mmdb", "SIEM_ENRICH_GEOIP_ASN_FILE=/srv/asn.mmdb"},
			city: "/srv/city.mmdb",
			asn:  "/srv/asn.mmdb",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := config.Load(tt.env, writeYAML(t, tt.yaml))
			if err != nil {
				t.Fatal(err)
			}
			if city, asn := c.GeoIPFiles(); city != tt.city || asn != tt.asn {
				t.Errorf("GeoIPFiles() = %q, %q; muốn %q, %q", city, asn, tt.city, tt.asn)
			}
		})
	}
}

// TestGeoIPDownload kiểm việc tải: mặc định tắt và nguồn là DB-IP; bật được bằng YAML hay biến môi trường; tệp người vận
// hành khai không bao giờ nằm trong danh sách được ghi đè; địa chỉ không phải https, hay mang mật khẩu, bị từ chối.
func TestGeoIPDownload(t *testing.T) {
	state := filepath.FromSlash("/var/lib/siem-go")
	city, asn := filepath.Join(state, "geoip", "dbip-city-lite.mmdb"), filepath.Join(state, "geoip", "dbip-asn-lite.mmdb")
	const dbip = "https://download.db-ip.com/free"
	tests := []struct {
		name      string
		env       []string
		yaml      string
		download  bool
		url       string
		city, asn string // tệp được ghi đè
		bad       bool
	}{
		{name: "mặc định", yaml: "state_dir: /var/lib/siem-go\n", url: dbip, city: city, asn: asn},
		{
			name:     "bật trong YAML, tệp thành phố là của người vận hành",
			yaml:     "state_dir: /var/lib/siem-go\nenrich:\n  geoip:\n    download: true\n    city_file: /srv/GeoLite2-City.mmdb\n",
			download: true, url: dbip, asn: asn,
		},
		{
			name:     "biến môi trường",
			env:      []string{"SIEM_ENRICH_GEOIP_DOWNLOAD=true", "SIEM_ENRICH_GEOIP_URL=https://mirror.example/geo"},
			download: true, url: "https://mirror.example/geo",
		},
		{name: "http", env: []string{"SIEM_ENRICH_GEOIP_URL=http://mirror.example/geo"}, bad: true},
		{name: "mang mật khẩu", env: []string{"SIEM_ENRICH_GEOIP_URL=https://u:s3cret@mirror.example/geo"}, bad: true},
		{name: "có tham số", env: []string{"SIEM_ENRICH_GEOIP_URL=https://mirror.example/geo?key=s3cret"}, bad: true},
		{name: "rỗng", env: []string{"SIEM_ENRICH_GEOIP_URL="}, bad: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := config.Load(tt.env, writeYAML(t, tt.yaml))
			if tt.bad {
				if err == nil || !strings.Contains(err.Error(), "enrich.geoip.url") || strings.Contains(err.Error(), "s3cret") {
					t.Fatalf("Load = %v; muốn lỗi nêu enrich.geoip.url mà không lộ mật khẩu", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if g := c.Enrich.GeoIP; g.Download != tt.download || g.URL != tt.url {
				t.Errorf("download = %v, url = %q; muốn %v, %q", g.Download, g.URL, tt.download, tt.url)
			}
			if city, asn := c.ManagedGeoIPFiles(); city != tt.city || asn != tt.asn {
				t.Errorf("ManagedGeoIPFiles() = %q, %q; muốn %q, %q", city, asn, tt.city, tt.asn)
			}
		})
	}
}
