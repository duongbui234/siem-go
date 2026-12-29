package config_test

import (
	"path/filepath"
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
