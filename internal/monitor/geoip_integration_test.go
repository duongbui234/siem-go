//go:build integration

package monitor_test

import (
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/monitor"
)

// Seam: ReportGeoIP đúng như normalizer (siem_app) gọi, rồi việc `geoip` trong vòng việc nền thật.

// TestGeoIPJob_INV06 đi qua đời một tệp GeoIP: thiếu quá 10 phút, hỏng, co quá nửa, cũ quá 60 ngày, rồi normalizer thôi
// ghi. Mỗi loại tệp có khoá riêng; sự cố không tự đóng đúng lúc normalizer chết (INV-06).
func TestGeoIPJob_INV06(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	job := monitor.GeoIPJob(b.app)
	const day = 24 * time.Hour

	// file dựng tình trạng một tệp đang dùng tốt, dựng cách đây age.
	file := func(db string, age time.Duration) monitor.GeoIPFile {
		return monitor.GeoIPFile{DB: db, Path: "/var/lib/siem-go/geoip/dbip-" + db + "-lite.mmdb", Built: time.Now().Add(-age)}
	}
	// bad là tệp trên đĩa đang có vấn đề problem được lasted; bản trong RAM, nếu có, dựng hôm qua.
	bad := func(db, problem string, lasted time.Duration) monitor.GeoIPFile {
		f := file(db, day)
		f.Problem, f.Since = problem, time.Now().Add(-lasted)
		if problem == "missing" {
			f.Built = time.Time{}
		}
		return f
	}
	report := func(instance string, files ...monitor.GeoIPFile) {
		t.Helper()
		if err := monitor.ReportGeoIP(t.Context(), b.app, instance, files); err != nil {
			t.Fatalf("ReportGeoIP: %v", err)
		}
	}
	texts := map[string]string{}
	step := func(what string, list ...string) {
		t.Helper()
		keys, err := b.run(t, job)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		want(t, what, keys, list...)
		s, err := lease.ReadStatus(t.Context(), b.admin, monitor.GeoIPJobName)
		if err != nil {
			t.Fatal(err)
		}
		clear(texts)
		for _, p := range s.Problems {
			texts[p.Key] = p.Text
		}
	}
	says := func(key string, parts ...string) {
		t.Helper()
		for _, part := range parts {
			if !strings.Contains(texts[key], part) {
				t.Errorf("câu của %s = %q, muốn có %q", key, texts[key], part)
			}
		}
	}

	step("chưa ai ghi")
	report("single", file("city", day), file("asn", day))
	step("cả hai tốt")

	report("single", bad("city", "missing", 9*time.Minute), file("asn", day))
	step("thiếu 9 phút")
	report("single", bad("city", "missing", 11*time.Minute), file("asn", day))
	step("thiếu 11 phút", "geoip-missing:city")
	says("geoip-missing:city", "single", "dbip-city-lite.mmdb", "siemctl content update geoip")

	report("single", file("city", day), bad("asn", "broken", time.Second))
	step("tệp nhà mạng hỏng", "geoip-broken:asn!")
	says("geoip-broken:asn", "hỏng hay sai loại", "giữ bản cũ")
	report("single", file("city", day), bad("asn", "shrunk", time.Second))
	step("tệp nhà mạng co", "geoip-broken:asn!")
	says("geoip-broken:asn", "nhỏ hơn một nửa")

	report("single", file("city", 61*day), file("asn", 59*day))
	step("thành phố cũ 61 ngày", "geoip-old:city")
	says("geoip-old:city", "dựng ngày", "single")

	// normalizer thôi ghi: dòng cuối của nó còn nói thay cho tới khi có người khác ghi.
	report("single", file("city", day), bad("asn", "broken", time.Second))
	b.exec(t, "UPDATE siem.geoip_status SET seen_at = now() - interval '11 minutes'")
	step("normalizer thôi ghi", "geoip-broken:asn!")
	// Đường dẫn dài hơn cột cho phép, cắt giữa một chữ nhiều byte, vẫn ghi được.
	long := file("asn", day)
	long.Path = "/" + strings.Repeat("ữ", 800)
	report("normalizer-2", file("city", day), long)
	step("normalizer mới đang dùng tốt")

	b.exec(t, "UPDATE siem.geoip_status SET seen_at = now() - interval '25 hours' WHERE instance = 'single'")
	step("sau một ngày")
	var left int
	if err := b.admin.QueryRow(t.Context(), "SELECT count(*) FROM siem.geoip_status").Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 2 {
		t.Errorf("còn %d dòng, muốn 2", left)
	}
}
