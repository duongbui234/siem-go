//go:build ignore

// Lệnh genworld đổi đường biên nước của Natural Earth thành world110.txt mà trang bản đồ nhúng (LLD 11b mục 3.6):
//
//	go run internal/web/genworld.go ne_110m_admin_0_countries.geojson > internal/web/world110.txt
//
// Nguồn: https://github.com/nvkelso/natural-earth-vector, thẻ v5.1.2, tệp geojson/ne_110m_admin_0_countries.geojson,
// phạm vi công cộng (naturalearthdata.com/about/terms-of-use). Chạy tay khi đổi phiên bản dữ liệu; build của siem-go
// không tải gì.
package main

import (
	"bufio"
	"cmp"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
)

// feature là phần của một nước trong GeoJSON mà lệnh dùng.
type feature struct {
	Properties struct {
		ISO    string `json:"ISO_A2_EH"`
		NameVI string `json:"NAME_VI"`
		Name   string `json:"NAME"`
	} `json:"properties"`
	Geometry struct {
		Type        string          `json:"type"`
		Coordinates json.RawMessage `json:"coordinates"`
	} `json:"geometry"`
}

// main đọc tệp GeoJSON ở đối số đầu và in world110.txt ra stdout. Lỗi thì in ra stderr và thoát mã 1.
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "genworld:", err)
		os.Exit(1)
	}
}

// run làm việc của main và trả lỗi thay vì thoát.
func run() error {
	if len(os.Args) != 2 {
		return fmt.Errorf("usage: genworld <geojson>")
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		return err
	}
	var doc struct {
		Features []feature `json:"features"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	// Xếp theo mã rồi tên để chạy lại ra đúng tệp đó.
	slices.SortFunc(doc.Features, func(a, b feature) int {
		return cmp.Or(strings.Compare(a.Properties.ISO, b.Properties.ISO), strings.Compare(a.Properties.Name, b.Properties.Name))
	})
	w := bufio.NewWriter(os.Stdout)
	fmt.Fprintln(w, "# Sinh bởi internal/web/genworld.go từ Natural Earth v5.1.2 ne_110m_admin_0_countries (phạm vi công cộng).")
	fmt.Fprintln(w, "# Mỗi dòng: mã ISO 3166-1 alpha-2 (- là không có), tên, đường vẽ SVG với x là kinh độ, y là âm vĩ độ.")
	for _, f := range doc.Features {
		code := f.Properties.ISO
		if code == "-99" {
			code = "-"
		}
		if code == "AQ" {
			continue // Nam Cực: không có nguồn log nào ở đó, mà chiếm cả đáy bản đồ
		}
		d, err := path(f.Geometry.Type, f.Geometry.Coordinates)
		if err != nil {
			return fmt.Errorf("%s: %w", f.Properties.Name, err)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", code, cmp.Or(f.Properties.NameVI, f.Properties.Name), d)
	}
	return w.Flush()
}

// path đổi một Polygon hay MultiPolygon thành thuộc tính d của SVG: mỗi vòng "M x y x y …Z", làm tròn 0,1 độ.
func path(kind string, raw json.RawMessage) (string, error) {
	var polygons [][][][2]float64
	switch kind {
	case "Polygon":
		var p [][][2]float64
		if err := json.Unmarshal(raw, &p); err != nil {
			return "", err
		}
		polygons = append(polygons, p)
	case "MultiPolygon":
		if err := json.Unmarshal(raw, &polygons); err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("unknown geometry %q", kind)
	}
	var b strings.Builder
	for _, p := range polygons {
		for _, ring := range p {
			var points []string
			for _, c := range ring {
				pt := number(c[0]) + " " + number(-c[1])
				if len(points) == 0 || points[len(points)-1] != pt {
					points = append(points, pt)
				}
			}
			if len(points) > 1 && points[0] == points[len(points)-1] {
				points = points[:len(points)-1] // Z tự đóng vòng
			}
			if len(points) < 3 {
				continue
			}
			b.WriteByte('M')
			b.WriteString(strings.Join(points, " "))
			b.WriteByte('Z')
		}
	}
	if b.Len() == 0 {
		return "", fmt.Errorf("no ring is large enough to draw")
	}
	return b.String(), nil
}

// number viết v làm tròn một chữ số, bỏ ".0".
func number(v float64) string {
	r := math.Round(v*10) / 10
	if r == 0 {
		r = 0 // đổi -0 thành 0
	}
	return strconv.FormatFloat(r, 'f', -1, 64)
}
