package loggen

import (
	"fmt"
	"math/rand/v2"
	"time"
)

// Nginx mô phỏng access log định dạng "combined" (mặc định của nginx và Apache):
//
//	$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"
//	14.161.22.7 - - [25/Nov/2026:09:15:02 +0700] "GET /api/products?page=2 HTTP/1.1" 200 5123 "-" "Mozilla/5.0 ..."
//
// Log web chiếm phần lớn khối lượng của SIEM. Use case bảo mật: phát hiện SQL
// injection, path traversal, quét lỗ hổng, credential stuffing vào /login.
type Nginx struct{}

// Kind trả loại nguồn của bộ sinh.
func (Nginx) Kind() Kind { return KindNginx }

var (
	nginxPaths = []string{
		"/", "/products", "/products?page=2", "/api/products?category=phone",
		"/api/cart", "/api/flash-sales/current", "/static/app.js", "/static/style.css",
		"/images/banner.webp", "/login", "/api/auth/refresh", "/health",
	}
	nginxUserAgents = []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
		"Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36",
		"Googlebot/2.1 (+http://www.google.com/bot.html)",
	}
	nginxReferers = []string{"-", "https://www.google.com/", "https://shop.example.vn/", "https://www.facebook.com/"}
)

// Layout của $time_local: 25/Nov/2026:09:15:02 +0700
const nginxTimeLayout = "02/Jan/2006:15:04:05 -0700"

// Next sinh một bản ghi thường (không thuộc kịch bản) tại thời điểm t.
func (Nginx) Next(t time.Time, tenant string, rng *rand.Rand) Record {
	method := "GET"                              // giá trị ban đầu
	path := oneOf(rng, nginxPaths)               // giả sử chọn "/login"
	if path == "/login" || path == "/api/cart" { // "/login" ⇒ vào nhánh này
		if rng.IntN(2) == 0 { // giả sử rút 0 ⇒ đổi method
			method = "POST" // request sẽ bắt đầu bằng "POST /login"
		}
	}

	status, bytes := 200, 200+rng.IntN(20000) // nếu rút 800 ⇒ status = 200, bytes = 1000
	switch n := rng.IntN(100); {              // giả sử n = 13 ⇒ chỉ chạy case n < 14
	case n < 3:
		status, bytes = 500, 0
	case n < 8:
		status, bytes = 404, 153
	case n < 12:
		status, bytes = 304, 0
	case n < 14:
		status, bytes = 401, 54 // request "POST /login" có status 401 và 54 byte
	}

	return Record{
		Time:     t,
		Tenant:   tenant,
		Host:     hostName(tenant, "web", 1+rng.IntN(3)),
		App:      "nginx",
		Facility: FacilityLocal7,
		Severity: SeverityInfo,
		Kind:     KindNginx,
		Message:  nginxLine(t, externalIP(rng), method, path, status, bytes, oneOf(rng, nginxReferers), oneOf(rng, nginxUserAgents)),
	}
}

// nginxLine dựng một dòng "combined". Dùng chung cho traffic thường và kịch
// bản tấn công web, để hai loại có ĐÚNG cùng định dạng (parser không phân biệt được).
func nginxLine(t time.Time, ip, method, path string, status, bytes int, referer, ua string) string {
	// Với ip = "192.0.2.10", method = "POST", path = "/login", status = 401, bytes = 54:
	return fmt.Sprintf(`%s - - [%s] "%s %s HTTP/1.1" %d %d "%s" "%s"`,
		ip, t.Format(nginxTimeLayout), method, path, status, bytes, referer, ua) // phần request: "POST /login HTTP/1.1" 401 54
}
