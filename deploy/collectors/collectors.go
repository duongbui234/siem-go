// Package collectors nhúng bốn tệp cấu hình mẫu của rsyslog, Vector, Fluent Bit và OpenTelemetry Collector vào
// binary (LLD 10 mục 3.12). Trang nguồn hiện đúng những tệp này, và bài e2e chạy đúng những tệp này với collector
// thật (TestE2E_Collectors), nên chữ người dùng chép từ trang là chữ đã thử.
//
// Gói chỉ chứa dữ liệu, không import gói nào của siem-go: nằm cạnh tệp mẫu vì go:embed không đọc được thư mục cha.
package collectors

import (
	"embed"
	"regexp"
)

//go:embed rsyslog.conf vector.yaml fluent-bit.yaml otelcol.yaml
var files embed.FS

const (
	// Host là chỗ giữ trong tệp mẫu cho tên hay địa chỉ máy chạy siem-go: người dùng đổi nó trước khi chạy.
	Host = "MAY-SIEM-GO"
	// Port là cổng nhận mặc định, viết sẵn trong tệp mẫu (ingest.http_addr).
	Port = "8444"
)

// Sample là một tệp cấu hình mẫu.
type Sample struct {
	Title   string // tên hiện cho người đọc
	File    string // tên tệp trong deploy/collectors
	Secret  string // tệp bí mật mà mẫu đọc, quyền 0600
	Content string // nguyên tệp
	// Image là image đã thử, có tag và digest. Đọc từ dòng "image …" ở đầu tệp, nên phiên bản ghi trong mẫu và
	// phiên bản bài e2e chạy không thể lệch nhau.
	Image string
}

// imageLine bắt tham chiếu image có digest trong phần đầu của một tệp mẫu.
var imageLine = regexp.MustCompile(`image (\S+@sha256:[0-9a-f]{64})`)

// Samples trả bốn mẫu theo thứ tự hiện trên trang. Mỗi lần gọi trả một slice mới. Tệp nhúng sẵn nên không có lỗi
// lúc chạy; tệp thiếu dòng image là lỗi lập trình, TestSamples bắt nó trong `make check`.
func Samples() []Sample {
	//nolint:gosec // G101: trường Secret là đường dẫn của tệp token trên máy gửi, không phải token
	out := []Sample{
		{Title: "rsyslog", File: "rsyslog.conf", Secret: "/etc/siem-go/rsyslog.env"},
		{Title: "Vector", File: "vector.yaml", Secret: "/etc/siem-go/token"},
		{Title: "Fluent Bit", File: "fluent-bit.yaml", Secret: "/etc/siem-go/token"},
		{Title: "OpenTelemetry Collector", File: "otelcol.yaml", Secret: "/etc/siem-go/token"},
	}
	for i := range out {
		content, err := files.ReadFile(out[i].File)
		if err != nil {
			panic(err) // tên tệp là hằng ở trên
		}
		out[i].Content = string(content)
		if m := imageLine.FindStringSubmatch(out[i].Content); m != nil {
			out[i].Image = m[1]
		}
	}
	return out
}
