// Package config nhúng dữ liệu cấu hình đi kèm repo vào binary. Hiện chỉ có danh sách bí mật đã công
// khai; phần đọc cấu hình lúc chạy nằm ở internal/platform/config.
package config

import (
	_ "embed" // nhúng known-public-secrets.txt
	"strings"
)

//go:embed known-public-secrets.txt
var knownPublicSecrets string

// PublicSecrets trả các bí mật đã nằm công khai trong repo (mật khẩu lab, token ví dụ), mỗi phần tử một
// giá trị, theo thứ tự trong tệp; dòng trống và dòng bắt đầu bằng # bị bỏ. Phần đọc cấu hình so với danh
// sách này để bản cài thật không chạy bằng mật khẩu mà ai đọc repo cũng biết.
func PublicSecrets() []string {
	var out []string
	for line := range strings.Lines(knownPublicSecrets) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out
}
