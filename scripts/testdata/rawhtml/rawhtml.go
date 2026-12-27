// Package rawhtml cố ý vi phạm luật cấm tắt việc thoát ký tự của html/template: scripts/lint-proof.sh chạy
// golangci-lint trên gói này và đòi nó phải kêu. Không ai import gói này; go build, go test và go vet bỏ qua mọi thư
// mục testdata.
package rawhtml

import "html/template"

// trust đưa một chuỗi lạ thẳng vào trang đúng kiểu bị cấm. Không bao giờ được gọi; chỉ cần linter đọc thấy nó.
func trust(s string) template.HTML {
	return template.HTML(s) //nolint:gosec // G203 là đúng; bài này đòi forbidigo bắt, không phải gosec
}

var _ = trust
