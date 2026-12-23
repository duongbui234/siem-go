// Package nakedclient cố ý vi phạm luật cấm tạo client Kafka trần: scripts/lint-proof.sh chạy
// golangci-lint trên gói này và đòi nó phải kêu. Không ai import gói này; go build, go test và
// go vet bỏ qua mọi thư mục testdata.
package nakedclient

import "github.com/twmb/franz-go/pkg/kgo"

// open tạo client đúng kiểu bị cấm: không qua kafkax hay testkit. Không bao giờ được gọi; chỉ cần
// linter đọc thấy nó.
func open() (*kgo.Client, error) {
	return kgo.NewClient(kgo.SeedBrokers("localhost:19092"))
}

var _ = open
