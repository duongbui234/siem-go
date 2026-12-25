// Package rawrecord cố ý vi phạm luật "chỉ kafkax import franz-go": scripts/lint-proof.sh chạy
// golangci-lint trên gói này và đòi nó phải kêu. Nó không tạo client nào, vì đó là luật khác; cái
// phải bị bắt ở đây là chính dòng import. Không ai import gói này.
package rawrecord

import "github.com/twmb/franz-go/pkg/kgo"

var _ kgo.Record
