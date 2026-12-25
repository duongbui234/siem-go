// Package rawminio cố ý vi phạm luật "chỉ platform/s3x import minio-go": scripts/lint-proof.sh chạy golangci-lint
// trên gói này và đòi nó phải kêu. Không ai import gói này.
package rawminio

import "github.com/minio/minio-go/v7"

var _ minio.ObjectInfo
