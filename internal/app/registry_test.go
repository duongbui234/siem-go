package app_test

import (
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/ingest/identity"
	"github.com/duongbui234/siem-go/internal/normalize/catalog"
)

// fullRegistry là tệp nguồn dùng đủ mọi khoá. Thêm khoá mới vào tệp nguồn thì thêm vào đây.
const fullRegistry = `
storage_classes:
  - {storage_class: 1, name: on-ao, retention_days: 7}
sources:
  - source_id: web-01
    kind: linux-syslog
    allowed_channels: [syslog_tls]
    parser: sshd
    timezone: Asia/Ho_Chi_Minh
    max_record_bytes: 2048
    storage_class: 1
    cert_fingerprint_sha256: "FP"
`

// TestRegistry_BothReaders: cửa nhận và normalizer đọc cùng một tệp nguồn bằng hai bộ đọc riêng, vì
// hai target không import nhau (F-01). Cả hai từ chối khoá lạ, nên một khoá chỉ khai ở một bên làm
// target kia không khởi động; bài này bắt chỗ lệch đó trước khi chạy thật. Đặt ở app vì chỉ gói này
// được import cả hai.
func TestRegistry_BothReaders(t *testing.T) {
	t.Parallel()
	doc := []byte(strings.Replace(fullRegistry, "FP", strings.Repeat("a", 64), 1))
	if _, err := identity.ParseYAML(doc); err != nil {
		t.Errorf("cửa nhận: %v", err)
	}
	c, err := catalog.Parse(doc)
	if err != nil {
		t.Fatalf("normalizer: %v", err)
	}
	if _, p, ok := c.Lookup("web-01"); !ok || p.RetentionDays != 7 {
		t.Errorf("normalizer: Lookup(web-01) = %+v, %v; muốn lớp giữ 7 ngày", p, ok)
	}
}
