// Package tenanttest tạo tenant.ID cho test ở gói khác. Chỉ được import từ tệp _test.go
// (depguard): mã sản phẩm phải lấy tenant từ danh tính đã xác minh (LLD 06-12 mục 1.3).
package tenanttest

import (
	"testing"

	"github.com/duongbui234/mini-siem/internal/tenant"
)

// New trả tenant.ID cho slug s; slug sai thì dừng test ngay.
func New(t testing.TB, s string) tenant.ID {
	t.Helper()
	// Đi qua FromRecordKey thay vì mở một hàm tạo từ chuỗi trong gói tenant,
	// để gói tenant không có cửa nào cho mã sản phẩm tạo ID từ chuỗi tuỳ ý.
	id, err := tenant.FromRecordKey([]byte(s))
	if err != nil {
		t.Fatalf("tenanttest.New(%q): %v", s, err)
	}
	return id
}
