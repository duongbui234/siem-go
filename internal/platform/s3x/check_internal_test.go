package s3x

import (
	"strings"
	"testing"

	"github.com/minio/minio-go/v7"
)

// TestWeaknesses_T34: mọi chỗ yếu của một bucket được nêu cùng lúc, để người vận hành sửa một lượt, và mốc 365
// ngày tính đúng ở hai bên.
func TestWeaknesses_T34(t *testing.T) {
	t.Parallel()
	good := lockRule{on: true, mode: minio.Governance, days: 365}
	for _, tt := range []struct {
		name       string
		versioning string
		lock       lockRule
		want       []string // một đoạn của từng lý do, theo thứ tự; rỗng là dùng được
	}{
		{"đủ", "Enabled", good, nil},
		{"compliance chặt hơn, cũng nhận", "Enabled", lockRule{on: true, mode: minio.Compliance, days: 400}, nil},
		{"thiếu một ngày", "Enabled", lockRule{on: true, mode: minio.Governance, days: 364}, []string{"364 days"}},
		{"khoá bật mà không có hạn mặc định", "Enabled", lockRule{on: true}, []string{"no default retention"}},
		{"kiểu khoá lạ", "Enabled", lockRule{on: true, mode: "TẠM", days: 400}, []string{"no default retention"}},
		{"có phiên bản, không khoá", "Enabled", lockRule{}, []string{"object lock is not enabled"}},
		{"ngừng giữ phiên bản", "Suspended", good, []string{"versioning is not enabled"}},
		{"bucket trần", "", lockRule{}, []string{"versioning is not enabled", "object lock is not enabled"}},
	} {
		got := weaknesses(tt.versioning, tt.lock)
		if len(got) != len(tt.want) {
			t.Errorf("%s: %q, muốn %d lý do", tt.name, got, len(tt.want))
			continue
		}
		for i, w := range tt.want {
			if !strings.Contains(got[i], w) {
				t.Errorf("%s: lý do %d = %q, muốn có %q", tt.name, i, got[i], w)
			}
		}
	}
}
