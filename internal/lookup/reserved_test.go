package lookup_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/lookup"
)

// TestPublish_ReservedName: bảng tên first_seen_… bị từ chối trước khi Store chạm cơ sở dữ liệu (ADR-0061), nên Store
// không có kết nối (db nil) cũng trả được lỗi. Tên cột thì không bị cấm.
func TestPublish_ReservedName(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"first_seen_domain", "first_seen_khac"} {
		table, err := lookup.ReadCSV(strings.NewReader("ten,first_seen_at\nexample.test,x\n"), name, lookup.KindDomain)
		if err != nil {
			t.Fatalf("ReadCSV(%q): %v", name, err)
		}
		if _, err := lookup.NewStore(nil, nil).Publish(t.Context(), table); !errors.Is(err, lookup.ErrReservedName) {
			t.Errorf("Publish(%q) = %v, muốn ErrReservedName", name, err)
		}
	}
}
