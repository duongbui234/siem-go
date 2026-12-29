//go:build integration

package storage_test

import (
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// ClickHouse chỉ được giữ ba bảng log về chính nó, mỗi bảng có hạn (deploy/clickhouse/config.d/siem.xml). Thiếu hạn
// thì đĩa đầy dần mà không ai nhắc, tới khi siem-go ngừng nhận log: đã đo 1,9 GB bảng log cho 185 MB sự kiện sau bốn
// ngày. Bản ClickHouse mới bật thêm một bảng log thì bài này đỏ và chỉ tên nó. Thêm một bảng được giữ thì sửa cả danh
// sách ở đây lẫn ở deploy/single/up.sh, chỗ xoá mọi bảng log còn lại của bản cài cũ. Lab dựng trước khi có hạn còn giữ
// bảng cũ: `make lab-down` rồi `make lab-up`.
func TestClickHouse_SystemLogsExpire(t *testing.T) {
	// FLUSH LOGS tạo mọi bảng log đang bật, kể cả bảng chưa có dòng nào.
	testkit.ClickHouseExec(t, "SYSTEM FLUSH LOGS")
	out := testkit.ClickHouseExec(t, `SELECT name FROM system.tables
		WHERE database = 'system' AND match(name, '_log(_[0-9]+)?$') AND engine LIKE '%MergeTree'
			AND (name NOT IN ('crash_log', 'part_log', 'query_log') OR position(engine_full, ' TTL ') = 0)
		ORDER BY name`)
	if names := strings.Fields(out); len(names) > 0 {
		t.Errorf("bảng log của ClickHouse không nằm trong danh sách giữ, hay không có hạn: %v", names)
	}
}
