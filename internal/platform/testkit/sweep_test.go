package testkit

import (
	"testing"
	"time"
)

// Việc dọn rác chỉ được nhận đúng tên của một lượt đã bỏ đi: nhận nhầm là xoá database hay topic của bài đang chạy,
// hay của lab.
func TestStale(t *testing.T) {
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	old := nameAt("test", now.Add(-staleAfter-time.Minute), 0xfedcba987)
	tests := []struct {
		label, name string
		want        bool
	}{
		{"database của lượt bảy giờ trước", old, true},
		{"topic của bản cài e2e cũ", nameAt("e2e", now.Add(-24*time.Hour), 1) + "-ingest.raw.dlq", true},
		{"của lượt đang chạy", nameAt("test", now.Add(-time.Hour), 1), false},
		{"giờ ở tương lai", nameAt("test", now.Add(time.Hour), 1), false},
		{"tên cũ toàn ngẫu nhiên, đọc ra năm 1970", "test_0000000a3f1b9c2d", false},
		{"database của lab", "siem", false},
		{"database thử tay", "siem_demo07", false},
		{"topic của lab", "ingest.raw", false},
		{"topic thử tay", "demo.events.norm", false},
		{"thừa chữ sau mã", old + "x", false},
	}
	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			if got := stale(tt.name, now); got != tt.want {
				t.Errorf("stale(%q) = %v, muốn %v", tt.name, got, tt.want)
			}
		})
	}
	// Tên vừa sinh, soi bằng giờ thật: Name phải đóng đúng giờ mà stale đọc ra.
	if name := Name(t, "test"); stale(name, time.Now()) || !stale(name, time.Now().Add(staleAfter+2*time.Minute)) {
		t.Errorf("Name cho %q: phải còn mới lúc này và thành rác sau %v", name, staleAfter)
	}
}
