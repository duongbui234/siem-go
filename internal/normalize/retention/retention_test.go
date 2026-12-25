package retention

import (
	"testing"
	"time"
)

// TestDays_ReversesExpiresAt: Days đọc ngược đúng số ngày mà ExpiresAt đã cộng, ở mọi giờ trong ngày.
// Nửa đêm và mili giây cuối ngày là hai ca mà cách lấy hiệu hai mốc chia 24 giờ ra hai số khác nhau.
func TestDays_ReversesExpiresAt(t *testing.T) {
	t.Parallel()
	day := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	for _, at := range []time.Time{
		day,
		day.Add(10 * time.Hour),
		day.Add(24*time.Hour - time.Millisecond),
		day.Add(3 * time.Hour).In(time.FixedZone("+07", 7*3600)), // cùng thời điểm, khác múi giờ
	} {
		for _, days := range []int{7, 90, 10000} {
			if got := Days(at, Policy{RetentionDays: days}.ExpiresAt(at)); got != days {
				t.Errorf("nhận lúc %s, giữ %d ngày: Days = %d", at, days, got)
			}
		}
	}
	if got := Days(day.Add(time.Hour), day); got != -1 {
		t.Errorf("hạn trước giờ nhận: Days = %d, muốn -1", got)
	}
}
