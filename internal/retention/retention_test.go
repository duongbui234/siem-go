package retention

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// TestRow_DaysReversesExpiresAt: Days đọc ngược đúng số ngày mà ExpiresAt đã cộng, ở mọi giờ trong ngày.
// Nửa đêm và mili giây cuối ngày là hai ca mà cách lấy hiệu hai mốc chia 24 giờ ra hai số khác nhau.
func TestRow_DaysReversesExpiresAt(t *testing.T) {
	t.Parallel()
	day := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	for _, at := range []time.Time{
		day,
		day.Add(10 * time.Hour),
		day.Add(24*time.Hour - time.Millisecond),
		day.Add(3 * time.Hour).In(time.FixedZone("+07", 7*3600)), // cùng thời điểm, khác múi giờ
	} {
		for _, days := range []int{7, 90, 10000} {
			row := Row{ReceivedAt: at, ExpiresAt: Policy{RetentionDays: days}.ExpiresAt(at)}
			if got := row.Days(); got != days {
				t.Errorf("nhận lúc %s, giữ %d ngày: Days = %d", at, days, got)
			}
		}
	}
	if got := (Row{ReceivedAt: day.Add(time.Hour), ExpiresAt: day}).Days(); got != -1 {
		t.Errorf("hạn trước giờ nhận: Days = %d, muốn -1", got)
	}
}

// TestCheck_Nano6: mỗi chỗ kho không làm đúng như đã khai là một sự cố có khoá riêng, và những ca lệch hợp
// lệ (vừa đổi hạn, đổi rồi mà chưa có log mới, lớp chưa có log) thì không báo.
func TestCheck_Nano6(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	long := now.Add(-30 * 24 * time.Hour)
	row := func(at time.Time, days int) Row {
		return Row{ReceivedAt: at, ExpiresAt: Policy{RetentionDays: days}.ExpiresAt(at)}
	}
	for _, tt := range []struct {
		name     string
		declared map[int]Declared
		kept     Kept
		want     []Drift
	}{
		{
			name:     "khớp",
			declared: map[int]Declared{0: {90, long}, 2: {30, long}},
			kept:     Kept{TTL: ExpiresTTL, Newest: map[int]Row{0: row(now, 90)}},
		},
		{
			name:     "vừa rút 59 phút trước, log mới nhất còn hạn cũ",
			declared: map[int]Declared{0: {30, now.Add(-59 * time.Minute)}},
			kept:     Kept{TTL: ExpiresTTL, Newest: map[int]Row{0: row(now, 90)}},
		},
		{
			name:     "rút tuần trước, từ đó chưa có log nào",
			declared: map[int]Declared{0: {30, now.Add(-7 * 24 * time.Hour)}},
			kept:     Kept{TTL: ExpiresTTL, Newest: map[int]Row{0: row(now.Add(-8*24*time.Hour), 90)}},
		},
		{
			name:     "rút 61 phút trước mà log mới vẫn mang hạn cũ",
			declared: map[int]Declared{0: {30, now.Add(-61 * time.Minute)}},
			kept:     Kept{TTL: ExpiresTTL, Newest: map[int]Row{0: row(now, 90)}},
			want:     []Drift{{"retention-class-0", "lớp 0 khai 30 ngày, log mới nhất giữ 90 ngày"}},
		},
		{
			name:     "bảng mất TTL, và lớp 3 có log mà chưa khai",
			declared: map[int]Declared{0: {90, long}},
			kept:     Kept{Newest: map[int]Row{3: row(now, 90), 0: row(now, 90)}},
			want: []Drift{
				{"retention-ttl", "bảng events không có TTL: log không bao giờ tự hết hạn"},
				{"retention-class-3", "lớp 3 có log mà chưa được khai"},
			},
		},
		{
			name: "TTL bị đổi",
			kept: Kept{TTL: "received_at + toIntervalDay(3)"},
			want: []Drift{{"retention-ttl", `TTL của bảng events là "received_at + toIntervalDay(3)", không phải "expires_at": log hết hạn sai ngày`}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if diff := cmp.Diff(tt.want, Check(tt.declared, tt.kept)); diff != "" {
				t.Errorf("Check (-muốn +được):\n%s", diff)
			}
		})
	}
}
