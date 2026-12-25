// Package retention tính mốc hết hạn của một sự kiện theo lớp thời hạn của nguồn (LLD 02 mục 3.7).
//
// Hàm thuần, nhận thời điểm qua tham số: kết quả phụ thuộc received_at chứ không phụ thuộc
// lúc Normalizer chạy, nên bản phát lại tính ra đúng mốc cũ (quy-tac-code mục 5).
package retention

import "time"

// Policy là lớp thời hạn của một nguồn.
type Policy struct {
	StorageClass  uint32 // 0..7, cột storage_class, một phần của khoá phân vùng
	RetentionDays int    // số ngày giữ, > 0
}

// ExpiresAt = toStartOfDay(received_at) + retention_days + 1 ngày (UTC). Cộng thêm một ngày để
// sự kiện nhận cuối ngày cũng được giữ đủ retention_days.
func (p Policy) ExpiresAt(receivedAt time.Time) time.Time {
	return startOfDay(receivedAt).AddDate(0, 0, p.RetentionDays+1)
}

// startOfDay cắt t về 00:00 UTC cùng ngày, để mọi sự kiện nhận trong một ngày hết hạn cùng lúc.
func startOfDay(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// Days đọc ngược ExpiresAt: sự kiện nhận lúc receivedAt, hết hạn lúc expiresAt, được giữ bao nhiêu
// ngày. Dùng để hỏi kho "log mới nhất đang thật sự giữ bao lâu" rồi so với số đã khai. Đếm theo ngày
// UTC chứ không lấy hiệu hai mốc chia 24 giờ: hiệu đó thay đổi theo giờ nhận trong ngày. Hạn không
// do ExpiresAt tính ra (sớm hơn cả ngày nhận) cho số âm, tức vẫn khác số đã khai.
func Days(receivedAt, expiresAt time.Time) int {
	return int(startOfDay(expiresAt).Sub(startOfDay(receivedAt))/(24*time.Hour)) - 1
}
