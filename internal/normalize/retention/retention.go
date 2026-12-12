// Package retention tính lớp lưu trữ, mốc chuyển sang đĩa lạnh, mốc hết hạn và cờ thời gian
// đáng ngờ của một sự kiện theo gói của tenant (06-5 mục 2.5, HLD mục 2).
//
// Hàm thuần, nhận thời điểm qua tham số: kết quả phụ thuộc received_at chứ không phụ thuộc
// lúc Normalizer chạy, nên bản phát lại tính ra đúng mốc cũ (quy-tac-code mục 5).
package retention

import "time"

// futureSkew là độ lệch tối đa của time sau received_at trước khi gắn cờ (HLD mục 2).
const futureSkew = time.Hour

// Policy là gói lưu trữ của tenant (registry.storage_classes, 06-4 mục 5).
type Policy struct {
	StorageClass  uint32 // 0..7, cột storage_class
	HotDays       int    // số ngày trên đĩa nóng, > 0
	RetentionDays int    // tổng số ngày giữ, ≥ HotDays
}

// ColdAt = toStartOfDay(received_at) + hot_days + 1 ngày (UTC). Cộng thêm một ngày để cả
// ngày cuối cùng của khoảng nóng vẫn ở đĩa nóng, khớp TTL theo ngày của phân vùng.
func (p Policy) ColdAt(receivedAt time.Time) time.Time {
	return startOfDay(receivedAt).AddDate(0, 0, p.HotDays+1)
}

// ExpiresAt = toStartOfDay(received_at) + retention_days + 1 ngày (UTC).
func (p Policy) ExpiresAt(receivedAt time.Time) time.Time {
	return startOfDay(receivedAt).AddDate(0, 0, p.RetentionDays+1)
}

// TimeSuspect báo time lệch quá xa so với received_at: sau hơn 1 giờ, hoặc trước hơn thời gian
// lưu của gói (HLD mục 2). Sự kiện vẫn được giữ, chỉ gắn cờ, vì đồng hồ nguồn sai không phải
// lý do bỏ dữ liệu; luật theo lịch chạy theo ingest_time nên vẫn xét các sự kiện này.
func (p Policy) TimeSuspect(eventTime, receivedAt time.Time) bool {
	return eventTime.After(receivedAt.Add(futureSkew)) ||
		eventTime.Before(receivedAt.AddDate(0, 0, -p.RetentionDays))
}

func startOfDay(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}
