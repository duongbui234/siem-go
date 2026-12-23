// Package retention tính mốc hết hạn và cờ thời gian đáng ngờ của một sự kiện theo lớp thời hạn
// của nguồn (LLD 02 mục 3.7).
//
// Hàm thuần, nhận thời điểm qua tham số: kết quả phụ thuộc received_at chứ không phụ thuộc
// lúc Normalizer chạy, nên bản phát lại tính ra đúng mốc cũ (quy-tac-code mục 5).
package retention

import "time"

// futureSkew là độ lệch tối đa của time sau received_at trước khi gắn cờ.
const futureSkew = time.Hour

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

// TimeSuspect báo time lệch quá xa so với received_at: sau hơn 1 giờ, hoặc trước hơn thời gian
// lưu của lớp. Sự kiện vẫn được giữ, chỉ gắn cờ, vì đồng hồ nguồn sai không phải
// lý do bỏ dữ liệu; luật theo lịch chạy theo ingest_time nên vẫn xét các sự kiện này.
func (p Policy) TimeSuspect(eventTime, receivedAt time.Time) bool {
	return eventTime.After(receivedAt.Add(futureSkew)) ||
		eventTime.Before(receivedAt.AddDate(0, 0, -p.RetentionDays))
}

// startOfDay cắt t về 00:00 UTC cùng ngày, để mọi sự kiện nhận trong một ngày hết hạn cùng lúc.
func startOfDay(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}
