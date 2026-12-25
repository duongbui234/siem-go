// Package retention là quy tắc về hạn giữ log: một sự kiện hết hạn lúc nào (LLD 02 mục 3.7), và kho có
// đang giữ đúng số ngày đã khai không (LLD 05 mục 3.13). Hai nửa nằm cạnh nhau để cách tính và cách kiểm
// không lệch nhau.
//
// Hàm thuần, nhận thời điểm qua tham số: kết quả phụ thuộc received_at chứ không phụ thuộc lúc
// Normalizer chạy, nên bản phát lại tính ra đúng mốc cũ (quy-tac-code mục 5).
package retention

import (
	"fmt"
	"maps"
	"slices"
	"time"
)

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

// CheckJob là tên việc nền so hai nửa đó mỗi ngày, trong siem.job_state: jobs đăng ký nó, siemctl đọc
// trạng thái của nó.
const CheckJob = "retention-check"

// ExpiresTTL là biểu thức TTL mà bảng events phải mang: mỗi dòng hết hạn đúng lúc ghi trong nó
// (LLD 02 mục 4.1). Khác nó thì hạn đã khai không còn là hạn thật.
const ExpiresTTL = "expires_at"

// settle là khoảng sau khi đổi hạn mà log nhận vào chưa được xét: normalizer nhận hạn mới trong 10 giây,
// nhưng có thể đang chạy bằng bản chụp cũ khi PostgreSQL chập chờn.
const settle = time.Hour

// Declared là hạn đã khai của một lớp, trong siem.storage_classes.
type Declared struct {
	Days      int
	ChangedAt time.Time // lần đổi cuối bằng siemctl; sửa tay bằng psql thì giờ này đứng yên
}

// Row là hai mốc của một dòng trong kho.
type Row struct {
	ReceivedAt time.Time
	ExpiresAt  time.Time
}

// Days là số ngày dòng này chắc chắn được giữ: đọc ngược ExpiresAt. Đếm theo ngày UTC chứ không lấy
// hiệu hai mốc chia 24 giờ, vì hiệu đó thay đổi theo giờ nhận trong ngày. Hạn không do ExpiresAt tính ra
// (sớm hơn cả ngày nhận) cho số âm, tức vẫn khác mọi số đã khai.
func (r Row) Days() int {
	return int(startOfDay(r.ExpiresAt).Sub(startOfDay(r.ReceivedAt))/(24*time.Hour)) - 1
}

// Kept là hạn giữ mà kho đang thật sự áp dụng, đọc từ chính dữ liệu và lược đồ, không từ cấu hình.
type Kept struct {
	TTL    string      // biểu thức TTL của bảng; rỗng khi bảng không có TTL
	Newest map[int]Row // dòng nhận sau cùng của từng lớp; lớp chưa có dòng nào thì không có mặt
}

// Drift là một chỗ kho không làm đúng như đã khai. Key ổn định qua các lần kiểm.
type Drift struct {
	Key  string
	Text string
}

// Check so hạn đã khai với hạn thật và trả mọi chỗ lệch (ca nano số 6): TTL của bảng không phải
// ExpiresTTL, hay dòng mới nhất của một lớp mang số ngày khác số đã khai. Dòng nhận trước lúc đổi hạn
// một giờ trở về trước giữ hạn cũ một cách hợp lệ, nên không xét; nhờ vậy lớp vừa đổi, hay đã đổi mà
// chưa có log mới, không báo nhầm.
func Check(declared map[int]Declared, kept Kept) []Drift {
	var out []Drift
	switch kept.TTL {
	case ExpiresTTL:
	case "":
		out = append(out, Drift{Key: "retention-ttl", Text: "bảng events không có TTL: log không bao giờ tự hết hạn"})
	default:
		out = append(out, Drift{Key: "retention-ttl", Text: fmt.Sprintf("TTL của bảng events là %q, không phải %q: log hết hạn sai ngày", kept.TTL, ExpiresTTL)})
	}
	for _, class := range slices.Sorted(maps.Keys(kept.Newest)) {
		row := kept.Newest[class]
		key := fmt.Sprintf("retention-class-%d", class)
		want, ok := declared[class]
		switch {
		case !ok:
			out = append(out, Drift{Key: key, Text: fmt.Sprintf("lớp %d có log mà chưa được khai", class)})
		case row.ReceivedAt.Before(want.ChangedAt.Add(settle)):
		case row.Days() != want.Days:
			out = append(out, Drift{Key: key, Text: fmt.Sprintf("lớp %d khai %d ngày, log mới nhất giữ %d ngày", class, want.Days, row.Days())})
		}
	}
	return out
}
