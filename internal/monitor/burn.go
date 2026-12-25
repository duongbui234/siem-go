package monitor

import (
	"fmt"
	"time"

	"github.com/duongbui234/siem-go/internal/lease"
)

// Tệp này đổi kết quả của các sự kiện thử thành sự cố, theo tốc độ tiêu ngân sách lỗi (LLD 06 mục 3.3). Hàm thuần, không đọc đồng hồ và không chạm PostgreSQL.
//
// Đích 99,9% nghĩa là được phép hỏng 0,1%: đó là ngân sách. "Tiêu nhanh gấp 14,4 lần" nghĩa là cứ thế này thì hai ngày hết ngân sách của 28 ngày. Báo theo tốc độ thay vì theo số lần hỏng: hỏng hết thì biết sau một
// phút, hỏng lẻ tẻ mà kéo dài thì biết sau vài giờ, còn một lần hỏng lẻ thì không ai phải dậy.

const (
	// bucketSize là cỡ một thùng của probe_buckets.
	bucketSize = 5 * time.Minute
	// Ngân sách lỗi của hai đích: NFR-19 (nhận log 99,9%) và NFR-03 (99% tìm thấy trong 60 giây).
	refusedBudget = 0.001
	lateBudget    = 0.01
	// Ít mẫu hay ít lần hỏng hơn ngần này thì tỉ lệ chỉ là nhiễu: siem-go vừa bật, hay một yêu cầu rớt.
	minSamples = 30
	minBad     = 5
)

// speeds là hai cặp cửa sổ của Google (SRE Workbook, chương 5). Cửa sổ dài nói chuyện này có đáng kể không, cửa sổ ngắn nói nó còn đang xảy ra không: thiếu cái sau thì sự cố còn mở cả giờ sau khi đã hết.
var speeds = []struct {
	long, short time.Duration
	times       float64
}{
	{time.Hour, 5 * time.Minute, 14.4},
	{6 * time.Hour, 30 * time.Minute, 6},
}

// Bucket là kết quả các sự kiện thử gửi trong 5 phút từ Start.
type Bucket struct {
	Start   time.Time
	Sent    int
	Refused int // cửa nhận không trả 200
	Late    int // đã nhận, mà 60 giây sau chưa tìm thấy trong kho
}

// tally là tổng của vài thùng, xét theo một kiểu hỏng.
type tally struct{ sent, bad int }

// add cộng một thùng; bad chọn kiểu hỏng.
func (t tally) add(b Bucket, bad func(Bucket) int) tally {
	return tally{t.sent + b.Sent, t.bad + bad(b)}
}

// rate là tỉ lệ hỏng; chưa có mẫu nào thì 0.
func (t tally) rate() float64 {
	if t.sent == 0 {
		return 0
	}
	return float64(t.bad) / float64(t.sent)
}

// burnProblems trả sự cố cho mỗi đích đang bị tiêu quá nhanh lúc now, từ các thùng của ít nhất sáu giờ qua. Cửa sổ ngắn tính tròn theo thùng, nên năm phút thật ra là năm tới mười phút.
func burnProblems(history []Bucket, now time.Time) []lease.Problem {
	var out []lease.Problem
	for _, goal := range []struct {
		key, text string
		budget    float64
		bad       func(Bucket) int
	}{
		{"ingest-failing", "nhận log hỏng: %d trên %d sự kiện thử trong %s qua không được nhận; nguồn thật cũng đang bị từ chối", refusedBudget, func(b Bucket) int { return b.Refused }},
		{"search-late", "log vào kho trễ: %d trên %d sự kiện thử trong %s qua chưa tìm thấy sau 60 giây", lateBudget, func(b Bucket) int { return b.Late }},
	} {
		for _, s := range speeds {
			long, short := sum(history, now, s.long, goal.bad), sum(history, now, s.short, goal.bad)
			if long.sent < minSamples || long.bad < minBad || long.rate() < s.times*goal.budget || short.rate() < s.times*goal.budget {
				continue
			}
			window := "một giờ"
			if s.long > time.Hour {
				window = "sáu giờ"
			}
			out = append(out, lease.Problem{Key: goal.key, Urgent: true, Text: fmt.Sprintf(goal.text, long.bad, long.sent, window)})
			break
		}
	}
	return out
}

// sum cộng các thùng chạm vào khoảng window trước now.
func sum(history []Bucket, now time.Time, window time.Duration, bad func(Bucket) int) tally {
	from := now.Add(-window).Truncate(bucketSize)
	var t tally
	for _, b := range history {
		if !b.Start.Before(from) {
			t = t.add(b, bad)
		}
	}
	return t
}
