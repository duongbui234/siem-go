package live

import "time"

const (
	// shrinkWait là quãng phải đọc được liền mạch rồi mới tin một con số nhỏ hơn. Bằng expiry: sau chừng đó, bản nào
	// còn sống cũng đã kịp ghi nhịp, nên thiếu ai là người đó đã dừng.
	shrinkWait = expiry
	// maxGap là khoảng xa nhất giữa hai lần đọc còn coi là liền mạch. Hai nhịp cách nhau 5 giây, mỗi nhịp dài nhất 4 giây,
	// nên lúc bình thường không quá 9.
	maxGap = 12 * time.Second
)

// tally quyết định mỗi target đang có mấy bản sống, từ các lần đếm. Đây là phần thuật toán của Counter: hàm thuần, không
// đồng hồ, không I/O. Chỉ goroutine của Counter.Run dùng.
//
// Luật: tăng thì nhận ngay, giảm thì phải đọc liền mạch đủ shrinkWait. Đếm thừa chỉ làm một nguồn được nhận ít hơn hay hàng
// đợi dừng sớm hơn; đếm thiếu thì nguồn được nhận dư và Kafka có thể xoá phần chưa đọc. PostgreSQL vừa sống lại là lúc dễ
// đếm thiếu nhất: nhịp đầu tiên chỉ thấy chính mình.
//
// Liền mạch đo bằng giờ của PostgreSQL, không phải của tiến trình: máy bị ngủ thì đồng hồ đơn điệu của Go trên Linux cũng
// dừng, nên tiến trình không thấy mình vừa vắng mặt, còn giờ PostgreSQL thì hở ra đúng quãng đó.
type tally struct {
	n           [targets]int
	since, last time.Time // đầu chuỗi đọc liền mạch và lần đọc cuối, giờ PostgreSQL; since rỗng là chuỗi đã đứt
}

// fail ghi nhận một nhịp hỏng: các số giữ nguyên, chuỗi đứt.
func (t *tally) fail() { t.since = time.Time{} }

// observe ghi nhận một nhịp thành công: now là giờ PostgreSQL, counts là số dòng còn hạn của từng target. Một khoảng hở quá
// maxGap hay giờ chạy lùi cũng làm đứt chuỗi, dù không nhịp nào báo lỗi.
func (t *tally) observe(now time.Time, counts [targets]int) {
	if gap := now.Sub(t.last); t.since.IsZero() || gap < 0 || gap > maxGap {
		t.since = now
	}
	t.last = now
	steady := now.Sub(t.since) >= shrinkWait
	for i, c := range counts {
		c = max(c, 1) // không bao giờ 0: người hỏi chia cho số này, và chính họ đang sống
		if c > t.n[i] || steady {
			t.n[i] = c
		}
	}
}
