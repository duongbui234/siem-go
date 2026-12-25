package archive

import (
	"context"
	"fmt"
	"time"
)

const (
	// recountEvery là lúc phải đếm lại cả bucket dù lượt trước tốt: quy tắc của bucket vừa xoá tệp hết hạn thì có thêm chỗ, còn thư viện
	// S3 tự gửi lại một tệp thì kho giữ hai bản mà lần cộng dồn chỉ thấy một.
	recountEvery = 24 * time.Hour
	// versionRoom là chỗ chừa cho mã phiên bản trong bản kê: lúc hỏi trần thì kho chưa cấp mã. S3 cho mã dài tối đa 1.024 byte.
	versionRoom = 1024
	// warnPercent là phần của trần mà từ đó phải báo trước. Ở 10% còn lại thì một bản cài đều đặn còn vài tuần để quyết.
	warnPercent = 90
)

// budget giữ cho bucket của bản lưu không bao giờ quá một trần: hỏi trước khi gửi, thiếu chỗ thì không gửi (LLD 05 mục 3.11).
//
// Phải chặn trước chứ không dọn sau được: tệp đã gửi bị khoá 365 ngày, chính khoá của jobs cũng không xoá nổi. Và phải đếm thứ đang
// nằm trên kho chứ không đếm siem.archive_files: lần gửi chết giữa chừng để lại một tệp mà PostgreSQL không biết, nhưng nó vẫn chiếm
// chỗ và vẫn bị khoá như mọi tệp khác.
//
// Liệt kê cả bucket mỗi lượt thì chắc nhất, nhưng một năm là 420.000 tên. Vì vậy chỉ đếm khi có lý do để ngờ, còn lại thì cộng dồn những
// gì chính tiến trình này gửi. Không dùng chung giữa nhiều goroutine được; mỗi lúc chỉ một lượt xuất chạy.
type budget struct {
	store   Store
	max     int64     // byte; 0 là không đặt trần, và khi đó không đếm gì
	used    int64     // byte của mọi phiên bản trong bucket, tính cả lần gửi hỏng
	counted time.Time // lần liệt kê gần nhất; zero là chưa lần nào
}

// refresh chuẩn bị cho một lượt. trusted = false là có thể có thứ trên kho mà tiến trình này không gửi, hay gửi mà không biết kết quả: phải
// liệt kê lại. Liệt kê hỏng thì trả lỗi và lượt dừng: không biết đã dùng bao nhiêu thì không được gửi thêm.
func (b *budget) refresh(ctx context.Context, trusted bool) error {
	if b.max == 0 || trusted && !b.counted.IsZero() && time.Since(b.counted) < recountEvery {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, auditTimeout)
	defer cancel()
	started, used := time.Now(), int64(0)
	for v, err := range b.store.Versions(ctx, "") { // cả bucket, không chỉ Prefix: thứ gì nằm đó cũng tính vào trần
		if err != nil {
			return fmt.Errorf("measure the archive bucket: %w", err)
		}
		used += v.Size
	}
	b.used, b.counted = used, started
	return nil
}

// take xin chỗ cho n byte sắp gửi; không đủ thì trả *fullError và không trừ gì. Trừ trước khi gửi, và không trả lại khi gửi hỏng: kho có thể đã
// nhận xong rồi mạng mới đứt.
func (b *budget) take(n int64) error {
	if b.max == 0 {
		return nil
	}
	if b.used+n > b.max {
		return &fullError{used: b.used, need: n, max: b.max}
	}
	b.used += n
	return nil
}

// fullError là gửi thêm tệp này thì quá trần.
type fullError struct{ used, need, max int64 }

// Error nói đã dùng bao nhiêu và còn cần bao nhiêu.
func (e *fullError) Error() string {
	return fmt.Sprintf("the archive holds %d bytes and the next file needs %d, over archive.max_bytes = %d", e.used, e.need, e.max)
}
