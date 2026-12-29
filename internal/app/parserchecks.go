package app

import (
	"context"
	"fmt"
	"time"

	"github.com/duongbui234/siem-go/internal/content"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
)

// Hai việc canh đường chuẩn hoá (LLD 11 mục 3.4). normalizer không chạy việc nền nào, nên jobs nhìn thay nó, từ đúng
// hai chỗ cả hai cùng thấy: bảng parser và topic lỗi.
const (
	parserCheckName  = "parser-check"
	rawDLQCheckName  = "raw-dlq-check"
	parserCheckEvery = time.Minute
	// rawDLQWindow là khoảng nhìn lại: sự cố còn mở chừng nào topic lỗi còn nhận bản ghi trong khoảng này, rồi tự đóng.
	rawDLQWindow = 24 * time.Hour
)

// parserCheck mở một sự cố gấp cho mỗi parser đã lưu mà bản siem-go này không biên dịch được. Lệnh thêm và sửa đã biên
// dịch trước khi ghi, nên chuyện này chỉ xảy ra sau khi đổi phiên bản siem-go hay khi ai đó sửa thẳng database; cả hai
// đều không có ai đang nhìn màn hình để thấy lỗi.
func parserCheck(db content.ReadDB) lease.Job {
	return lease.Job{
		Name: parserCheckName, Period: parserCheckEvery, Retry: parserCheckEvery,
		Run: func(ctx context.Context, _ *lease.Held) (lease.Outcome, error) {
			files, _, err := content.ReadFiles(ctx, db)
			if err != nil {
				return lease.Outcome{}, err
			}
			var out lease.Outcome
			for _, f := range files {
				if err := checkStored(f); err != nil {
					out.Problems = append(out.Problems, lease.Problem{Key: "parser:" + f.Name, Urgent: true, Text: fmt.Sprintf(
						"parser %s không biên dịch được (%v); normalizer giữ bản biên dịch được gần nhất, hoặc đưa dòng vào kho ở dạng "+
							"Base Event khi không có bản nào. Sửa tệp rồi chạy siemctl parser update", f.Name, err)})
				}
			}
			return out, nil
		},
	}
}

// checkStored biên dịch một tệp đã lưu như normalizer làm và trả lỗi, gồm cả lỗi khi id trong tệp khác tên dòng chứa nó
// (chỉ xảy ra khi bảng bị sửa tay).
func checkStored(f content.File) error {
	name, _, err := normalize.CheckParser([]byte(f.Source))
	if err == nil && name != f.Name {
		err = fmt.Errorf("id %q does not match stored name %q", name, f.Name)
	}
	return err
}

// dlqBounds là câu hỏi duy nhất rawDLQCheck đặt cho Kafka; reportingKafka làm được, và bài thử đưa bản giả.
type dlqBounds interface {
	Bounds(ctx context.Context, topic string, since time.Time) (kafkax.Bounds, error)
}

// rawDLQCheck mở một sự cố gấp khi topic lỗi của ingest.raw nhận bản ghi trong rawDLQWindow qua: đó là dòng làm parser
// panic hay envelope không đọc được, và nó không vào kho, nên không tìm kiếm cũng không luật nào thấy. Đếm bằng offset,
// không đọc bản ghi nào, nên nội dung log không đi vào jobs. Kafka không trả lời thì lượt này lỗi và sự cố cũ giữ nguyên.
// now là đồng hồ, để bài thử đẩy nó đi.
func rawDLQCheck(kafka dlqBounds, topic string, now func() time.Time) lease.Job {
	return lease.Job{
		Name: rawDLQCheckName, Period: parserCheckEvery, Retry: parserCheckEvery,
		Run: func(ctx context.Context, _ *lease.Held) (lease.Outcome, error) {
			b, err := kafka.Bounds(ctx, topic, now().Add(-rawDLQWindow))
			if err != nil {
				return lease.Outcome{}, err
			}
			var n int64
			for p, end := range b.End {
				n += end - b.Since[p]
			}
			if n == 0 {
				return lease.Outcome{}, nil
			}
			return lease.Outcome{Problems: []lease.Problem{{Key: "raw-dlq", Urgent: true, Text: fmt.Sprintf(
				"%d dòng log đã vào %s trong %d giờ qua thay vì vào kho: parser panic hoặc bản ghi không đọc được. Log của "+
					"normalizer nói lý do; dòng gốc còn nguyên trong topic", n, topic, int(rawDLQWindow/time.Hour))}}}, nil
		},
	}
}
