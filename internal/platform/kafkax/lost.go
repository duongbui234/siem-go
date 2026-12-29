package kafkax

import (
	"strconv"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
)

// Tệp này nhận ra phần Kafka đã xoá trước khi nhóm kịp đọc (LLD 12 mục 3.9). Kafka xoá theo hạn hay theo dung lượng mà
// không báo cho ai: client chỉ thấy offset nhảy, rồi đọc tiếp như thường. Với matcher và bộ đọc topic alert, phần nhảy
// qua là sự kiện chưa luật nào xét và cảnh báo không bao giờ ra, nên phải nói ra (INV-06).
//
// Không bắt được khi nhóm không còn offset nào (nghỉ quá offsets.retention.minutes, mặc định 7 ngày): lúc đó không có
// gì để so (TD-85). Giả định mỗi offset của topic là một bản ghi, đúng khi không dùng giao dịch hay compaction.

// Lost là một đoạn của một partition mất trước khi nhóm kịp đọc.
type Lost struct {
	Topic     string
	Partition int32
	Records   int64 // số bản ghi đã mất
	// From là giờ của bản ghi cuối đã xử lý trước đoạn mất, lấy từ metadata của commit (Processed); zero khi commit không
	// mang giờ, ví dụ offset do công cụ ngoài đặt. To là giờ của bản ghi đầu còn lại.
	From, To time.Time
}

// TakeLost trả những đoạn mất mà các lần Poll từ lần gọi trước đã thấy, rồi quên chúng. Gọi từ goroutine đọc, sau Poll
// và trước khi commit lô: đoạn mất nằm ngay trước lô vừa đọc, nên ghi được nó rồi mới commit thì chết giữa chừng lần
// sau vẫn thấy lại.
func (c *Consumer) TakeLost() []Lost {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.lost
	c.lost = nil
	return out
}

// noteOffsets so offset đầu của mỗi partition trong fetches với chỗ client đang chờ đọc, ghi đoạn bị nhảy qua vào
// c.lost, rồi dời chỗ chờ tới sau bản ghi cuối. Chỗ chờ đến từ nhóm lúc được giao partition (onOffsetsFetched), rồi theo
// bản ghi đã đưa ra chứ không theo commit: người gọi có thể gom nhiều lần đọc mới commit, hay commit hỏng, và khi đó
// offset đã commit đứng sau chỗ đang đọc.
func (c *Consumer) noteOffsets(fetches kgo.Fetches) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fetches.EachPartition(func(p kgo.FetchTopicPartition) {
		if len(p.Records) == 0 {
			return
		}
		key := topicPartition{p.Topic, p.Partition}
		first, last := p.Records[0], p.Records[len(p.Records)-1]
		if at, ok := c.expect[key]; ok && first.Offset > at.Offset {
			lost := Lost{Topic: p.Topic, Partition: p.Partition, Records: first.Offset - at.Offset, To: first.Timestamp}
			if ms, err := strconv.ParseInt(at.Metadata, 10, 64); err == nil {
				lost.From = time.UnixMilli(ms)
			}
			c.lost = append(c.lost, lost)
		}
		c.expect[key] = Position{
			Topic: p.Topic, Partition: p.Partition, Offset: last.Offset + 1,
			Metadata: strconv.FormatInt(last.Timestamp.UnixMilli(), 10),
		}
	})
}
