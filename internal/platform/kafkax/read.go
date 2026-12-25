package kafkax

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/duongbui234/siem-go/internal/platform/offsets"
)

// readStall là thời gian dài nhất ReadRange chờ bản ghi kế tiếp. Client Kafka tự thử lại tới khi ctx huỷ,
// nên không có hạn này thì Kafka chết, hay một dải mà cuối topic không có bản ghi, làm người gọi đứng mãi.
const readStall = 30 * time.Second

// Slice là một đoạn liền nhau của một partition mà ai đó muốn đọc lại.
type Slice struct {
	Topic string
	// TopicID là mã topic mà người gọi đã thấy lúc quyết định đọc. Topic bị tạo lại giữa chừng thì cùng
	// số offset là bản ghi khác hẳn, nên ReadRange so mã trước khi đưa ra bản ghi nào.
	TopicID   [16]byte
	Partition int32
	offsets.Range
}

// ReadRange đọc các bản ghi của s, theo thứ tự offset, bằng một client riêng: không vào nhóm nào, không
// chốt offset nào, nên nhóm đang đọc topic đó không thấy gì. Đối soát dùng nó để lấy lại phần kho đánh
// mất. Client được tạo khi vòng range bắt đầu và đóng khi vòng kết thúc bằng bất cứ cách nào, kể cả
// người gọi break hay return giữa chừng.
//
// Offset không có bản ghi (dấu của giao dịch, hay phần đầu mà Kafka đã xoá) thì vắng, không phải lỗi:
// người gọi so offset là biết. Lỗi được đưa ra một lần, với bản ghi nil, rồi vòng kết thúc: ctx huỷ, Kafka
// không trả lời trong readStall, hay ErrTopicRecreated. Thời gian người gọi xử lý một bản ghi không tính
// vào hạn đó. Chờ Config.Ready trước khi đọc.
func ReadRange(ctx context.Context, cfg Config, s Slice) iter.Seq2[*Record, error] {
	return func(yield func(*Record, error) bool) {
		if s.Len() == 0 {
			return
		}
		if len(cfg.Brokers) == 0 {
			yield(nil, ErrNoBrokers)
			return
		}
		if err := Await(ctx, cfg.Ready); err != nil {
			yield(nil, err)
			return
		}
		cl, err := kgo.NewClient(append(cfg.opts(),
			kgo.ConsumePartitions(map[string]map[int32]kgo.Offset{s.Topic: {s.Partition: kgo.NewOffset().At(s.From)}}),
			// Phần đầu của dải đã bị Kafka xoá thì đọc từ chỗ còn giữ.
			kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
			// Dấu kết giao dịch chiếm một offset mà không mang dữ liệu. Phải thấy nó mới biết đã đi hết một
			// dải kết thúc ở đó.
			kgo.KeepControlRecords(),
		)...)
		if err != nil {
			yield(nil, fmt.Errorf("create kafka reader: %w", err))
			return
		}
		defer cl.Close()
		for next := s.From; next < s.To; {
			recs, err := pollSlice(ctx, cl, s)
			if err != nil {
				yield(nil, fmt.Errorf("read %s[%d] from offset %d: %w", s.Topic, s.Partition, next, err))
				return
			}
			for _, r := range recs {
				if r.Offset >= s.To {
					return
				}
				next = r.Offset + 1
				if !r.Attrs.IsControl() && !yield(r, nil) {
					return
				}
			}
		}
	}
}

// pollSlice chờ lô kế tiếp của cl, không quá readStall, và kiểm nó đúng là của topic mang mã s.TopicID.
func pollSlice(ctx context.Context, cl *kgo.Client, s Slice) ([]*Record, error) {
	pctx, cancel := context.WithTimeout(ctx, readStall)
	defer cancel()
	fetches := cl.PollFetches(pctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := pctx.Err(); err != nil && fetches.NumRecords() == 0 {
		return nil, fmt.Errorf("no record for %s: %w", readStall, err)
	}
	for _, f := range fetches {
		for _, t := range f.Topics {
			if hasRecords(t) && t.TopicID != s.TopicID {
				return nil, ErrTopicRecreated
			}
		}
	}
	var errs []error
	fetches.EachError(func(_ string, _ int32, err error) { errs = append(errs, recreated(err)) })
	return fetches.Records(), errors.Join(errs...)
}
