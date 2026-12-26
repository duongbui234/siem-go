package kafkax

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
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

// Trimmed nói Kafka đã xoá quãng [From, Start) trước khi ReadRange đọc tới. Đây là lỗi duy nhất của
// ReadRange mà vòng range đi tiếp sau nó, vì phần từ Start trở lên vẫn đọc được. Nó là lỗi chứ không phải
// một giá trị trả riêng, để người gọi quên xét thì dừng lại, thay vì tưởng dải đã đọc đủ. Đọc bằng
// errors.AsType[*Trimmed].
type Trimmed struct {
	Topic     string
	Partition int32
	From      int64 // offset kế tiếp phải đọc; dưới đó, trong dải đang đọc, thì đã đi qua hết
	Start     int64 // offset đầu tiên Kafka còn giữ; có thể nằm quá cả cuối dải đang đọc
}

// Error nêu topic, partition và chỗ bắt đầu của phần còn giữ.
func (e *Trimmed) Error() string {
	return fmt.Sprintf("kafka no longer holds %s[%d] below offset %d", e.Topic, e.Partition, e.Start)
}

// ReadRange đọc các bản ghi của s, theo thứ tự offset, bằng một client riêng: không vào nhóm nào, không
// chốt offset nào, nên nhóm đang đọc topic đó không thấy gì. Đối soát dùng nó để lấy lại phần kho đánh
// mất. Client được tạo khi vòng range bắt đầu và đóng khi vòng kết thúc bằng bất cứ cách nào, kể cả
// người gọi break hay return giữa chừng.
//
// Lỗi đi ra với bản ghi nil. Kafka đã xoá phần đầu, trước hay trong lúc đọc, thì lỗi là *Trimmed và vòng
// lặp đi tiếp từ chỗ còn giữ. Mọi lỗi khác được đưa ra một lần rồi vòng kết thúc: ctx huỷ, Kafka không trả
// lời trong readStall, dải nằm quá cuối topic, hay ErrTopicRecreated. Thời gian người gọi xử lý một bản
// ghi không tính vào readStall. Chờ Config.Ready trước khi đọc.
//
// Offset không có bản ghi (dấu của giao dịch) thì vắng, không phải lỗi: vòng kết thúc mà không có lỗi nào
// khác *Trimmed nghĩa là đã đi hết dải, nên offset nào vắng mặt mà không nằm trong quãng của một *Trimmed
// là Kafka không có bản ghi ở đó.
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
			// Offset cần đọc không còn ở đó thì báo, đừng tự nhảy: người gọi phải biết phần nào đã mất.
			kgo.ConsumeResetOffset(kgo.NoResetOffset()),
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
			if errors.Is(err, kerr.OffsetOutOfRange) {
				var start int64
				if start, err = skipTrimmed(ctx, cl, s, next); err == nil {
					gone := &Trimmed{Topic: s.Topic, Partition: s.Partition, From: next, Start: start}
					next = start
					if !yield(nil, gone) {
						return
					}
					continue
				}
			}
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

// OldestUnread trả giờ của bản ghi cũ nhất trong topic mà group chưa chốt; ok là false khi nhóm đã đọc hết. Đó là câu trả lời cho "log
// nhận lúc nào thì chưa đi qua chặng này", mà số bản ghi tồn đọng không nói được. Nhóm chưa chốt gì ở một partition thì coi như chưa đọc gì ở đó.
//
// when đọc giờ của một bản ghi; nil là giờ Kafka, tức lúc bản ghi vào chính topic này. Topic mà một chặng trước ghi ra thì hai giờ đó khác nhau: chặng trước vừa đọc bù một giờ tồn đọng thì mọi bản ghi của nó đều trông như mới tinh.
//
// Đọc đúng một bản ghi ở mỗi partition còn tồn đọng, không vào nhóm nào. Một partition không trả lời là cả câu hỏi hỏng: nó có thể chính là
// partition đang kẹt. Chặn tới khi Kafka trả lời hoặc ctx hết hạn.
func OldestUnread(ctx context.Context, insp *Inspector, cfg Config, group, topic string, when func(*Record) time.Time) (oldest time.Time, ok bool, err error) {
	if when == nil {
		when = func(r *Record) time.Time { return r.Timestamp }
	}
	// Hỏi "đã đọc tới đâu" trước: phần nhóm đọc thêm trong lúc hỏi chỉ làm câu trả lời già hơn thật một chút, không trẻ hơn.
	read, err := insp.Committed(ctx, group, topic)
	if err != nil {
		return time.Time{}, false, err
	}
	b, err := insp.Bounds(ctx, topic, time.Time{})
	if err != nil {
		return time.Time{}, false, err
	}
	for p, end := range b.End {
		next := max(read[p], b.Start[p])
		if next >= end {
			continue
		}
		one := Slice{Topic: topic, TopicID: b.TopicID, Partition: p, From: next, To: next + 1}
		for r, err := range ReadRange(ctx, cfg, one) {
			if _, gone := errors.AsType[*Trimmed](err); gone {
				continue // Kafka vừa xoá đúng bản ghi đó; đối soát lo phần mất, lượt sau hỏi lại
			}
			if err != nil {
				return time.Time{}, false, err
			}
			if at := when(r); !ok || at.Before(oldest) {
				oldest, ok = at, true
			}
		}
	}
	return oldest, ok, nil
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

// skipTrimmed được gọi khi Kafka nói không có offset next: hỏi offset đầu còn giữ của partition và đưa cl
// tới đó. Offset đầu không lớn hơn next nghĩa là không phải Kafka đã xoá phần đầu, mà next nằm quá cuối
// topic: đó là lỗi, vì người gọi vừa thấy topic dài hơn thế.
func skipTrimmed(ctx context.Context, cl *kgo.Client, s Slice, next int64) (start int64, err error) {
	sctx, cancel := context.WithTimeout(ctx, readStall)
	defer cancel()
	starts, err := kadm.NewClient(cl).ListStartOffsets(sctx, s.Topic)
	if err != nil {
		return 0, fmt.Errorf("list start offsets: %w", err)
	}
	first, ok := starts.Lookup(s.Topic, s.Partition)
	switch {
	case !ok:
		return 0, errNoAnswer
	case first.Err != nil:
		return 0, fmt.Errorf("list start offsets: %w", first.Err)
	case first.Offset <= next:
		return 0, fmt.Errorf("partition starts at %d: %w", first.Offset, kerr.OffsetOutOfRange)
	}
	cl.SetOffsets(map[string]map[int32]kgo.EpochOffset{s.Topic: {s.Partition: {Epoch: -1, Offset: first.Offset}}})
	return first.Offset, nil
}
