// Package kafkax là client Kafka (franz-go) mang sẵn chính sách của thiết kế, để không
// target nào phải nhớ tự đặt (LLD 06-12 mục 3, HLD mục 8, 9):
//
//   - Producer chờ acks=all và producer idempotent: ProduceSync chỉ trả nil khi mọi bản ghi
//     đã được đủ bản sao xác nhận. Ingest Gateway chỉ Ack nguồn sau đó.
//   - Consumer không tự commit: offset chỉ tiến khi người gọi Commit sau khi đã xử lý xong,
//     nên sập giữa lô thì đọc lại chứ không mất (F-04).
//   - Consumer chặn rebalance trong lúc người gọi xử lý một lô, để partition không bị
//     chuyển sang thành viên khác giữa lúc lô chưa commit.
package kafkax

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
)

// ErrNoBrokers là lỗi tạo client khi cấu hình không có broker nào.
var ErrNoBrokers = errors.New("kafka brokers not configured")

// Config là phần cấu hình Kafka dùng chung.
type Config struct {
	// Brokers là danh sách host:port của cụm.
	Brokers []string
	// ClientID gắn vào mọi yêu cầu để log và metric của broker biết target nào gọi.
	ClientID string
}

func (c Config) opts() []kgo.Opt {
	opts := []kgo.Opt{kgo.SeedBrokers(c.Brokers...)}
	if c.ClientID != "" {
		opts = append(opts, kgo.ClientID(c.ClientID))
	}
	return opts
}

// Producer ghi bản ghi và chờ xác nhận.
type Producer struct{ cl *kgo.Client }

// NewProducer tạo producer acks=all. Chưa kết nối ngay: broker không tới được thì
// lỗi hiện ở ProduceSync, để target tự báo chưa sẵn sàng thay vì không khởi động.
func NewProducer(cfg Config) (*Producer, error) {
	if len(cfg.Brokers) == 0 {
		return nil, ErrNoBrokers
	}
	cl, err := kgo.NewClient(append(cfg.opts(),
		kgo.RequiredAcks(kgo.AllISRAcks()), // idempotent là mặc định của franz-go và cần acks=all
		// HLD mục 9: nén zstd; linger 5 ms (06-4 mục 3) đủ gom lô mà không thêm độ trễ Ack đáng kể.
		kgo.ProducerBatchCompression(kgo.ZstdCompression()),
		kgo.ProducerLinger(5*time.Millisecond),
	)...)
	if err != nil {
		return nil, fmt.Errorf("create kafka producer: %w", err)
	}
	return &Producer{cl: cl}, nil
}

// Produce gửi rec không chờ; done được gọi đúng một lần khi rec đã được đủ bản sao xác nhận
// (err nil) hoặc thất bại hẳn. Lỗi tạm thời (broker mất, thiếu ISR) được franz-go thử lại
// không giới hạn, nên Kafka dừng thì done chưa được gọi: người gọi tự giới hạn số bản ghi
// đang chờ (Ingest Gateway: hàng đợi theo tenant), không đệm vô hạn.
//
// ctx huỷ trước khi rec được gửi thì rec thất bại; muốn bản ghi đang chờ sống qua lúc tắt
// thì truyền context.WithoutCancel và dùng Flush có hạn.
func (p *Producer) Produce(ctx context.Context, rec *kgo.Record, done func(*kgo.Record, error)) {
	p.cl.Produce(ctx, rec, done)
}

// Flush chờ mọi bản ghi đã Produce có kết quả, tới khi ctx hết hạn.
func (p *Producer) Flush(ctx context.Context) error {
	if err := p.cl.Flush(ctx); err != nil {
		return fmt.Errorf("flush producer: %w", err)
	}
	return nil
}

// ProduceSync ghi recs và chờ tới khi từng bản ghi được xác nhận hoặc lỗi.
// Trả lỗi đầu tiên; nil nghĩa là mọi bản ghi đã bền. ctx hết hạn thì trả lỗi, không treo.
func (p *Producer) ProduceSync(ctx context.Context, recs ...*kgo.Record) error {
	if err := p.cl.ProduceSync(ctx, recs...).FirstErr(); err != nil {
		return fmt.Errorf("produce: %w", err)
	}
	return nil
}

// Close đóng client. Bản ghi chưa được xác nhận bị huỷ, không được gửi nốt; người chỉ dùng
// ProduceSync không có bản ghi nào như vậy, vì ProduceSync đã chờ xác nhận.
func (p *Producer) Close() { p.cl.Close() }

// Consumer đọc theo nhóm, commit tay.
type Consumer struct{ cl *kgo.Client }

// NewConsumer tạo consumer trong group, đọc topics từ đầu khi nhóm chưa có offset.
func NewConsumer(cfg Config, group string, topics ...string) (*Consumer, error) {
	if len(cfg.Brokers) == 0 {
		return nil, ErrNoBrokers
	}
	cl, err := kgo.NewClient(append(cfg.opts(),
		kgo.ConsumerGroup(group),
		kgo.ConsumeTopics(topics...),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
		kgo.DisableAutoCommit(),
		kgo.BlockRebalanceOnPoll(),
	)...)
	if err != nil {
		return nil, fmt.Errorf("create kafka consumer for group %s: %w", group, err)
	}
	return &Consumer{cl: cl}, nil
}

// Poll trả lô bản ghi kế tiếp, chặn tới khi có bản ghi hoặc ctx hết hạn. Sau Poll, rebalance
// bị chặn tới khi người gọi Commit hoặc AllowRebalance; người gọi phải gọi một trong hai
// trước Poll kế tiếp, nếu không nhóm không chia lại partition được.
//
// Lỗi fetch của một partition không bỏ bản ghi đã đọc được của partition khác: recs và err
// có thể cùng khác rỗng. Người gọi xử lý recs như thường, rồi mới xét err. Bỏ recs là mất
// dữ liệu, vì client đã đẩy vị trí đọc qua chúng và Commit lô sau sẽ nhảy qua (F-04).
// Khi ctx hết hạn, Poll trả nil và lỗi của ctx.
func (c *Consumer) Poll(ctx context.Context) ([]*kgo.Record, error) {
	fetches := c.cl.PollFetches(ctx)
	if err := ctx.Err(); err != nil {
		c.cl.AllowRebalance()
		return nil, err
	}
	var errs []error
	fetches.EachError(func(topic string, partition int32, err error) {
		errs = append(errs, fmt.Errorf("fetch %s[%d]: %w", topic, partition, err))
	})
	return fetches.Records(), errors.Join(errs...)
}

// Commit ghi offset sau bản ghi cao nhất của mỗi partition trong recs, rồi cho phép rebalance.
// Chỉ gọi sau khi mọi bản ghi tới đó đã xử lý xong (đã ghi kho, đã produce tiếp).
func (c *Consumer) Commit(ctx context.Context, recs ...*kgo.Record) error {
	defer c.cl.AllowRebalance()
	if err := c.cl.CommitRecords(ctx, recs...); err != nil {
		return fmt.Errorf("commit offsets: %w", err)
	}
	return nil
}

// AllowRebalance cho phép rebalance khi người gọi bỏ lô mà không commit (ví dụ lỗi tạm thời
// sẽ đọc lại).
func (c *Consumer) AllowRebalance() { c.cl.AllowRebalance() }

// Close rời nhóm trong hạn của ctx rồi đóng client. Offset chưa Commit không được ghi.
// Rời nhóm là một lần rebalance, nên phải gỡ chặn trước: nếu không, Close sau một Poll
// chưa Commit treo mãi (test integration bắt được). ctx hết hạn thì bỏ việc rời nhóm cho
// sạch; broker tự loại thành viên sau session timeout. Close nằm trong hạn tắt êm.
func (c *Consumer) Close(ctx context.Context) {
	c.cl.AllowRebalance()
	_ = c.cl.LeaveGroupContext(ctx) // lỗi duy nhất là ctx hết hạn: rời nhóm không sạch, không mất dữ liệu
	c.cl.Close()
}
