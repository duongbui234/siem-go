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

	"github.com/twmb/franz-go/pkg/kgo"
)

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
		return nil, errors.New("kafka brokers not configured")
	}
	cl, err := kgo.NewClient(append(cfg.opts(),
		kgo.RequiredAcks(kgo.AllISRAcks()), // idempotent là mặc định của franz-go và cần acks=all
	)...)
	if err != nil {
		return nil, fmt.Errorf("create kafka producer: %w", err)
	}
	return &Producer{cl: cl}, nil
}

// ProduceSync ghi recs và chờ tới khi từng bản ghi được xác nhận hoặc lỗi.
// Trả lỗi đầu tiên; nil nghĩa là mọi bản ghi đã bền. ctx hết hạn thì trả lỗi, không treo.
func (p *Producer) ProduceSync(ctx context.Context, recs ...*kgo.Record) error {
	if err := p.cl.ProduceSync(ctx, recs...).FirstErr(); err != nil {
		return fmt.Errorf("produce: %w", err)
	}
	return nil
}

// Close chờ bản ghi đang bay rồi đóng client.
func (p *Producer) Close() { p.cl.Close() }

// Consumer đọc theo nhóm, commit tay.
type Consumer struct{ cl *kgo.Client }

// NewConsumer tạo consumer trong group, đọc topics từ đầu khi nhóm chưa có offset.
func NewConsumer(cfg Config, group string, topics ...string) (*Consumer, error) {
	if len(cfg.Brokers) == 0 {
		return nil, errors.New("kafka brokers not configured")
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
	if len(errs) > 0 {
		c.cl.AllowRebalance()
		return nil, errors.Join(errs...)
	}
	return fetches.Records(), nil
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

// Close rời nhóm và đóng client. Offset chưa Commit không được ghi.
// Rời nhóm là một lần rebalance, nên phải gỡ chặn trước: nếu không, Close sau một Poll
// chưa Commit treo mãi ở LeaveGroup (đã thấy ở test integration) và tắt êm quá hạn.
func (c *Consumer) Close() {
	c.cl.AllowRebalance()
	c.cl.Close()
}
