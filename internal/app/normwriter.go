package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/retention"
)

// jobs là bên ghi thứ hai của events.norm, sau normalizer: tín hiệu của luật và dòng kiểm toán đi vào đó như mọi log. Tệp
// này là phần chung của hai đường ấy: chờ hàng đợi còn chỗ, gửi, và chỉ nói "đã ghi" khi Kafka xác nhận.

// normQueue là phần của *kafkax.Fill mà normWriter hỏi trước khi ghi.
type normQueue interface {
	Measured() <-chan struct{}
	Open() (bool, string)
}

// normProducer là phần của *kafkax.Producer mà normWriter dùng.
type normProducer interface {
	ProduceSync(ctx context.Context, recs ...*kafkax.Record) error
}

// normWriter ghi sự kiện do chính siem-go sinh ra vào events.norm. Dùng đồng thời được.
type normWriter struct {
	topic    string
	queue    normQueue
	producer normProducer
	// retention đọc hạn giữ của các lớp; mọi sự kiện đi đường này thuộc lớp 0.
	retention func(context.Context) (map[int]retention.Declared, error)
}

// queueError là Kafka chưa nhận: đầy (full) hay không tới được. Người gọi thử lại sau, với đúng những sự kiện đó.
type queueError struct {
	full bool
	err  error
}

// Error trả lý do.
func (e *queueError) Error() string { return "events.norm: " + e.err.Error() }

// Unwrap trả lỗi gốc.
func (e *queueError) Unwrap() error { return e.err }

// write dựng sự kiện bằng build rồi ghi chúng; build nhận giờ vào hàng đợi và hạn giữ của lớp 0. Trả nil CHỈ KHI Kafka đã
// xác nhận mọi sự kiện. Lỗi của Kafka là *queueError; lỗi khác là không đọc được hạn giữ hay không mã hoá được. Chặn tới
// khi Kafka trả lời hay ctx bị huỷ.
//
// Nó dừng ở ngưỡng đầy của hàng đợi như normalizer (TD-37).
func (w *normWriter) write(ctx context.Context, build func(now time.Time, policy retention.Policy) []*eventv1.NormalizedEvent) error {
	// Chờ lần đo đầu tiên: lúc jobs vừa khởi động, "chưa đo" không phải là "đầy".
	select {
	case <-w.queue.Measured():
	case <-ctx.Done():
		return &queueError{err: errors.New("the queue of events.norm has not been measured")}
	}
	if ok, why := w.queue.Open(); !ok {
		return &queueError{full: true, err: errors.New(why)}
	}
	declared, err := w.retention(ctx)
	if err != nil {
		return fmt.Errorf("read retention of class 0: %w", err)
	}
	class, ok := declared[0]
	if !ok {
		return errors.New("retention class 0 is not declared")
	}
	events := build(time.Now().UTC(), retention.Policy{StorageClass: 0, RetentionDays: class.Days})
	recs := make([]*kafkax.Record, len(events))
	for i, ev := range events {
		value, err := proto.Marshal(ev)
		if err != nil {
			return fmt.Errorf("marshal an event of source %s: %w", ev.GetSourceId(), err)
		}
		recs[i] = &kafkax.Record{Topic: w.topic, Value: value}
	}
	// Bản đã gửi mà broker chưa trả lời thì producer không huỷ được, nên chờ ở goroutine riêng: Kafka treo không được
	// giữ người gọi quá hạn của nó. Goroutine tự kết thúc khi producer trả lời hay đóng; bản tới muộn cùng mã nên vô hại.
	done := make(chan error, 1)
	go func() { done <- w.producer.ProduceSync(ctx, recs...) }()
	select {
	case err = <-done:
	case <-ctx.Done():
		err = ctx.Err()
	}
	if err != nil {
		return &queueError{err: err}
	}
	return nil
}
