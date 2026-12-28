package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/retention"
)

// Tệp này nối tín hiệu của luật vào đường log: detect nói "lần khớp này cần ghi", normalize dựng sự kiện, và sự kiện đi
// qua events.norm như mọi log, nên kho, câu tìm, đối soát và bản lưu nhận nó mà không cần đường riêng.

// findingQueue là phần của *kafkax.Fill mà findingSink hỏi trước khi ghi.
type findingQueue interface {
	Measured() <-chan struct{}
	Open() (bool, string)
}

// findingProducer là phần của *kafkax.Producer mà findingSink dùng.
type findingProducer interface {
	ProduceSync(ctx context.Context, recs ...*kafkax.Record) error
}

// findingSink ghi tín hiệu thành sự kiện Detection Finding vào events.norm (detect.SignalSink). Dùng đồng thời được.
type findingSink struct {
	install  uuid.UUID
	topic    string
	queue    findingQueue
	producer findingProducer
	// retention đọc hạn giữ của các lớp; tín hiệu thuộc lớp 0.
	retention func(context.Context) (map[int]retention.Declared, error)
}

var _ detect.SignalSink = (*findingSink)(nil)

// WriteSignals cài detect.SignalSink: trả nil chỉ khi Kafka đã xác nhận mọi tín hiệu. Lỗi của Kafka là
// *detect.SinkError. Chặn tới khi Kafka trả lời hay ctx bị huỷ.
//
// jobs là bên ghi thứ hai của events.norm, nên nó cũng dừng ở ngưỡng đầy của hàng đợi như normalizer (TD-37).
func (s *findingSink) WriteSignals(ctx context.Context, signals []detect.Signal) error {
	// Chờ lần đo đầu tiên: lúc jobs vừa khởi động, "chưa đo" không phải là "đầy".
	select {
	case <-s.queue.Measured():
	case <-ctx.Done():
		return &detect.SinkError{Err: errors.New("the queue of events.norm has not been measured")}
	}
	if ok, why := s.queue.Open(); !ok {
		return &detect.SinkError{Full: true, Err: errors.New(why)}
	}
	declared, err := s.retention(ctx)
	if err != nil {
		return fmt.Errorf("read retention for findings: %w", err)
	}
	class, ok := declared[0]
	if !ok {
		return errors.New("retention class 0 is not declared")
	}
	now := time.Now().UTC()
	recs := make([]*kafkax.Record, len(signals))
	for i, sig := range signals {
		value, err := proto.Marshal(normalize.BuildFinding(normalize.Finding{
			InstallID: s.install, SourceID: query.FindingsSource, UID: sig.ID, RuleID: sig.RuleID, RuleVersion: sig.RuleVersion,
			Title: sig.RuleName, SeverityID: uint32(sig.Severity), //nolint:gosec // G115: mức 1 tới 5
			Revision: sig.Revision, Count: sig.Count, WindowStart: sig.WindowStart, WindowEnd: sig.WindowEnd, At: sig.At,
			Entity: sig.Entity, Origin: sig.Origin, Exception: sig.Exception, ReceivedAt: now,
			Policy: retention.Policy{StorageClass: 0, RetentionDays: class.Days},
		}))
		if err != nil {
			return fmt.Errorf("marshal finding of rule %s: %w", sig.RuleID, err)
		}
		recs[i] = &kafkax.Record{Topic: s.topic, Value: value}
	}
	// Bản đã gửi mà broker chưa trả lời thì producer không huỷ được, nên chờ ở goroutine riêng: Kafka treo không được
	// giữ lần chạy luật quá hạn của nó. Goroutine tự kết thúc khi producer trả lời hay đóng; bản tới muộn cùng mã nên vô hại.
	done := make(chan error, 1)
	go func() { done <- s.producer.ProduceSync(ctx, recs...) }()
	select {
	case err = <-done:
	case <-ctx.Done():
		err = ctx.Err()
	}
	if err != nil {
		return &detect.SinkError{Err: err}
	}
	return nil
}
