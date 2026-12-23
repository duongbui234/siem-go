package normalize

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"

	"github.com/duongbui234/siem-go/internal/normalize/catalog"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Group là tên gốc của nhóm đọc; app ghép tiền tố của bản cài vào trước.
const Group = "normalizer"

const (
	// drainTimeout là hạn cho lô dở khi tắt: produce lần cuối và commit.
	// Nhỏ hơn shutdown_timeout mặc định 30 s để còn thời gian Close.
	drainTimeout = 10 * time.Second
	// produceTimeout giới hạn một lần ProduceSync, để Kafka treo không giữ lô mãi mà được
	// thử lại có backoff và báo chưa sẵn sàng.
	produceTimeout = 30 * time.Second
	maxBackoff     = 10 * time.Second
)

// Config là cấu hình của target normalizer.
type Config struct {
	Kafka kafkax.Config
	// Gate kiểm mã bản cài của từng bản ghi đọc được. Bắt buộc.
	Gate *install.Gate
	// RegistryFile là tệp YAML khai nguồn (TD-01). Bắt buộc.
	RegistryFile string
	// Group, InputTopic, OutputTopic, DLQTopic là tên thật, đã ghép tiền tố. Bắt buộc: không có
	// mặc định, để quên truyền thì không khởi động thay vì đọc topic của bản cài khác.
	Group, InputTopic, OutputTopic, DLQTopic string
}

// ErrNoRegistryFile là lỗi tạo target khi chưa cấu hình tệp Registry.
var ErrNoRegistryFile = errors.New("normalizer registry file not configured")

// ErrNoGate là lỗi tạo target khi thiếu cửa kiểm mã bản cài: lỗi ghép target.
var ErrNoGate = errors.New("normalizer install gate missing")

// ErrNoTopics là lỗi tạo target khi thiếu tên nhóm đọc hay topic: lỗi ghép target, không phải cấu hình.
var ErrNoTopics = errors.New("normalizer group or topic name missing")

// Service là target normalizer đang chạy.
type Service struct {
	cons *kafkax.Consumer
	prod *kafkax.Producer
	n    *Normalizer
	log  *slog.Logger
	out  string
	dlq  string
}

// New đọc Registry, đăng ký metric và tạo client Kafka. Chưa đọc gì: việc bắt đầu ở Run.
func New(cfg Config, log *slog.Logger, reg prometheus.Registerer, opts ...Option) (*Service, error) {
	if cfg.RegistryFile == "" {
		return nil, ErrNoRegistryFile
	}
	if cfg.Group == "" || cfg.InputTopic == "" || cfg.OutputTopic == "" || cfg.DLQTopic == "" {
		return nil, ErrNoTopics
	}
	if cfg.Gate == nil {
		return nil, ErrNoGate
	}
	cat, err := catalog.Load(cfg.RegistryFile)
	if err != nil {
		return nil, err
	}
	m, err := NewMetrics(reg)
	if err != nil {
		return nil, err
	}
	if cfg.Kafka.ClientID == "" {
		cfg.Kafka.ClientID = "normalizer"
	}
	prod, err := kafkax.NewProducer(cfg.Kafka)
	if err != nil {
		return nil, err
	}
	cons, err := kafkax.NewConsumer(cfg.Kafka, cfg.Group, cfg.InputTopic)
	if err != nil {
		prod.Close()
		return nil, err
	}
	opts = append([]Option{WithLogger(log), WithMetrics(m), WithDLQTopic(cfg.DLQTopic)}, opts...)
	return &Service{cons: cons, prod: prod, n: NewNormalizer(cat, cfg.Gate, opts...), log: log, out: cfg.OutputTopic, dlq: cfg.DLQTopic}, nil
}

// Run đọc ingest.raw tới khi ctx bị huỷ (trả nil) hay gặp bản ghi của bản cài khác (trả lỗi, không
// commit lô đó, ADR-0036 mục 8). Mỗi lô Poll được xử lý tuần tự theo thứ tự đọc (giữ
// thứ tự theo partition), produce toàn bộ đầu ra và chờ Kafka xác nhận, rồi mới commit offset
// của lô (F-04). Sập giữa lô thì lô được đọc lại: events.norm có thêm bản trùng ở offset khác và
// kho có dòng trùng. event_id không đổi, nên phép đếm theo số event_id khác nhau vẫn đúng
// (INV-11, ADR-0024); kho không tự bỏ dòng trùng đó.
func (s *Service) Run(ctx context.Context, p *health.Probe) error {
	p.SetReady(true)
	for {
		recs, err := s.cons.Poll(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if kafkax.Unusable(err) {
			return fmt.Errorf("poll ingest.raw: %w", err) // chưa commit gì: lần sau đọc lại
		}
		if err != nil {
			// Lỗi fetch của một partition: franz-go tự thử lại; recs của partition khác vẫn
			// phải xử lý (kafkax.Poll).
			s.log.WarnContext(ctx, "poll ingest.raw", logging.KeyError, err)
		}
		if len(recs) == 0 {
			s.cons.AllowRebalance()
			continue
		}
		if err := s.handle(ctx, p, recs); err != nil {
			return err
		}
	}
}

// handle xử lý một lô và commit. Trả nil kể cả khi bỏ lô lúc tắt: lô chưa commit sẽ được
// đọc lại, không mất. Trả lỗi khi lô có bản ghi của bản cài khác: cả lô được biến đổi xong mới ghi,
// nên lúc đó chưa có gì được ghi và khởi động lại bao nhiêu lần cũng không sinh bản trùng.
func (s *Service) handle(ctx context.Context, p *health.Probe, recs []*kgo.Record) error {
	out := make([]*kgo.Record, 0, len(recs))
	for _, r := range recs {
		topicID, _ := s.cons.TopicID(r.Topic) // r vừa được đọc, nên mã đã có
		res, err := s.n.Process(ctx, Record{Topic: r.Topic, TopicID: topicID, Partition: r.Partition, Offset: r.Offset, Key: r.Key, Value: r.Value})
		if err != nil {
			return err
		}
		rec, err := s.encode(res)
		if err != nil {
			return err
		}
		out = append(out, rec)
	}

	durable, err := s.produce(ctx, p, out)
	if err != nil {
		return err // chưa commit: lần sau đọc lại lô này
	}
	if !durable {
		s.cons.AllowRebalance()
		return nil
	}
	// Đã bền ở events.norm hoặc DLQ: commit được kể cả khi đang tắt.
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), drainTimeout)
	defer cancel()
	if err := s.cons.Commit(cctx, recs...); err != nil {
		if errors.Is(err, kafkax.ErrTopicRecreated) {
			return err
		}
		// Không mất dữ liệu: lô sẽ được đọc lại và produce lại cùng event_id.
		s.log.WarnContext(ctx, "commit ingest.raw offsets", logging.KeyError, err, logging.KeyCount, len(recs))
	}
	return nil
}

// produce ghi out và chờ xác nhận, thử lại có backoff tới khi thành công. Khi ctx bị huỷ, thử
// thêm đúng một lần trong drainTimeout rồi bỏ. durable = true khi mọi bản ghi đã bền. Lỗi chỉ khi
// topic đích bị tạo lại (kafkax.ErrTopicRecreated): thử lại không bao giờ được, nên target dừng.
func (s *Service) produce(ctx context.Context, p *health.Probe, out []*kgo.Record) (durable bool, err error) {
	backoff := 100 * time.Millisecond
	for {
		limit := produceTimeout
		if ctx.Err() != nil {
			limit = drainTimeout
		}
		pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)
		err = s.prod.ProduceSync(pctx, out...)
		cancel()
		if err == nil {
			p.SetReady(true)
			return true, nil
		}
		if errors.Is(err, kafkax.ErrTopicRecreated) {
			return false, err
		}
		if ctx.Err() != nil {
			s.log.WarnContext(ctx, "drop unconfirmed batch on shutdown", logging.KeyError, err, logging.KeyCount, len(out))
			return false, nil
		}
		// Kafka không nhận (Transient): dừng partition, không commit.
		p.SetReady(false)
		s.log.WarnContext(ctx, "produce events.norm, retrying", logging.KeyError, err, logging.KeyDuration, backoff)
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
		case <-t.C:
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

// encode đổi Result thành bản ghi Kafka của events.norm hoặc topic lỗi. Không đặt khoá, như
// ingest.raw: franz-go rải ra mọi partition. Thư lỗi tự giữ khoá gốc trong DeadLetter.key.
func (s *Service) encode(res Result) (*kgo.Record, error) {
	var (
		msg   proto.Message = res.Event
		topic               = s.out
	)
	if res.DeadLetter != nil {
		msg, topic = res.DeadLetter, s.dlq
	}
	b, err := proto.Marshal(msg)
	if err != nil {
		return nil, fmt.Errorf("encode %s record: %w", topic, err)
	}
	return &kgo.Record{Topic: topic, Value: b}, nil
}

// Close rời consumer group trong hạn của ctx rồi đóng producer. Run đã trả về nên không còn
// bản ghi nào chờ xác nhận.
func (s *Service) Close(ctx context.Context) error {
	s.cons.Close(ctx)
	s.prod.Close()
	return nil
}
