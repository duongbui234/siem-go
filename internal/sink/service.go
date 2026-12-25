// Package sink là Event Sink: đọc events.norm, ghi ClickHouse theo lô rồi mới commit offset.
//
// Bảo đảm: mỗi sự kiện đã nằm trong events.norm có mặt trong kho đúng một lần, hoặc trong
// events.norm.dlq, kể cả khi tiến trình chết ở bất kỳ điểm nào. Nó dựa trên ba điều: commit chỉ sau
// khi ghi xong; token khử trùng tính từ dải offset; và dải đó được khai báo ở Kafka trước INSERT để
// lần ghi lại dùng đúng nó.
package sink

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/errgroup"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/sink/batch"
	"github.com/duongbui234/siem-go/internal/sink/writer"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// Group là tên gốc của nhóm đọc; app ghép tiền tố của bản cài vào trước.
const Group = "event-sink"

const (
	// parallelInserts: mỗi INSERT tạo part mới, quá nhiều cùng lúc thì ClickHouse gộp không kịp
	// (con số tạm, chưa đo).
	parallelInserts = 4
	// commitTimeout là hạn một lần commit. Khi tắt chỉ thử đúng một lần.
	commitTimeout = 5 * time.Second
	// reopenTimeout là hạn rời nhóm khi phải tạo lại consumer bị loại.
	reopenTimeout = 5 * time.Second
	// outageAfter: sự cố tạm thời dài quá chừng này thì log ERROR một lần (quy-tac-code mục 4).
	outageAfter = 5 * time.Minute
)

// DefaultLimits là ngưỡng gom lô của một partition và của cả sink.
var DefaultLimits = batch.Limits{
	Rows:       50_000,
	Bytes:      64 << 20,
	Age:        2 * time.Second,
	TotalBytes: parallelInserts * 64 << 20,
}

// Config là cấu hình của target event-sink.
type Config struct {
	Kafka kafkax.Config
	// Gate kiểm mã bản cài của từng bản ghi. Bắt buộc.
	Gate       *install.Gate
	ClickHouse chquery.Config // tài khoản siem_writer
	// Limits là ngưỡng gom lô; giá trị zero nghĩa là DefaultLimits.
	Limits batch.Limits
	// Group và các topic là tên thật, đã ghép tiền tố. Bắt buộc: không có mặc định, để quên truyền
	// thì không khởi động thay vì đọc topic của bản cài khác.
	Group, Topic, DLQTopic string
}

// ErrNoGate là lỗi tạo target khi thiếu cửa kiểm mã bản cài: lỗi ghép target.
var ErrNoGate = errors.New("sink install gate missing")

// ErrNoTopics là lỗi tạo target khi thiếu tên nhóm đọc hay topic: lỗi ghép target, không phải cấu hình.
var ErrNoTopics = errors.New("sink group or topic name missing")

// Option đổi một phần của Service.
type Option func(*options)

// options gom phần mà Option đổi được.
type options struct {
	wrapStore  func(writer.Store) writer.Store
	wrapCommit func(CommitFunc) CommitFunc
}

// CommitFunc ghi vị trí lên Kafka (kafkax.Consumer.CommitPositions).
type CommitFunc func(ctx context.Context, positions []kafkax.Position) error

// WithStore bọc kho thật, để test chen vào đúng trước hay sau một INSERT.
func WithStore(wrap func(writer.Store) writer.Store) Option {
	return func(o *options) { o.wrapStore = wrap }
}

// WithCommit bọc lệnh commit thật, để test cho nhóm từ chối đúng một commit.
func WithCommit(wrap func(CommitFunc) CommitFunc) Option {
	return func(o *options) { o.wrapCommit = wrap }
}

// Service là target event-sink đang chạy.
type Service struct {
	cfg     Config
	log     *slog.Logger
	metrics *metrics
	store   *chquery.Inserter
	prod    *kafkax.Producer // chỉ để ghi DLQ
	writer  *writer.Writer
	deps    *dependencies
	// insp chỉ để đo tồn đọng; stopLag gỡ số đo đó, gọi trước khi đóng insp.
	insp    *kafkax.Inspector
	stopLag func()

	// cons bị thay khi nhóm loại thành viên này; chỉ goroutine của vòng xử lý dùng.
	cons       *kafkax.Consumer
	wrapCommit func(CommitFunc) CommitFunc
}

// New kiểm cấu hình, đăng ký metric và tạo client. Chưa kết nối gì: Kafka hay ClickHouse đang dừng
// thì target vẫn khởi động, rồi thử lại trong Run.
func New(cfg Config, log *slog.Logger, reg prometheus.Registerer, opts ...Option) (*Service, error) {
	if cfg.Group == "" || cfg.Topic == "" || cfg.DLQTopic == "" {
		return nil, ErrNoTopics
	}
	if cfg.Gate == nil {
		return nil, ErrNoGate
	}
	if cfg.Kafka.ClientID == "" {
		cfg.Kafka.ClientID = "event-sink"
	}
	if cfg.Limits == (batch.Limits{}) {
		cfg.Limits = DefaultLimits
	}
	o := options{
		wrapStore:  func(s writer.Store) writer.Store { return s },
		wrapCommit: func(c CommitFunc) CommitFunc { return c },
	}
	for _, opt := range opts {
		opt(&o)
	}

	s := &Service{cfg: cfg, log: log, deps: newDependencies(log), wrapCommit: o.wrapCommit}
	var err error
	if s.metrics, err = newMetrics(reg); err != nil {
		return nil, err
	}
	if s.store, err = chquery.OpenInserter(cfg.ClickHouse); err != nil {
		return nil, err
	}
	// opened là các bước lùi của những gì đã mở, chạy ngược khi một bước sau hỏng.
	opened := []func(){func() { _ = s.store.Close() }}
	fail := func(err error) (*Service, error) {
		for _, undo := range slices.Backward(opened) {
			undo()
		}
		return nil, err
	}
	if s.prod, err = kafkax.NewProducer(cfg.Kafka); err != nil {
		return fail(err)
	}
	opened = append(opened, s.prod.Close)
	if s.insp, err = kafkax.NewInspector(cfg.Kafka); err != nil {
		return fail(err)
	}
	opened = append(opened, s.insp.Close)
	if s.stopLag, err = kafkax.RegisterLag(reg, s.insp, cfg.Group, cfg.Topic); err != nil {
		return fail(err)
	}
	opened = append(opened, s.stopLag)
	if s.cons, err = kafkax.NewConsumer(cfg.Kafka, cfg.Group, cfg.Topic); err != nil {
		return fail(err)
	}
	s.writer = writer.New(writer.Config{DLQTopic: cfg.DLQTopic, Gate: cfg.Gate}, o.wrapStore(s.store), s.prod, writer.Hooks{
		Inserted: s.metrics.inserted,
		DeadLettered: func(n int) {
			s.metrics.dlq.WithLabelValues(cfg.DLQTopic, "sink").Add(float64(n))
		},
		Failed:    s.deps.failed,
		Succeeded: s.deps.succeeded,
	})
	return s, nil
}

// Run kiểm kho (checkStore) rồi ghi events.norm vào đó tới khi ctx bị huỷ. Trả nil khi tắt bình thường, kể cả khi còn lô bỏ
// dở: lô đó giữ khai báo ở Kafka và được ghi lại đúng dải ở lần sau. INSERT đang chạy lúc ctx bị huỷ
// được chạy nốt rồi commit trước khi Run trả về (writer.Write). Trả lỗi khi gặp lỗi lập trình hay
// cấu hình (lược đồ lệch, sai quyền), không commit gì của lô đó.
func (s *Service) Run(ctx context.Context, p *health.Probe) error {
	s.deps.bind(p)
	if err := s.checkStore(ctx, s.store.Inspect); err != nil {
		return err
	}
	return s.consume(ctx)
}

// Close rời consumer group trong hạn của ctx rồi đóng kết nối. Gọi sau khi Run đã trả về.
func (s *Service) Close(ctx context.Context) error {
	s.cons.Close(ctx)
	s.stopLag()
	s.insp.Close()
	s.prod.Close()
	if err := s.store.Close(); err != nil {
		return fmt.Errorf("close clickhouse: %w", err)
	}
	return nil
}

// consume là vòng xử lý. Rebalance bị giữ từ bản ghi đầu tiên vào bộ đệm tới khi bộ
// đệm rỗng, nên partition không đổi chủ khi lô của nó đang dở.
func (s *Service) consume(ctx context.Context) error {
	buf := batch.NewBuffer(s.cfg.Limits)
	for {
		recs, err := s.poll(ctx, buf)
		if ctx.Err() != nil {
			return nil // bỏ bộ đệm: chưa khai báo, chưa commit, lần sau đọc lại
		}
		if kafkax.Unusable(err) {
			return fmt.Errorf("poll events.norm: %w", err) // chưa commit gì: lần sau đọc lại
		}
		if err != nil {
			// Lỗi fetch của một partition: franz-go tự thử lại; recs của partition khác vẫn phải
			// xử lý (kafkax.Poll).
			s.log.WarnContext(ctx, "poll events.norm", logging.KeyError, err)
		}
		if err := buf.Add(time.Now(), recs, s.declared); err != nil {
			return err
		}
		if buf.Due(time.Now()) {
			err := s.flush(ctx, buf)
			switch {
			case errors.Is(err, kafkax.ErrFenced):
				if err := s.rejoin(ctx, err); err != nil {
					return err
				}
				buf = batch.NewBuffer(s.cfg.Limits)
			case errors.Is(err, writer.ErrStopped):
				return nil
			case err != nil:
				return err
			}
		}
		if buf.Empty() {
			s.cons.AllowRebalance()
		}
	}
}

// poll đọc thêm bản ghi: chờ không hạn khi bộ đệm rỗng, chờ tới hạn của lô khi đang gom.
func (s *Service) poll(ctx context.Context, buf *batch.Buffer) ([]*kafkax.Record, error) {
	if !buf.Empty() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, buf.Wait(time.Now()))
		defer cancel()
	}
	return s.cons.PollHeld(ctx)
}

// declared trả dải mà lô đầu tiên của một partition vừa được giao buộc phải có: dải đã khai báo
// trước khi lần chạy trước dừng giữa chừng.
func (s *Service) declared(partition int32, first int64) (batch.Range, bool, error) {
	pos, ok := s.cons.Committed(s.cfg.Topic, partition)
	if !ok {
		return batch.Range{}, false, nil
	}
	r, ok, err := batch.ParseIntent(pos.Metadata)
	if err != nil {
		return batch.Range{}, false, fmt.Errorf("partition %d: %w", partition, err)
	}
	if !ok {
		return batch.Range{}, false, nil
	}
	attrs := []any{logging.KeyPartition, partition, logging.KeyOffset, first, logging.KeyFirstOffset, r.First, logging.KeyLastOffset, r.Last}
	if first < r.First || first > r.Last {
		// Cả lô đã hết hạn lưu, hoặc topic bị tạo lại: dải cũ không còn mô tả bản ghi nào.
		s.log.Warn("declared batch no longer in topic, starting a new one", attrs...)
		return batch.Range{}, false, nil
	}
	s.log.Info("replaying batch declared before last stop", attrs...)
	return r, true, nil
}

// flush ghi mọi lô đang cắt được, từng vòng: khai báo dải, INSERT song song, commit. Trả
// writer.ErrStopped khi đang tắt mà còn lô chưa xong, kafkax.ErrFenced khi nhóm đã loại sink này.
func (s *Service) flush(ctx context.Context, buf *batch.Buffer) error {
	for lots := buf.Cut(); lots != nil; lots = buf.Cut() {
		if ctx.Err() != nil {
			return writer.ErrStopped
		}
		intents := make([]kafkax.Position, len(lots))
		for i, b := range lots {
			intents[i] = s.position(b, b.Range.First, b.Range.Intent())
		}
		if err := s.commit(ctx, intents); err != nil {
			return err
		}

		results := s.write(ctx, lots)
		var done []kafkax.Position
		var failed error
		for i, b := range lots {
			switch err := results[i]; {
			case err == nil:
				done = append(done, s.position(b, b.Range.Last+1, ""))
			case failed == nil || errors.Is(failed, writer.ErrStopped):
				failed = err // lỗi lập trình thắng ErrStopped mà nó gây ra cho lô khác
			}
		}
		// Phần đã xong được commit kể cả khi đang tắt hay có lô khác hỏng.
		if err := s.commit(ctx, done); err != nil && failed == nil {
			return err
		}
		if failed != nil {
			return failed
		}
	}
	return nil
}

// position là vị trí commit của lô b: offset kế tiếp phải đọc, kèm metadata khai báo dải.
func (s *Service) position(b batch.Batch, offset int64, metadata string) kafkax.Position {
	return kafkax.Position{Topic: s.cfg.Topic, Partition: b.Partition, Offset: offset, Metadata: metadata}
}

// write ghi các lô, tối đa 4 INSERT cùng lúc; kết quả theo thứ tự của lots. Một lô gặp lỗi lập
// trình thì các lô khác dừng như khi tắt, để tiến trình không treo ở một lô đang chờ kho.
func (s *Service) write(ctx context.Context, lots []batch.Batch) []error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make([]error, len(lots))
	topicID, _ := s.cons.TopicID(s.cfg.Topic) // lô gồm bản ghi đã đọc được, nên mã đã có
	var g errgroup.Group
	g.SetLimit(parallelInserts)
	for i, b := range lots {
		g.Go(func() error {
			err := s.writer.Write(ctx, topicID, b)
			if results[i] = err; err != nil && !errors.Is(err, writer.ErrStopped) {
				cancel()
			}
			return nil
		})
	}
	_ = g.Wait() // lỗi nằm trong results, theo từng lô
	return results
}

// commit ghi vị trí lên Kafka, thử lại lỗi tạm thời tới khi được. Khi đang tắt chỉ thử một lần: lô
// đã ghi mà chưa commit sẽ được ghi lại cùng token.
func (s *Service) commit(ctx context.Context, positions []kafkax.Position) error {
	if len(positions) == 0 {
		return nil
	}
	commit := s.wrapCommit(s.cons.CommitPositions)
	for backoff := 100 * time.Millisecond; ; backoff = min(backoff*2, 10*time.Second) {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), commitTimeout)
		err := commit(cctx, positions)
		cancel()
		if err == nil {
			s.deps.succeeded(ctx, writer.Kafka)
			return nil
		}
		if errors.Is(err, kafkax.ErrFenced) || errclass.Of(err) != errclass.Transient {
			return err
		}
		if ctx.Err() != nil {
			s.log.WarnContext(ctx, "commit events.norm on shutdown", logging.KeyError, err, logging.KeyCount, len(positions))
			return writer.ErrStopped
		}
		s.deps.failed(ctx, writer.Kafka, err, backoff)
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
		case <-t.C:
		}
	}
}

// rejoin thay consumer có commit bị nhóm từ chối. Tạo mới chứ không dùng tiếp: khi lý do là
// REBALANCE_IN_PROGRESS, client cũ vẫn giữ partition và đọc tiếp từ sau những bản ghi vừa bỏ, nên
// commit kế tiếp nhảy qua chúng và mất dữ liệu. Consumer mới đọc lại từ offset đã commit, kèm khai
// báo của lô đang dở.
func (s *Service) rejoin(ctx context.Context, cause error) error {
	s.log.WarnContext(ctx, "commit refused by consumer group, rejoining from committed offsets", logging.KeyError, cause)
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), reopenTimeout)
	defer cancel()
	s.cons.Close(cctx)
	cons, err := kafkax.NewConsumer(s.cfg.Kafka, s.cfg.Group, s.cfg.Topic)
	if err != nil {
		return err
	}
	s.cons = cons
	return nil
}
