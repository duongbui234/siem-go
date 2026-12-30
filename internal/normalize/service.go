package normalize

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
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
	// produceTimeout giới hạn một lần ghi, để Kafka treo không giữ lô mãi mà được thử lại có
	// backoff.
	produceTimeout = 30 * time.Second
	maxBackoff     = 10 * time.Second
	// stallAfter là lúc một lần ghi chưa trả lời bị coi là Kafka chết trong /readyz. Cần đồng hồ
	// riêng vì bản ghi đã gửi không huỷ được (TD-27): lời gọi có thể treo quá produceTimeout.
	stallAfter = 30 * time.Second
	// partitionFetch là trần byte mỗi partition trong một lần đọc. Lô đã đọc thì được ghi nốt dù hàng đợi vừa
	// chạm ngưỡng, nên một lần đọc phải nhỏ so với phần dự trữ 10% của events.norm: với mặc định 1 MiB, bản
	// cài khai 1 EPS (partition 16 MB) và dòng log ngắn thì một lần đọc sinh ra khoảng 2,5 MB, tức 16%.
	partitionFetch = 256 << 10
	// splitChunk là số sự kiện tách từ mảng gom đủ thì ghi ngay, trước khi đọc tiếp lô (LLD 13 mục 3.1): một lô 500
	// dòng nhân 1.000 phần tử không được nằm hết trong bộ nhớ.
	splitChunk = 10_000
)

// Config là cấu hình của target normalizer.
type Config struct {
	Kafka kafkax.Config
	// Gate kiểm mã bản cài của từng bản ghi đọc được. Bắt buộc.
	Gate *install.Gate
	// Fill đo hàng đợi OutputTopic. Bắt buộc. Nó gần đầy thì target thôi đọc InputTopic, để Kafka không
	// phải xoá phần event-sink chưa ghi vào kho (INV-01).
	Fill *kafkax.Fill
	// Table là bảng nguồn đang giữ. Bắt buộc. Chưa có bản đầu tiên thì target không đọc Kafka.
	Table Table
	// Parsers là bảng parser người dùng đang giữ. Bắt buộc, để quên nối thì không khởi động thay vì lặng lẽ bỏ qua
	// parser người vận hành đã thêm. Chưa có bản đầu tiên thì target không đọc Kafka.
	Parsers UserParsers
	// Group, InputTopic, OutputTopic, DLQTopic là tên thật, đã ghép tiền tố. Bắt buộc: không có
	// mặc định, để quên truyền thì không khởi động thay vì đọc topic của bản cài khác.
	Group, InputTopic, OutputTopic, DLQTopic string
}

// ErrNoTable là lỗi tạo target khi thiếu bảng nguồn: lỗi ghép target.
var ErrNoTable = errors.New("normalizer source table missing")

// ErrNoParsers là lỗi tạo target khi thiếu bảng parser người dùng: lỗi ghép target.
var ErrNoParsers = errors.New("normalizer user parser table missing")

// ErrNoGate là lỗi tạo target khi thiếu cửa kiểm mã bản cài: lỗi ghép target.
var ErrNoGate = errors.New("normalizer install gate missing")

// ErrNoFill là lỗi tạo target khi thiếu phép đo hàng đợi: lỗi ghép target. Chạy thiếu nó thì không ai biết
// events.norm sắp đầy.
var ErrNoFill = errors.New("normalizer queue measurement missing")

// ErrNoTopics là lỗi tạo target khi thiếu tên nhóm đọc hay topic: lỗi ghép target, không phải cấu hình.
var ErrNoTopics = errors.New("normalizer group or topic name missing")

// Service là target normalizer đang chạy.
type Service struct {
	cons *kafkax.Consumer
	prod *kafkax.Producer
	n    *Normalizer
	fill *kafkax.Fill
	log  *slog.Logger
	out  string
	dlq  string
	// loaded đóng khi bảng nguồn có bản đầu tiên, parsersLoaded khi bảng parser có.
	loaded        <-chan struct{}
	parsersLoaded <-chan struct{}
	skips         skipCounter // dòng parser bỏ, chờ app lấy ra ghi
	// chunk là splitChunk; test hạ nó xuống để có nhiều khúc từ một lô nhỏ. afterChunk, chỉ test đặt, chạy sau khi một
	// khúc đã bền: trả lỗi là giả một tiến trình chết giữa hai khúc.
	chunk      int
	afterChunk func() error
}

// New đăng ký metric và tạo client Kafka. Chưa đọc gì: việc bắt đầu ở Run.
func New(cfg Config, log *slog.Logger, reg prometheus.Registerer, opts ...Option) (*Service, error) {
	if cfg.Table == nil {
		return nil, ErrNoTable
	}
	if cfg.Parsers == nil {
		return nil, ErrNoParsers
	}
	if cfg.Group == "" || cfg.InputTopic == "" || cfg.OutputTopic == "" || cfg.DLQTopic == "" {
		return nil, ErrNoTopics
	}
	if cfg.Gate == nil {
		return nil, ErrNoGate
	}
	if cfg.Fill == nil {
		return nil, ErrNoFill
	}
	m, err := NewMetrics(reg)
	if err != nil {
		return nil, err
	}
	if cfg.Kafka.ClientID == "" {
		cfg.Kafka.ClientID = "normalizer"
	}
	// Sự kiện đi đúng số partition của bản ghi vào: events.norm và ingest.raw cùng 12 partition
	// (Guard kiểm), nên tải chia như nhau. Topic lỗi ít partition hơn nên không giữ số.
	prod, err := kafkax.NewProducer(cfg.Kafka, kafkax.KeepPartition(cfg.OutputTopic), cfg.Fill.Hook())
	if err != nil {
		return nil, err
	}
	kafka := cfg.Kafka
	kafka.PartitionFetch = partitionFetch
	cons, err := kafkax.NewConsumer(kafka, cfg.Group, cfg.InputTopic)
	if err != nil {
		prod.Close()
		return nil, err
	}
	opts = append([]Option{WithLogger(log), WithMetrics(m), WithDLQTopic(cfg.DLQTopic), WithUserParsers(cfg.Parsers)}, opts...)
	return &Service{
		cons: cons, prod: prod, n: NewNormalizer(NewSources(cfg.Table), cfg.Gate, opts...), fill: cfg.Fill, log: log,
		out: cfg.OutputTopic, dlq: cfg.DLQTopic, loaded: cfg.Table.Loaded(), parsersLoaded: cfg.Parsers.Loaded(),
		chunk: splitChunk,
	}, nil
}

// Run chạy hai việc cạnh nhau tới khi ctx bị huỷ (trả nil): chuẩn hoá (consume), và đo hàng đợi của
// events.norm. Một việc hỏng thì việc kia dừng theo và lỗi được trả về. Phép đo chạy cả khi target còn
// đang chờ bảng nguồn: hàng đợi có thể đã đầy từ trước.
func (s *Service) Run(ctx context.Context, p *health.Probe) error {
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error { return s.fill.Run(ctx) })
	g.Go(func() error { return s.consume(ctx, p) })
	return g.Wait()
}

// consume đọc ingest.raw tới khi ctx bị huỷ (trả nil) hay gặp bản ghi của bản cài khác (trả lỗi, không
// commit lô đó, ADR-0036 mục 8). Trước khi đọc, nó chờ bảng nguồn và bảng parser người dùng có bản đầu tiên: đọc sớm
// thì mọi nguồn đều "lạ", hay nguồn dùng parser người dùng ra Base Event không parser; log nằm yên trong Kafka thì
// không mất gì (LLD 03 mục 3.5, LLD 11 mục 3.4). Mỗi lô Poll được xử lý tuần tự theo thứ tự đọc (giữ
// thứ tự theo partition), produce toàn bộ đầu ra và chờ Kafka xác nhận, rồi mới commit offset
// của lô (F-04). Sập giữa lô thì lô được đọc lại: events.norm có thêm bản trùng ở offset khác và
// kho có dòng trùng. event_id không đổi, nên phép đếm theo số event_id khác nhau vẫn đúng
// (INV-11, ADR-0024); kho không tự bỏ dòng trùng đó.
func (s *Service) consume(ctx context.Context, p *health.Probe) error {
	// Target đã khởi động; thiếu bảng nguồn được /readyz nói riêng, ở phần "snapshot".
	p.SetReady(true)
	for _, loaded := range []<-chan struct{}{s.loaded, s.parsersLoaded} {
		select {
		case <-loaded:
			continue
		default:
		}
		s.log.InfoContext(ctx, "waiting for the first source and parser snapshots before reading ingest.raw")
		select {
		case <-loaded:
		case <-ctx.Done():
			return nil
		}
	}
	for {
		if s.waitForRoom(ctx, p) != nil {
			return nil // đang tắt
		}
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

// outgoing là một đầu ra đang chờ bền, cùng bản ghi vào và kết quả chuẩn hoá của nó, để dựng thư
// lỗi thay thế khi Kafka từ chối nó vì quá to.
type outgoing struct {
	rec *kafkax.Record
	in  Record
	res Result
}

// waitForRoom chờ tới khi events.norm còn chỗ rồi mới cho đọc thêm; đang còn chỗ thì về ngay. Chỉ trả lỗi
// khi ctx huỷ. Gọi lúc không cầm lô nào: Poll giữ rebalance tới khi lô được chốt, nên vừa cầm lô vừa
// chờ thì cả nhóm không chia lại partition được, có khi nhiều giờ. ingest.raw đầy lên trong lúc này, và tới
// lượt ingest ngừng nhận.
//
// Ngoại lệ duy nhất là giữa hai khúc của một lô có dòng bị tách (handle): một lô nhỏ nở thành hàng trăm
// nghìn sự kiện thì ghi nốt sẽ đẩy events.norm qua ngưỡng và Kafka xoá phần chưa vào kho (INV-01). Giữ
// rebalance lâu là cái giá nhỏ hơn mất dữ liệu.
func (s *Service) waitForRoom(ctx context.Context, p *health.Probe) error {
	select {
	case <-s.fill.Measured():
	default: // chưa đo lần nào: chuyện thường lúc khởi động, không đáng một dòng WARN
		return s.fill.Wait(ctx)
	}
	ok, why := s.fill.Open()
	if ok {
		return nil
	}
	s.log.WarnContext(ctx, "stopped reading ingest.raw", logging.KeyReason, why)
	p.SetPaused(why)
	defer p.SetPaused("")
	if err := s.fill.Wait(ctx); err != nil {
		return err
	}
	s.log.InfoContext(ctx, "reading ingest.raw again")
	return nil
}

// handle xử lý một lô và commit. Trả nil kể cả khi bỏ lô lúc tắt: lô chưa commit sẽ được
// đọc lại, không mất. Trả lỗi khi lô có bản ghi của bản cài khác.
//
// Cả lô được biến đổi xong mới ghi, nên gặp bản ghi của bản cài khác thì chưa có gì được ghi và khởi động lại bao nhiêu
// lần cũng không sinh bản trùng. Riêng lô có dòng bị tách mảng: cứ đủ splitChunk sự kiện tách thì ghi khúc đó rồi đi
// tiếp. Offset chỉ được commit sau khi mọi khúc đã bền; chết giữa chừng thì đọc lại cả lô và ra đúng các mã cũ (INV-11),
// kho có thêm dòng trùng như mọi lần giao lại.
func (s *Service) handle(ctx context.Context, p *health.Probe, recs []*kafkax.Record) error {
	out := make([]outgoing, 0, len(recs))
	children := 0                    // sự kiện tách đang chờ ghi
	set := s.n.current(ctx)          // một tập parser cho cả lô
	var skipped map[string]SkipCount // dòng parser bỏ trong lô này; chỉ đếm khi lô đã bền
	for _, r := range recs {
		topicID, _ := s.cons.TopicID(r.Topic) // r vừa được đọc, nên mã đã có
		in := Record{Topic: r.Topic, TopicID: topicID, Partition: r.Partition, Offset: r.Offset, Key: r.Key, Value: r.Value}
		res, err := s.n.process(ctx, in, set)
		if err != nil {
			// Tắt giữa lúc chờ một nguồn lạ: bỏ cả lô chưa commit, lần sau đọc lại.
			if ctx.Err() != nil && errors.Is(err, context.Canceled) {
				s.cons.AllowRebalance()
				return nil
			}
			return err
		}
		if res.Skipped != SkipNone {
			skipped = count(skipped, res.Source, res.Skipped)
			continue // không ghi gì; offset của nó được commit cùng lô
		}
		if res.DeadLetter != nil {
			o, err := s.encode(in, res)
			if err != nil {
				return err
			}
			out = append(out, o)
			continue
		}
		for _, event := range res.Events() {
			o, err := s.encode(in, Result{Event: event})
			if err != nil {
				return err
			}
			out = append(out, o)
		}
		if children += len(res.Children); children < s.chunk {
			continue
		}
		durable, err := s.produce(ctx, p, out)
		if err != nil {
			return err
		}
		if !durable {
			s.cons.AllowRebalance()
			return nil
		}
		clear(out) // khúc đã bền: thả bản mã hoá của nó
		out, children = out[:0], 0
		if s.afterChunk != nil {
			if err := s.afterChunk(); err != nil {
				return err
			}
		}
		if s.waitForRoom(ctx, p) != nil {
			s.cons.AllowRebalance()
			return nil // đang tắt
		}
	}

	durable, err := s.produce(ctx, p, out)
	if err != nil {
		return err // chưa commit: lần sau đọc lại lô này
	}
	if !durable {
		s.cons.AllowRebalance()
		return nil
	}
	s.skips.merge(skipped)
	// Đã bền ở events.norm hoặc DLQ: commit được kể cả khi đang tắt.
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), drainTimeout)
	defer cancel()
	if err := s.cons.Commit(cctx, recs...); err != nil {
		if kafkax.Unusable(err) { // topic bị tạo lại, hay tiến trình khác cùng instance
			return err
		}
		// Không mất dữ liệu: lô sẽ được đọc lại và produce lại cùng event_id.
		if errclass.Of(err) == errclass.Transient && !errors.Is(err, kafkax.ErrFenced) {
			p.SetDependency(health.Kafka, false)
		}
		s.log.WarnContext(ctx, "commit ingest.raw offsets", logging.KeyError, err, logging.KeyCount, len(recs))
	}
	return nil
}

// produce ghi out và chờ xác nhận, thử lại có backoff tới khi mọi bản đã bền. Mỗi vòng chỉ gửi lại
// bản chưa bền. Bản quá to được đổi thành thư lỗi không nội dung và gửi ngay, vì chờ không làm nó
// nhỏ đi. Khi ctx bị huỷ, thử thêm đúng một lần trong drainTimeout rồi bỏ. durable = true khi mọi
// bản đã bền. Lỗi chỉ khi thử lại không bao giờ được: topic đích bị tạo lại
// (kafkax.ErrTopicRecreated), hay không mã hoá được thư lỗi.
//
// Kafka treo sau khi nhận yêu cầu thì ProduceEach chờ quá hạn của ctx (xem kafkax.Producer): lúc
// tắt, app bỏ sau shutdown_timeout và lô được đọc lại.
func (s *Service) produce(ctx context.Context, p *health.Probe, out []outgoing) (durable bool, err error) {
	if len(out) == 0 {
		return true, nil // cả lô bị parser bỏ: không có gì để hỏi Kafka
	}
	backoff := 100 * time.Millisecond
	for {
		limit := produceTimeout
		if ctx.Err() != nil {
			limit = drainTimeout
		}
		recs := make([]*kafkax.Record, len(out))
		for i, o := range out {
			recs[i] = o.rec
		}
		pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)
		marked := make(chan struct{})
		stall := time.AfterFunc(stallAfter, func() {
			p.SetDependency(health.Kafka, false)
			close(marked)
		})
		errs := s.prod.ProduceEach(pctx, recs...)
		if !stall.Stop() {
			<-marked // đã chạy: chờ nó xong để kết quả thật bên dưới không bị nó đè
		}
		cancel()

		var left []outgoing
		var failed error // lỗi đáng chờ rồi gửi lại
		for i, err := range errs {
			switch o := out[i]; {
			case err == nil:
			case errors.Is(err, kafkax.ErrTopicRecreated):
				return false, err
			case errors.Is(err, kafkax.ErrTooLarge) && hasContent(o.res):
				// Thư lỗi thay thế không còn nội dung nên đi nhánh default nếu vẫn bị từ chối.
				small, encErr := s.encode(o.in, s.n.TooLarge(o.in, o.res))
				if encErr != nil {
					return false, encErr
				}
				left = append(left, small)
			default:
				failed = err
				left = append(left, o)
			}
		}
		if len(left) == 0 {
			p.SetDependency(health.Kafka, true)
			return true, nil
		}
		out = left
		if failed == nil {
			continue
		}
		if ctx.Err() != nil {
			s.log.WarnContext(ctx, "drop unconfirmed batch on shutdown", logging.KeyError, failed, logging.KeyCount, len(out))
			return false, nil
		}
		// Kafka không nhận (Transient): dừng partition, không commit.
		p.SetDependency(health.Kafka, false)
		s.log.WarnContext(ctx, "produce events.norm, retrying", logging.KeyError, failed, logging.KeyCount, len(out), logging.KeyDuration, backoff)
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
		case <-t.C:
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

// hasContent báo res còn gì để bỏ bớt khi quá to: một sự kiện, hay thư lỗi còn khoá, giá trị.
func hasContent(res Result) bool {
	return res.DeadLetter == nil || len(res.DeadLetter.Key) > 0 || len(res.DeadLetter.Value) > 0
}

// encode đổi Result của bản ghi in thành bản ghi Kafka của events.norm hoặc topic lỗi. Không đặt
// khoá, như ingest.raw. Sự kiện mang số partition của in (producer giữ số đó cho events.norm); thư
// lỗi để producer rải trên các partition của topic lỗi và tự giữ khoá gốc trong DeadLetter.key.
func (s *Service) encode(in Record, res Result) (outgoing, error) {
	var msg proto.Message = res.Event
	rec := &kafkax.Record{Topic: s.out, Partition: in.Partition}
	if res.DeadLetter != nil {
		msg, rec = res.DeadLetter, &kafkax.Record{Topic: s.dlq}
	}
	b, err := proto.Marshal(msg)
	if err != nil {
		return outgoing{}, fmt.Errorf("encode %s record: %w", rec.Topic, err)
	}
	rec.Value = b
	return outgoing{rec: rec, in: in, res: res}, nil
}

// Close rời consumer group trong hạn của ctx rồi đóng producer. Run đã trả về nên không còn
// bản ghi nào chờ xác nhận.
func (s *Service) Close(ctx context.Context) error {
	s.cons.Close(ctx)
	s.prod.Close()
	return nil
}
