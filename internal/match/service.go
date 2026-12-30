package match

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/proto"

	alertv1 "github.com/duongbui234/siem-go/gen/siem/alert/v1"
	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/query"
)

// Group là tên gốc của nhóm đọc; app ghép tiền tố của bản cài vào trước. Nhiều matcher cùng nhóm chia nhau
// partition của events.norm, và nhóm này tách khỏi event-sink nên matcher chậm hay chết không làm kho chậm.
const Group = "matcher"

const (
	// batchRecords là số bản ghi nhiều nhất của một lô (LLD 12 mục 6): tập luật đổi ở ranh giới lô, và rebalance bị
	// giữ trong lúc khớp.
	batchRecords = 500
	// flushRecords và flushBytes là lúc các tín hiệu đang gom phải được ghi đi trước khi khớp tiếp. Một lô 500 sự
	// kiện với 2.000 luật khớp hết là một triệu tín hiệu, mỗi cái mang cả sự kiện: gom hết rồi mới ghi thì hết bộ
	// nhớ (INV-10).
	flushRecords = 1000
	flushBytes   = 8 << 20
	// drainTimeout là hạn cho lô dở khi tắt: ghi lần cuối và commit. Nhỏ hơn shutdown_timeout mặc định 30 s.
	drainTimeout = 10 * time.Second
	// produceTimeout giới hạn một lần ghi, để Kafka treo thì lô được thử lại có backoff.
	produceTimeout = 30 * time.Second
	// pollWait là thời gian chờ nhiều nhất của một lần đọc, để nhịp báo và việc bật lại luật vẫn chạy khi không có sự
	// kiện nào.
	pollWait = time.Second
	// stallAfter là lúc một lần ghi chưa trả lời bị coi là Kafka chết trong /readyz: bản ghi đã gửi không huỷ được
	// (TD-27), nên lời gọi có thể treo quá produceTimeout.
	stallAfter = 30 * time.Second
	maxBackoff = 10 * time.Second
)

// Rules là tập luật matcher đang giữ; app hiện thực nó trên bản chụp của bảng luật. Chỉ goroutine của Run gọi.
type Rules interface {
	// Current trả tập mới nhất. Chỉ gọi sau khi Loaded đóng, và khi đó không nil.
	Current() *Set
	// Loaded đóng khi có bản đầu tiên, từ đĩa hay từ PostgreSQL.
	Loaded() <-chan struct{}
}

// Config là cấu hình của target matcher.
type Config struct {
	Kafka kafkax.Config
	// Install là mã của bản cài, ghi vào mọi bản ghi của alert.
	Install uuid.UUID
	// Group, InputTopic, AlertTopic là tên thật, đã ghép tiền tố. Bắt buộc.
	Group, InputTopic, AlertTopic string
	// Rules là tập luật. Bắt buộc: chưa có bản đầu tiên thì target không đọc Kafka.
	Rules Rules
	// Decode giải và kiểm một bản ghi events.norm bằng đúng phép kiểm của event-sink. Bắt buộc. Lỗi
	// *install.MismatchError làm target dừng; lỗi khác là bản ghi sink cũng đẩy vào DLQ, matcher đếm và bỏ qua.
	Decode func(*kafkax.Record) (*eventv1.NormalizedEvent, error)
}

// Lỗi ghép target: thiếu một phần bắt buộc thì không khởi động.
var (
	ErrNoRules   = errors.New("matcher rule set missing")
	ErrNoDecoder = errors.New("matcher record decoder missing")
	ErrNoTopics  = errors.New("matcher group or topic name missing")
	ErrNoInstall = errors.New("matcher install id missing")
)

// ProduceFunc ghi các bản ghi và trả lỗi của từng bản (kafkax.Producer.ProduceEach).
type ProduceFunc func(ctx context.Context, recs ...*kafkax.Record) []error

// CommitFunc ghi vị trí đã xử lý lên Kafka (kafkax.Consumer.CommitPositions).
type CommitFunc func(ctx context.Context, positions []kafkax.Position) error

// Option đổi một phần của Service.
type Option func(*options)

// options gom phần mà Option đổi được.
type options struct {
	wrapProduce  func(ProduceFunc) ProduceFunc
	wrapCommit   func(CommitFunc) CommitFunc
	wrapEvaluate func(EvaluateFunc) EvaluateFunc
	now          func() time.Time
}

// WithProduce bọc lệnh ghi alert thật, để test làm một lần ghi hỏng.
func WithProduce(wrap func(ProduceFunc) ProduceFunc) Option {
	return func(o *options) { o.wrapProduce = wrap }
}

// WithCommit bọc lệnh commit thật, để test dựng cảnh tiến trình chết đúng trước lúc commit.
func WithCommit(wrap func(CommitFunc) CommitFunc) Option {
	return func(o *options) { o.wrapCommit = wrap }
}

// WithEvaluate bọc phép khớp thật, để test dựng một luật panic hay chậm.
func WithEvaluate(wrap func(EvaluateFunc) EvaluateFunc) Option {
	return func(o *options) { o.wrapEvaluate = wrap }
}

// WithClock thay đồng hồ của phần ngắt luật (đo CPU, nhịp báo, lùi dần), để test đi 5 phút trong một lệnh.
func WithClock(now func() time.Time) Option {
	return func(o *options) { o.now = now }
}

// Service là target matcher đang chạy. Run chạy đúng một goroutine khớp; Close gọi sau khi Run đã trả về.
type Service struct {
	cons    *kafkax.Consumer
	prod    *kafkax.Producer
	insp    *kafkax.Inspector // chỉ để đo tồn đọng; stopLag gỡ số đo đó trước khi đóng insp
	stopLag func()
	produce ProduceFunc
	commit  CommitFunc
	m       *metrics
	log     *slog.Logger
	rules   Rules
	decode  func(*kafkax.Record) (*eventv1.NormalizedEvent, error)
	install uuid.UUID
	alert   string
	// guard ngắt riêng luật hỏng; eval là guard.match, gán một lần để vòng nóng không tạo closure mỗi sự kiện.
	guard *breaker
	eval  EvaluateFunc
}

// New kiểm cấu hình, đăng ký số đo và tạo client Kafka. Chưa đọc gì: việc bắt đầu ở Run. Lỗi trả về thì mọi thứ
// đã mở được đóng lại.
func New(cfg Config, log *slog.Logger, reg prometheus.Registerer, opts ...Option) (*Service, error) {
	switch {
	case cfg.Rules == nil:
		return nil, ErrNoRules
	case cfg.Decode == nil:
		return nil, ErrNoDecoder
	case cfg.Group == "" || cfg.InputTopic == "" || cfg.AlertTopic == "":
		return nil, ErrNoTopics
	case cfg.Install == uuid.Nil:
		return nil, ErrNoInstall
	}
	if cfg.Kafka.ClientID == "" {
		cfg.Kafka.ClientID = "matcher"
	}
	o := options{
		wrapProduce:  func(p ProduceFunc) ProduceFunc { return p },
		wrapCommit:   func(c CommitFunc) CommitFunc { return c },
		wrapEvaluate: func(e EvaluateFunc) EvaluateFunc { return e },
		now:          time.Now,
	}
	for _, opt := range opts {
		opt(&o)
	}
	m, err := newMetrics(reg)
	if err != nil {
		return nil, err
	}
	s := &Service{
		m: m, log: log, rules: cfg.Rules, decode: cfg.Decode, install: cfg.Install, alert: cfg.AlertTopic,
	}
	if s.prod, err = kafkax.NewProducer(cfg.Kafka); err != nil {
		return nil, err
	}
	if s.insp, err = kafkax.NewInspector(cfg.Kafka); err != nil {
		s.prod.Close()
		return nil, err
	}
	if s.stopLag, err = kafkax.RegisterLag(reg, s.insp, cfg.Group, cfg.InputTopic); err != nil {
		s.insp.Close()
		s.prod.Close()
		return nil, err
	}
	if s.cons, err = kafkax.NewConsumer(cfg.Kafka, cfg.Group, cfg.InputTopic); err != nil {
		s.stopLag()
		s.insp.Close()
		s.prod.Close()
		return nil, err
	}
	s.produce = o.wrapProduce(s.prod.ProduceEach)
	s.commit = o.wrapCommit(s.cons.CommitPositions)
	s.guard = newBreaker(cfg.Install, o.now, o.wrapEvaluate(matchPlan), log, m)
	s.eval = s.guard.match
	return s, nil
}

// Run khớp events.norm tới khi ctx bị huỷ (trả nil). Nó chờ có tập luật đầu tiên rồi mới đọc: đọc sớm thì những sự
// kiện đó đi qua mà không luật nào được thử, và offset đã commit thì không quay lại. Mỗi lô: giải, khớp, ghi
// alert, chờ Kafka xác nhận hết, rồi commit offset. Chết giữa chừng thì lô được đọc lại và ghi lại cùng
// signal_id, nên jobs không mở cảnh báo hai lần (INV-05).
//
// Trả lỗi khi đọc tiếp là sai: topic bị tạo lại, tiến trình khác cùng instance, hay bản ghi của bản cài khác; lô đó
// không được commit.
func (s *Service) Run(ctx context.Context, p *health.Probe) error {
	// Target đã khởi động; thiếu bản chụp luật được /readyz nói riêng.
	p.SetReady(true)
	select {
	case <-s.rules.Loaded():
	default:
		s.log.InfoContext(ctx, "waiting for the first rule snapshot before reading events.norm")
		select {
		case <-s.rules.Loaded():
		case <-ctx.Done():
			return nil
		}
	}
	for {
		pctx, cancel := context.WithTimeout(ctx, pollWait)
		recs, err := s.cons.PollMax(pctx, batchRecords)
		cancel()
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, context.DeadlineExceeded) {
			err = nil // không có bản ghi mới: vẫn còn nhịp báo phải làm
		}
		if kafkax.Unusable(err) {
			return fmt.Errorf("poll events.norm: %w", err)
		}
		if err != nil {
			// Lỗi fetch của một partition: franz-go tự thử lại; recs của partition khác vẫn phải khớp.
			s.log.WarnContext(ctx, "poll events.norm", logging.KeyError, err)
		}
		if len(recs) == 0 {
			s.cons.AllowRebalance()
			if err := s.beat(ctx, p); err != nil {
				return err
			}
			continue
		}
		if err := s.handle(ctx, p, recs, s.cons.TakeLost()); err != nil {
			return err
		}
	}
}

// beat ghi các bản tin theo nhịp của bộ ngắt khi không có lô nào: luật bị ngắt báo mỗi phút, tới hạn thì bật lại. Lỗi
// chỉ khi Kafka hỏng theo cách thử lại không được.
func (s *Service) beat(ctx context.Context, p *health.Probe) error {
	s.guard.use(s.rules.Current())
	var out outbox
	if err := s.report(&out, s.guard.reports()); err != nil {
		return err
	}
	_, err := s.flush(ctx, p, &out)
	return err
}

// report thêm vào out các bản tin sức khoẻ, khoá là mã luật.
func (s *Service) report(out *outbox, health []*alertv1.RuleHealth) error {
	for _, h := range health {
		value, err := proto.Marshal(h)
		if err != nil {
			return fmt.Errorf("encode health of rule %s: %w", h.GetRuleId(), err)
		}
		out.add(&kafkax.Record{
			Topic: s.alert, Key: []byte(h.GetRuleId()), Value: value,
			Headers: []kafkax.Header{{Key: contract.AlertKindHeader, Value: []byte(contract.AlertKindRuleHealth)}},
		}, h.GetRuleId(), false)
	}
	return nil
}

// outbox gom các bản ghi của alert đang chờ ghi. rules giữ mã luật của từng bản ghi, để nêu đúng luật khi một bản bị từ
// chối; signal phân biệt tín hiệu (đếm sau khi bền) với bản tin sức khoẻ.
type outbox struct {
	records []*kafkax.Record
	rules   []string
	signal  []bool
	bytes   int
}

// add thêm một bản ghi của luật rule.
func (o *outbox) add(r *kafkax.Record, rule string, signal bool) {
	o.records, o.rules, o.signal = append(o.records, r), append(o.rules, rule), append(o.signal, signal)
	o.bytes += len(r.Value)
}

// full báo đã tới lúc ghi đi.
func (o *outbox) full() bool { return len(o.records) >= flushRecords || o.bytes >= flushBytes }

// handle khớp một lô rồi commit. lost là những đoạn Kafka đã xoá ngay trước lô này; chúng được báo cho mọi luật trong
// cùng lần ghi với tín hiệu của lô, nên chết trước khi commit thì lần sau thấy lại. Trả nil kể cả khi bỏ lô lúc tắt:
// lô chưa commit sẽ được đọc lại. Trả lỗi khi lô có bản ghi của bản cài khác (chưa gì được ghi) hay Kafka hỏng theo cách
// thử lại không được.
func (s *Service) handle(ctx context.Context, p *health.Probe, recs []*kafkax.Record, lost []kafkax.Lost) error {
	start := time.Now()
	// Giải cả lô trước khi ghi bản nào: gặp bản ghi của bản cài khác ở giữa lô thì dừng khi chưa có tín hiệu nào,
	// nên khởi động lại bao nhiêu lần cũng không sinh thêm bản.
	events := make([]*eventv1.NormalizedEvent, len(recs))
	for i, r := range recs {
		ev, err := s.decode(r)
		if _, foreign := errors.AsType[*install.MismatchError](err); foreign {
			return fmt.Errorf("read %s partition %d offset %d: %w", r.Topic, r.Partition, r.Offset, err)
		}
		if err != nil {
			// event-sink đẩy đúng những bản này vào DLQ, nên ở đây chỉ đếm.
			s.m.skipped.Inc()
			continue
		}
		events[i] = ev
	}

	set := s.rules.Current() // một tập cho cả lô
	s.guard.use(set)
	s.m.rules.Set(float64(set.Len()))
	var (
		row     query.Row
		hit     []*Rule
		out     outbox
		offered int
	)
	for i, ev := range events {
		if ev == nil {
			continue
		}
		offered++
		EventRow(&row, ev)
		s.guard.received = ev.GetReceivedAt().AsTime()
		hit = set.match(ev.GetClassUid(), &row, hit[:0], s.eval)
		for _, rule := range hit {
			if !s.guard.admit(rule, &row) {
				continue
			}
			if err := s.signal(&out, rule, ev, &row, recs[i].Value); err != nil {
				return err
			}
			if !out.full() {
				continue
			}
			if durable, err := s.flush(ctx, p, &out); err != nil {
				return err
			} else if !durable {
				s.cons.AllowRebalance()
				return nil
			}
		}
	}
	var reports []*alertv1.RuleHealth
	for _, gap := range lost {
		s.log.ErrorContext(ctx, "kafka deleted events before the realtime rules read them",
			logging.KeyPartition, gap.Partition, logging.KeyCount, gap.Records)
		reports = append(reports, s.guard.lost(gap.From, gap.To)...)
	}
	if err := s.report(&out, append(reports, s.guard.reports()...)); err != nil {
		return err
	}
	durable, err := s.flush(ctx, p, &out)
	if err != nil {
		return err // chưa commit: lần sau đọc lại lô này
	}
	if !durable {
		s.cons.AllowRebalance()
		return nil
	}
	s.m.events.Add(float64(offered))
	s.m.batch.Observe(time.Since(start).Seconds())
	return s.commitBatch(ctx, p, recs)
}

// signal thêm vào out bản ghi tín hiệu của luật rule trên sự kiện ev, row là dòng vừa khớp và raw là nguyên văn bản ghi
// events.norm của nó. Khoá là signal_id, tính từ mã bản cài, mã luật và mã sự kiện: đọc lại lô ra đúng khoá cũ.
func (s *Service) signal(out *outbox, rule *Rule, ev *eventv1.NormalizedEvent, row *query.Row, raw []byte) error {
	id := ids.InstantSignalID(s.install, rule.ID, ids.EventID(ev.GetEventId()))
	value, err := proto.Marshal(&alertv1.Signal{
		InstallId: s.install[:], RuleId: rule.ID, RuleVersion: rule.Version, Event: raw, Lookups: rule.lookups,
		FeedHits: feedHits(rule, row),
	})
	if err != nil {
		// Chỉ xảy ra khi mã luật không phải UTF-8: lỗi lập trình, không phải dữ liệu.
		return fmt.Errorf("encode signal of rule %s: %w", rule.ID, err)
	}
	out.add(&kafkax.Record{
		Topic: s.alert, Key: id[:], Value: value,
		Headers: []kafkax.Header{{Key: contract.AlertKindHeader, Value: []byte(contract.AlertKindSignal)}},
	}, rule.ID, true)
	return nil
}

// flush ghi mọi bản trong out và chờ Kafka xác nhận, thử lại có backoff tới khi bản nào cũng bền; mỗi vòng chỉ gửi
// lại bản chưa bền. Khi ctx bị huỷ, thử thêm đúng một lần trong drainTimeout rồi bỏ. durable = true khi out đã bền
// hết, và out được làm rỗng. Lỗi chỉ khi thử lại không bao giờ được (topic alert bị tạo lại).
//
// Bản quá to bị bỏ kèm log ERROR thay vì giữ cả lô mãi: normalizer chặn sự kiện ở 900 KB nên không xảy ra, mà nếu
// xảy ra thì chờ không làm bản ghi nhỏ đi.
func (s *Service) flush(ctx context.Context, p *health.Probe, out *outbox) (durable bool, err error) {
	recs, rules, signal := out.records, out.rules, out.signal
	backoff := 100 * time.Millisecond
	for len(recs) > 0 {
		limit := produceTimeout
		if ctx.Err() != nil {
			limit = drainTimeout
		}
		pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)
		marked := make(chan struct{})
		stall := time.AfterFunc(stallAfter, func() {
			p.SetDependency(health.Kafka, false)
			close(marked)
		})
		errs := s.produce(pctx, recs...)
		if !stall.Stop() {
			<-marked // đã chạy: chờ nó xong để kết quả thật bên dưới không bị nó đè
		}
		cancel()

		var (
			left       []*kafkax.Record
			leftRules  []string
			leftSignal []bool
			failed     error
		)
		for i, err := range errs {
			switch {
			case err == nil:
				if signal[i] {
					s.m.signals.WithLabelValues(rules[i]).Inc()
				}
			case errors.Is(err, kafkax.ErrTopicRecreated):
				return false, err
			case errors.Is(err, kafkax.ErrTooLarge):
				s.log.ErrorContext(ctx, "alert record is larger than the kafka record limit, dropped",
					logging.KeyRule, rules[i], logging.KeyError, err)
			default:
				failed = err
				left, leftRules, leftSignal = append(left, recs[i]), append(leftRules, rules[i]), append(leftSignal, signal[i])
			}
		}
		recs, rules, signal = left, leftRules, leftSignal
		if failed == nil {
			break
		}
		p.SetDependency(health.Kafka, false)
		if ctx.Err() != nil {
			s.log.WarnContext(ctx, "drop unconfirmed signals on shutdown", logging.KeyError, failed, logging.KeyCount, len(recs))
			return false, nil
		}
		s.log.WarnContext(ctx, "produce alert, retrying",
			logging.KeyError, failed, logging.KeyCount, len(recs), logging.KeyRetryIn, backoff)
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
		case <-t.C:
		}
		backoff = min(backoff*2, maxBackoff)
	}
	if len(out.records) > 0 {
		p.SetDependency(health.Kafka, true)
	}
	*out = outbox{}
	return true, nil
}

// commitBatch ghi vị trí sau lô recs, kèm giờ bản ghi cuối của mỗi partition (LLD 12 mục 3.9), rồi cho phép
// rebalance. Tín hiệu của lô đã bền nên commit được cả khi đang tắt. Commit hỏng tạm thời không mất gì: lô sau
// commit luôn phần này, còn tiến trình khác đọc lại thì ra cùng signal_id.
func (s *Service) commitBatch(ctx context.Context, p *health.Probe, recs []*kafkax.Record) error {
	defer s.cons.AllowRebalance()
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), drainTimeout)
	defer cancel()
	err := s.commit(cctx, kafkax.Processed(recs))
	if err == nil {
		return nil
	}
	if kafkax.Unusable(err) {
		return err
	}
	if errclass.Of(err) == errclass.Transient && !errors.Is(err, kafkax.ErrFenced) {
		p.SetDependency(health.Kafka, false)
	}
	s.log.WarnContext(ctx, "commit events.norm offsets", logging.KeyError, err, logging.KeyCount, len(recs))
	return nil
}

// Close rời consumer group trong hạn của ctx rồi đóng các client. Gọi sau khi Run đã trả về.
func (s *Service) Close(ctx context.Context) error {
	s.cons.Close(ctx)
	s.stopLag()
	s.insp.Close()
	s.prod.Close()
	return nil
}

// feedHits trả dòng của các bảng danh sách tải mà sự kiện row đã khớp ở luật rule, nil khi luật không đọc bảng nào như
// vậy. Chỉ chạy khi đã có tín hiệu, nên đường khớp của mọi sự kiện không trả thêm gì.
func feedHits(rule *Rule, row *query.Row) []*alertv1.FeedHit {
	if len(rule.Copy) == 0 {
		return nil
	}
	var out []*alertv1.FeedHit
	for _, h := range rule.Plan.Hits(row, rule.copyNames) {
		table := rule.Copy[slices.Index(rule.copyNames, h.Table)]
		cell := func(column string) string {
			if i := slices.Index(h.Columns, column); i >= 0 {
				return h.Cells[i]
			}
			return ""
		}
		out = append(out, &alertv1.FeedHit{Table: h.Table, Key: h.Cells[0], Sources: cell(table.Sources), Added: cell(table.Added)})
	}
	return out
}
