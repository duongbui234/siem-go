package consume

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/duongbui234/siem-go/internal/alertcase/store"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

const (
	// drainTimeout là hạn cho việc phải làm xong dù đang tắt: giao dịch của bản ghi đang ghi, và
	// lần commit offset cuối (LLD 06-12 mục 2.2). Cũng là hạn một giao dịch lúc thường, để
	// PostgreSQL treo thành lỗi Transient chứ không giữ consumer mãi.
	drainTimeout = 10 * time.Second
	minBackoff   = 100 * time.Millisecond
	maxBackoff   = 10 * time.Second
	// outageAfter: sự cố kho dài quá chừng này thì log ERROR một lần (quy-tac-code mục 4).
	outageAfter = 5 * time.Minute
)

// Metrics là bộ đếm ở 06-7 mục 8.1.
type Metrics struct {
	received     prometheus.Counter
	created      *prometheus.CounterVec // severity
	deduplicated prometheus.Counter
	invalid      prometheus.Counter
}

// NewMetrics tạo và đăng ký metric. Nhãn severity ra đủ năm giá trị từ đầu, để rate() thấy được
// cảnh báo đầu tiên của một mức (từ 0 lên 1) thay vì một chuỗi vừa xuất hiện.
func NewMetrics(reg prometheus.Registerer) (*Metrics, error) {
	m := &Metrics{
		received: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "siem_alert_received_total",
			Help: "Records of the alert topic fully handled, including duplicates and invalid ones.",
		}),
		created: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_alert_created_total",
			Help: "New alerts stored, by severity.",
		}, []string{"severity"}),
		deduplicated: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "siem_alert_deduplicated_total",
			Help: "Replayed firings dropped because their signal_id was already stored.",
		}),
		invalid: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "siem_alert_invalid_total",
			Help: "Records skipped because they violate the alert contract. Each one is a bug to fix.",
		}),
	}
	for s := store.SeverityInfo; s <= store.SeverityCritical; s++ {
		m.created.WithLabelValues(s.String())
	}
	var errs []error
	for _, c := range []prometheus.Collector{m.received, m.created, m.deduplicated, m.invalid} {
		if err := reg.Register(c); err != nil {
			errs = append(errs, fmt.Errorf("register alert metric: %w", err))
		}
	}
	return m, errors.Join(errs...)
}

// Source là phần của kafkax.Consumer mà Loop dùng. Interface để test chạy một sự cố kho dài nhiều
// phút bằng synctest, nơi không có I/O mạng.
type Source interface {
	Poll(ctx context.Context) ([]*kgo.Record, error)
	Commit(ctx context.Context, recs ...*kgo.Record) error
	AllowRebalance()
}

// Recorder là phần của store.Store mà Loop dùng.
type Recorder interface {
	Record(ctx context.Context, a store.Alert, signalID ids.SignalID) (store.Outcome, error)
}

// Loop đọc topic alert và ghi kho.
type Loop struct {
	gate  *install.Gate
	kafka Source
	store Recorder
	m     *Metrics
	log   *slog.Logger
	// outage thuộc Loop chứ không thuộc một bản ghi: bản ghi gặp sự cố rồi bị kho từ chối giá trị
	// thì sự cố chỉ đóng ở lần ghi được kế tiếp.
	outage *errclass.OutageTracker
}

// NewLoop tạo vòng đọc; gate kiểm mã bản cài của từng cảnh báo. Người gọi đóng c sau khi Run trả về.
func NewLoop(c Source, s Recorder, gate *install.Gate, m *Metrics, log *slog.Logger) *Loop {
	return &Loop{kafka: c, store: s, gate: gate, m: m, log: log, outage: errclass.NewOutageTracker(outageAfter)}
}

// Run đọc tới khi ctx bị huỷ (trả nil) hoặc gặp lỗi nhóm Bug (trả lỗi đó), trong đó có cảnh báo của
// bản cài khác: cả lô được giải mã trước khi ghi cảnh báo nào, nên lúc đó chưa ghi gì. Mỗi cảnh báo một giao
// dịch, tuần tự theo thứ tự đọc; offset của cả lô commit một lần sau khi mọi cảnh báo trong đó đã
// ghi. Sập ở giữa thì lô được đọc lại, signal_id đã có nên không đổi kết quả (06-7 mục 3 bước 5).
//
// Kho hay Kafka không dùng được thì báo vào p bằng SetDependency; /readyz không đổi mã.
func (l *Loop) Run(ctx context.Context, p *health.Probe) error {
	for {
		recs, err := l.kafka.Poll(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if kafkax.Unusable(err) {
			l.kafka.AllowRebalance()
			return fmt.Errorf("poll alert topic: %w", err) // chưa commit gì: lần sau đọc lại
		}
		if err != nil {
			// Lỗi fetch của một partition: franz-go tự thử lại; recs của partition khác vẫn phải
			// xử lý (kafkax.Poll).
			l.log.WarnContext(ctx, "poll alert topic", logging.KeyError, err)
		}
		batch, err := l.decode(recs)
		if err != nil {
			l.kafka.AllowRebalance()
			return err
		}
		done := 0
		var stop error
		for _, d := range batch {
			if stop = l.handle(ctx, p, d); stop != nil {
				break
			}
			done++
			if ctx.Err() != nil {
				break // tắt: bản ghi vừa rồi đã xong, phần còn lại đọc lại lần sau
			}
		}
		if err := l.commit(ctx, p, recs[:done]); err != nil {
			return err
		}
		if errors.Is(stop, errStopping) {
			return nil
		}
		if stop != nil {
			return stop
		}
	}
}

// commit ghi offset của phần đã xong trong lô; chạy cả khi đang tắt vì phần đó đã bền ở PostgreSQL.
// Lỗi commit thường chỉ log: lô được đọc lại. Riêng topic bị tạo lại thì trả lỗi để dừng target.
func (l *Loop) commit(ctx context.Context, p *health.Probe, recs []*kgo.Record) error {
	if len(recs) == 0 {
		l.kafka.AllowRebalance()
		return nil
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), drainTimeout)
	defer cancel()
	if err := l.kafka.Commit(cctx, recs...); err != nil {
		if errors.Is(err, kafkax.ErrTopicRecreated) {
			return err
		}
		// Không mất và không đếm hai lần: lô được đọc lại và mọi signal_id đã có.
		if errclass.Of(err) == errclass.Transient && !errors.Is(err, kafkax.ErrFenced) {
			p.SetDependency(health.Kafka, false)
		}
		l.log.WarnContext(ctx, "commit alert offsets", logging.KeyError, err, logging.KeyCount, len(recs))
		return nil
	}
	p.SetDependency(health.Kafka, true)
	return nil
}

// errStopping báo tiến trình tắt khi bản ghi chưa ghi được.
var errStopping = errors.New("stopping before record is stored")

// decoded là một bản ghi đã giải mã: hit dùng được khi err là nil.
type decoded struct {
	rec *kgo.Record
	hit Hit
	err error
}

// decode giải mã cả lô. Chỉ trả lỗi khi có cảnh báo của bản cài khác, kèm toạ độ của nó; bản ghi
// hỏng được giữ lại cùng lỗi để handle bỏ qua đúng thứ tự.
func (l *Loop) decode(recs []*kgo.Record) ([]decoded, error) {
	out := make([]decoded, len(recs))
	for i, r := range recs {
		hit, err := Decode(r.Key, r.Value, l.gate)
		if _, foreign := errors.AsType[*install.MismatchError](err); foreign {
			return nil, fmt.Errorf("%w (topic %s, partition %d, offset %d)", err, r.Topic, r.Partition, r.Offset)
		}
		out[i] = decoded{rec: r, hit: hit, err: err}
	}
	return out, nil
}

// handle xử lý xong một bản ghi: đã ghi kho, hoặc đã bỏ vì sai lược đồ. Trả errStopping khi tắt
// giữa lúc thử lại, và lỗi khác khi gặp lỗi nhóm Bug; cả hai đều để bản ghi lại cho lần sau.
func (l *Loop) handle(ctx context.Context, p *health.Probe, d decoded) error {
	r, hit := d.rec, d.hit
	if d.err != nil {
		l.skip(ctx, r, d.err)
		return nil
	}
	out, err := l.record(ctx, p, hit)
	switch {
	case err == nil:
	case errclass.Of(err) == errclass.Data:
		// Thử lại luôn lỗi y hệt, còn dừng thì một cảnh báo hỏng chặn mọi cảnh báo sau nó.
		l.skip(ctx, r, err)
		return nil
	default:
		return fmt.Errorf("store alert at %s[%d]@%d: %w", r.Topic, r.Partition, r.Offset, err)
	}
	l.m.received.Inc()
	switch out {
	case store.Created:
		l.m.created.WithLabelValues(hit.Alert.Severity.String()).Inc()
	case store.Duplicate:
		l.m.deduplicated.Inc()
	case store.Merged:
	}
	return nil
}

// skip đếm và ghi lại một bản ghi bị bỏ. ERROR vì cảnh báo do chính siem-go sinh: bản sai là lỗi
// phần mềm và là một cảnh báo bị mất. Chỉ ghi toạ độ và lý do, không ghi nội dung (T-17).
func (l *Loop) skip(ctx context.Context, r *kgo.Record, reason error) {
	l.m.received.Inc()
	l.m.invalid.Inc()
	l.log.ErrorContext(ctx, "invalid alert skipped", logging.KeyTopic, r.Topic,
		logging.KeyPartition, r.Partition, logging.KeyOffset, r.Offset, logging.KeyReason, reason.Error())
}

// record ghi hit, thử lại không giới hạn khi kho tạm thời không dùng được. Không giới hạn số lần
// vì bỏ cuộc là mất cảnh báo; lag, /readyz và siem_dependency_up cho người vận hành thấy.
func (l *Loop) record(ctx context.Context, p *health.Probe, hit Hit) (store.Outcome, error) {
	for backoff := minBackoff; ; backoff = min(backoff*2, maxBackoff) {
		// Tách khỏi việc huỷ của ctx: giao dịch đang chạy khi có lệnh tắt được làm nốt, thay vì
		// bị cắt ở chỗ không biết đã commit hay chưa.
		wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), drainTimeout)
		out, err := l.store.Record(wctx, hit.Alert, hit.SignalID)
		cancel()
		if err == nil {
			p.SetDependency(health.Postgres, true)
			if o, was := l.outage.Recovered(time.Now()); was {
				l.log.InfoContext(ctx, "alert store recovered", logging.KeyCount, o.Failures, logging.KeyDuration, o.Duration)
			}
			return out, nil
		}
		if errclass.Of(err) != errclass.Transient {
			return 0, err
		}
		if ctx.Err() != nil {
			return 0, errStopping
		}
		p.SetDependency(health.Postgres, false)
		o := l.outage.Failed(time.Now())
		attrs := []any{
			logging.KeyError, err, logging.KeyCount, o.Failures,
			logging.KeyDuration, o.Duration, logging.KeyRetryIn, backoff,
		}
		if o.Prolonged {
			l.log.ErrorContext(ctx, "alert store unavailable for too long", attrs...)
		} else {
			l.log.WarnContext(ctx, "store alert, retrying", attrs...)
		}
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
			return 0, errStopping
		case <-t.C:
		}
	}
}
