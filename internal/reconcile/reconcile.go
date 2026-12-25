// Package reconcile đối soát topic events.norm với kho sự kiện (INV-12): mọi offset mà event-sink đã chốt
// phải có trong kho. Còn thiếu thì đọc lại từ Kafka và ghi bù ngay trong lượt đó; bù không được thì nói ra
// thiếu bao nhiêu, ở đâu (LLD 05 mục 3.3, 3.4, ADR-0043).
//
// Mỗi lượt đếm lại cả phần đã kiểm, tới 6 ngày gần nhất, vì một khối mất sau khi đã kiểm thì không gì
// khác báo ra. Gói này không biết ClickHouse hay cách nối Kafka: nó khai ba interface nhỏ, app đưa hiện
// thực vào.
package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"maps"
	"math"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/offsets"
)

// JobName là tên việc trong siem.job_state; siemctl đọc trạng thái của nó.
const JobName = "reconcile"

const (
	every      = 5 * time.Minute
	retryAfter = time.Minute
	// recheck là phần đã kiểm được đếm lại ở mỗi lượt. Ngắn hơn hạn giữ log ngắn nhất (7 ngày) một ngày:
	// lâu hơn thì dòng kho đã xoá đúng hạn sẽ bị thấy là thiếu (ADR-0043).
	recheck = 6 * 24 * time.Hour
	// kafkaTimeout là hạn hai lần hỏi offset. Client Kafka tự thử lại tới khi ctx huỷ, nên không có hạn này
	// thì Kafka chết làm việc đứng mãi thay vì báo lỗi rồi thử lại.
	kafkaTimeout = 20 * time.Second
	// shownGaps là số dải thiếu ghi trong báo cáo; đủ để người vận hành biết chỗ mà nhìn.
	shownGaps = 20
)

// ErrCountMismatch là lỗi khi hai câu hỏi kho cho hai kết quả không thể cùng đúng. Lượt đó bị bỏ và mốc
// đứng yên: tin một bộ đếm sai thì tệ hơn không có bộ đếm, vì nó nói "đủ" thay cho mọi chỗ mất.
var ErrCountMismatch = errors.New("event store gave contradictory offset counts")

// Kafka là những gì đối soát hỏi Kafka. app ghép nó từ kafkax.Inspector và kafkax.ReadRange.
type Kafka interface {
	Bounds(ctx context.Context, topic string, since time.Time) (kafkax.Bounds, error)
	Committed(ctx context.Context, group, topic string) (map[int32]int64, error)
	ReadRange(ctx context.Context, s kafkax.Slice) iter.Seq2[*kafkax.Record, error]
}

// Replica là kho sự kiện, nhìn như một tập offset. storage.Events hiện thực nó.
type Replica interface {
	// CountOffsets đếm bao nhiêu offset của mỗi tập có trong kho; partition không có gì thì vắng.
	CountOffsets(ctx context.Context, topicID [16]byte, sets map[int32]offsets.Set) (map[int32]int64, error)
	// MissingOffsets trả những offset của want không có trong kho, từ thấp lên; có thể dừng sớm.
	MissingOffsets(ctx context.Context, topicID [16]byte, partition int32, want offsets.Set) (offsets.Set, error)
}

// Config là những gì một Reconciler cần; mọi trường bắt buộc.
type Config struct {
	Topic    string // events.norm, đã ghép tiền tố
	DLQTopic string // events.norm.dlq, nơi event-sink và Refiller để bản ghi mà kho từ chối
	Group    string // nhóm đọc của event-sink, đã ghép tiền tố
	Kafka    Kafka
	Replica  Replica
	Refiller Refiller
	DB       lease.DB      // đăng nhập bằng siem_app
	Gate     *install.Gate // nhận ra thư lỗi của bản cài khác
	Log      *slog.Logger
}

// Reconciler là việc đối soát. Mỗi lúc chỉ một lượt chạy: vòng việc nền giữ quyền cho nó.
type Reconciler struct {
	cfg      Config
	limits   limits
	missing  prometheus.Gauge
	refilled prometheus.Counter
	excused  *prometheus.CounterVec
}

// New đăng ký số đo và trả Reconciler; chưa hỏi hệ nào.
func New(cfg Config, reg prometheus.Registerer) (*Reconciler, error) {
	r := &Reconciler{cfg: cfg, limits: defaultLimits, missing: prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "siem_reconcile_missing_offsets",
		Help: "Committed offsets with no event in the store and no recorded reason after the last completed reconcile run. NaN until one completes.",
	}), refilled: prometheus.NewCounter(prometheus.CounterOpts{
		Name: "siem_reconcile_refilled_total",
		Help: "Events this process read back from Kafka because the store had lost them.",
	}), excused: prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "siem_reconcile_excused_total",
		Help: "Offsets this process recorded as absent from the store for a known reason. Reason lost means they are gone from Kafka too.",
	}, []string{"reason"})}
	// 0 nghĩa là "đã kiểm và đủ". Trước lượt đầu thì chưa biết, và NaN không khớp phép so sánh nào của cảnh
	// báo.
	r.missing.Set(math.NaN())
	for _, why := range Reasons {
		r.excused.WithLabelValues(string(why)) // có mặt từ đầu, để lần tăng đầu tiên cũng là một lần tăng
	}
	if err := errors.Join(reg.Register(r.missing), reg.Register(r.refilled), reg.Register(r.excused)); err != nil {
		return nil, fmt.Errorf("register reconcile metrics: %w", err)
	}
	return r, nil
}

// Job trả việc để đưa cho vòng việc nền.
func (r *Reconciler) Job() lease.Job {
	return lease.Job{Name: JobName, Period: every, Retry: retryAfter, Run: r.run, Observe: r.observe}
}

// observe đặt số đo từ báo cáo của lượt cuối.
func (r *Reconciler) observe(s lease.Status) {
	if rep, ok := ReadReport(s); ok {
		r.missing.Set(float64(rep.Missing))
	}
}

// Report là kết quả một lượt, lưu trong job_state để siemctl in và số đo đọc lại.
type Report struct {
	Topic      string           `json:"topic"`
	TopicID    uuid.UUID        `json:"topic_id"`
	Partitions int              `json:"partitions"`           // số partition của topic
	NotRead    []int32          `json:"not_read,omitempty"`   // partition có bản ghi mà event-sink chưa chốt gì
	CheckedTo  time.Time        `json:"checked_to"`           // mọi offset event-sink đã chốt trước giờ này đều đã được xét; zero khi còn dồn
	Checked    int64            `json:"checked"`              // số offset xét trong lượt
	Excused    int64            `json:"excused"`              // trong đó: thiếu có lý do
	ExcusedBy  map[Reason]int64 `json:"excused_by,omitempty"` // Excused, chia theo lý do
	Missing    int64            `json:"missing"`              // trong đó: vẫn thiếu không lý do sau khi đọc bù
	Refilled   int64            `json:"refilled,omitempty"`   // lượt này đã lấy lại được từ Kafka
	Gaps       []Gap            `json:"gaps,omitempty"`       // Missing nằm ở đâu, tối đa shownGaps dải đầu
	Asked      *Asked           `json:"asked,omitempty"`      // dải người vận hành nhờ kiểm, khi có
	Took       time.Duration    `json:"took_ns"`
	// FullSweep là thời gian để mọi phần được đếm lại một lần; 0 khi mỗi lượt đếm hết.
	FullSweep time.Duration `json:"full_sweep_ns,omitempty"`
}

// Gap là một dải thiếu của một partition.
type Gap struct {
	Partition int32 `json:"partition"`
	offsets.Range
}

// Request là yêu cầu của `siemctl reconcile run`. Giá trị zero là một lượt như thường, chạy ngay. Có dải
// thì dải đó được kiểm thêm, kể cả phần cũ hơn 6 ngày.
type Request struct {
	Gap
	// MarkLost: phần của dải mà kho không có và Kafka cũng không còn giữ thì ghi là mất hẳn, thay vì chỉ nói là không kiểm được. Không
	// ai biết kho đã xoá phần đó đúng hạn hay làm mất nó, nên chỉ người vận hành quyết được; nói quá phần mất thì an toàn hơn nói thiếu.
	// Bản lưu đứng chờ ở một chỗ như vậy tới khi có câu trả lời.
	MarkLost bool `json:"mark_lost,omitempty"`
}

// Asked là phần của báo cáo nói về dải trong Request.
type Asked struct {
	Gap
	Checked int64 `json:"checked"`        // số offset của dải được xét thêm; phần lượt nào cũng xét, hay chưa nhận, thì không tính
	Gone    int64 `json:"gone,omitempty"` // số offset của dải mà Kafka không còn giữ, nên không kiểm được
}

// ReadReport lấy báo cáo của lượt tốt gần nhất ra khỏi trạng thái việc; ok = false khi chưa có lượt nào.
func ReadReport(s lease.Status) (rep Report, ok bool) {
	return lease.ReportOf[Report](s)
}

// run là một lượt đối soát: đếm, tìm lý do và đọc bù cho chỗ thiếu, đếm lại chỗ đó, rồi ghi mốc cùng các lý
// do mới sau cùng, trong một giao dịch có kiểm thế hệ. Lỗi ở bất cứ bước nào thì mốc đứng yên và lượt sau
// làm lại từ đầu; phần đã bù thì ở lại trong kho.
func (r *Reconciler) run(ctx context.Context, h *lease.Held) (lease.Outcome, error) {
	started := time.Now()
	rep := Report{Topic: r.cfg.Topic, CheckedTo: started}
	parts, err := r.scope(ctx, started, &rep)
	if err != nil {
		return lease.Outcome{}, err
	}
	todo, behind, rounds := plan(parts, r.limits)
	rep.FullSweep = time.Duration(rounds) * every
	asked := r.asked(ctx, h)
	c, problems, err := r.prepare(ctx, rep.TopicID, parts, todo, asked)
	if err != nil {
		return lease.Outcome{}, err
	}
	if err := r.compare(ctx, rep.TopicID, c); err != nil {
		return lease.Outcome{}, err
	}
	var m mended
	if c.missing() > 0 {
		if m, err = r.mend(ctx, h, rep.TopicID, parts, c); err != nil {
			return lease.Outcome{}, err
		}
		rep.Refilled = m.refilled
		r.refilled.Add(float64(rep.Refilled))
	}

	save := make([]progress, 0, len(parts))
	for _, p := range parts {
		tail, sweep, w := c.tails[p.id], c.sweeps[p.id], todo[p.id]
		done := progress{partition: p.id, first: p.first, verified: tail.verified(p.verified), sweepTo: w.sweepTo, swept: w.swept}
		if sweep.r.To < w.slice.To { // quá nhiều dải có lý do: lượt sau quay tiếp từ chỗ dừng thật
			done.sweepTo = &sweep.r.To
		}
		if done.verified == p.to {
			done.verifiedTime = &started
		} else {
			rep.CheckedTo = time.Time{}
		}
		save = append(save, done)
	}
	stuck, err := r.stuck(ctx, rep.TopicID, c.gaps(), m.pending)
	if err != nil {
		return lease.Outcome{}, err
	}
	var added map[Reason]int64
	if err := h.Tx(ctx, func(tx pgx.Tx) (err error) {
		if added, err = insertNotes(ctx, tx, m.notes); err != nil {
			return err
		}
		return write(ctx, tx, rep.TopicID, save)
	}); err != nil {
		return lease.Outcome{}, err
	}
	r.count(added)
	r.logLost(ctx, m.notes)
	lost, found, err := r.lost(ctx)
	if err != nil {
		return lease.Outcome{}, err
	}
	if found {
		problems = append(problems, lost)
	}
	c.fill(&rep, asked)
	rep.Took = time.Since(started)
	if stuck != nil {
		problems = append(problems, lease.Problem{
			Key: "reconcile-stuck", Urgent: true,
			Text: fmt.Sprintf("kho thiếu %d sự kiện của %s mà đọc bù không lấy lại được, chỗ đầu tiên là partition %d offset %s",
				rep.Missing, r.cfg.Topic, stuck.Partition, stuck.Range),
		})
		r.cfg.Log.ErrorContext(ctx, "committed events are missing from the store and could not be refilled",
			logging.KeyTopic, r.cfg.Topic, logging.KeyCount, rep.Missing, logging.KeyPartition, stuck.Partition, logging.KeyOffset, stuck.From)
	}
	listed := int64(0)
	for _, g := range c.gaps() {
		listed += g.Len()
	}
	return lease.Outcome{
		Report: rep, Problems: problems,
		// Còn chỗ thiếu chưa thử thì chạy tiếp ngay, nhưng chỉ khi lượt này có lấy lại hay hiểu ra được gì:
		// không thì mỗi lượt lại đọc đúng những offset không cứu được, liên tục. Topic lỗi chưa đọc hết thì
		// lượt nào cũng đi tiếp được, nên luôn chạy tiếp.
		Again: behind || m.unread || m.refilled+m.excused > 0 && (len(m.pending) > 0 || listed < rep.Missing),
	}, nil
}

// logLost ghi một dòng ERROR cho mỗi partition vừa có phần mất hẳn. Gọi sau khi phần đó đã nằm trong
// PostgreSQL, nên mỗi chỗ mất chỉ được log một lần, dù sự cố của nó còn đứng ở mọi lượt sau.
func (r *Reconciler) logLost(ctx context.Context, ns notes) {
	for at, rs := range ns {
		if at.why == Lost {
			r.cfg.Log.ErrorContext(ctx, "committed events are gone from both the store and kafka",
				logging.KeyTopic, r.cfg.Topic, logging.KeyPartition, at.partition, logging.KeyCount, offsets.NewSet(rs...).Len(),
				logging.KeyFirstOffset, rs[0].From, logging.KeyLastOffset, rs[len(rs)-1].To-1)
		}
	}
}

// asked đọc yêu cầu của người vận hành; zero khi việc chạy theo lịch hay yêu cầu không nêu dải. Yêu cầu
// không đọc được thì bỏ qua: trả lỗi ở đây là lượt nào cũng lỗi, vì yêu cầu chỉ được xoá sau một lượt tốt.
func (r *Reconciler) asked(ctx context.Context, h *lease.Held) (q Request) {
	if h.Request == nil {
		return Request{}
	}
	if err := json.Unmarshal(h.Request, &q); err != nil {
		r.cfg.Log.WarnContext(ctx, "ignoring an unreadable reconcile request", logging.KeyError, err)
		return Request{}
	}
	return q
}

// stuck tìm chỗ thiếu đầu tiên mà lượt này đã thử bù không được và lượt trước cũng đã thấy thiếu. Lần đầu
// thì chưa phải sự cố: kho có thể vừa từ chối vì đang bận. pending là phần chưa thử. nil: không có.
func (r *Reconciler) stuck(ctx context.Context, topicID [16]byte, gaps, pending map[int32]offsets.Set) (*Gap, error) {
	if len(gaps) == 0 {
		return nil, nil
	}
	s, err := lease.ReadStatus(ctx, r.cfg.DB, JobName)
	if err != nil {
		return nil, err
	}
	last, ok := ReadReport(s)
	if !ok || last.TopicID != topicID {
		return nil, nil
	}
	for _, g := range last.Gaps {
		if still := gaps[g.Partition].Minus(pending[g.Partition]).Within(g.Range); still.Len() > 0 {
			return &Gap{Partition: g.Partition, Range: still.Ranges()[0]}, nil
		}
	}
	return nil, nil
}

// scope hỏi Kafka và PostgreSQL để biết mỗi partition phải kiểm từ đâu tới đâu, và điền phần nói về topic
// vào rep. Partition mà event-sink chưa chốt gì và cũng chưa từng được kiểm thì không có trong kết quả:
// chưa có gì để kiểm, khác với thiếu.
func (r *Reconciler) scope(ctx context.Context, now time.Time, rep *Report) ([]partition, error) {
	kctx, cancel := context.WithTimeout(ctx, kafkaTimeout)
	defer cancel()
	committed, err := r.cfg.Kafka.Committed(kctx, r.cfg.Group, r.cfg.Topic)
	if err != nil {
		return nil, err
	}
	b, err := r.cfg.Kafka.Bounds(kctx, r.cfg.Topic, now.Add(-recheck))
	if err != nil {
		return nil, err
	}
	marks, err := readMarks(ctx, r.cfg.DB, b.TopicID)
	if err != nil {
		return nil, err
	}
	rep.TopicID, rep.Partitions = b.TopicID, len(b.Start)
	var parts []partition
	for _, id := range slices.Sorted(maps.Keys(b.Start)) {
		m, known := marks[id]
		done, read := committed[id]
		if !known && !read {
			if b.End[id] > b.Start[id] {
				rep.NotRead = append(rep.NotRead, id)
			}
			continue
		}
		if !known {
			// Phần Kafka đã xoá trước lần chạy đầu không kiểm được, và không bị coi là mất.
			m = mark{first: b.Start[id], verified: b.Start[id]}
		}
		parts = append(parts, partition{
			id: id, mark: m,
			// Phần chưa kiểm lần nào thì luôn được kiểm, dù cũ hơn 6 ngày hay Kafka đã xoá.
			from: min(m.verified, max(b.Start[id], b.Since[id])),
			// Nhóm bị đặt lại offset thì số đã chốt lùi, nhưng phần đã kiểm vẫn phải còn trong kho.
			to:   max(m.verified, done),
			kept: offsets.Range{From: b.Start[id], To: b.End[id]},
		})
	}
	return parts, nil
}
