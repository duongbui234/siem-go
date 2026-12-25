// Package reconcile đối soát topic events.norm với kho sự kiện (INV-12): mọi offset mà event-sink đã chốt
// phải có trong kho, còn thiếu thì nói ra thiếu bao nhiêu, ở đâu (LLD 05 mục 3.3, ADR-0043).
//
// Mỗi lượt đếm lại cả phần đã kiểm, tới 6 ngày gần nhất, vì một khối mất sau khi đã kiểm thì không gì
// khác báo ra. Gói này không biết ClickHouse hay cách nối Kafka: nó khai hai interface nhỏ, app đưa hiện
// thực vào.
package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/lease"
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

// Kafka là phần của kafkax.Inspector mà đối soát dùng.
type Kafka interface {
	Bounds(ctx context.Context, topic string, since time.Time) (kafkax.Bounds, error)
	Committed(ctx context.Context, group, topic string) (map[int32]int64, error)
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
	Topic   string // events.norm, đã ghép tiền tố
	Group   string // nhóm đọc của event-sink, đã ghép tiền tố
	Kafka   Kafka
	Replica Replica
	DB      lease.DB // đăng nhập bằng siem_app
	Log     *slog.Logger
}

// Reconciler là việc đối soát. Mỗi lúc chỉ một lượt chạy: vòng việc nền giữ quyền cho nó.
type Reconciler struct {
	cfg     Config
	limits  limits
	missing prometheus.Gauge
}

// New đăng ký số đo và trả Reconciler; chưa hỏi hệ nào.
func New(cfg Config, reg prometheus.Registerer) (*Reconciler, error) {
	r := &Reconciler{cfg: cfg, limits: defaultLimits, missing: prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "siem_reconcile_missing_offsets",
		Help: "Committed offsets with no event in the store and no recorded reason, as of the last completed reconcile run. NaN until one completes.",
	})}
	// 0 nghĩa là "đã kiểm và đủ". Trước lượt đầu thì chưa biết, và NaN không khớp phép so sánh nào của cảnh
	// báo.
	r.missing.Set(math.NaN())
	if err := reg.Register(r.missing); err != nil {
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
	Topic      string        `json:"topic"`
	TopicID    uuid.UUID     `json:"topic_id"`
	Partitions int           `json:"partitions"`         // số partition của topic
	NotRead    []int32       `json:"not_read,omitempty"` // partition có bản ghi mà event-sink chưa chốt gì
	CheckedTo  time.Time     `json:"checked_to"`         // mọi offset event-sink đã chốt trước giờ này đều đã được xét; zero khi còn dồn
	Checked    int64         `json:"checked"`            // số offset xét trong lượt
	Excused    int64         `json:"excused"`            // trong đó: thiếu có lý do
	Missing    int64         `json:"missing"`            // trong đó: thiếu không lý do
	Gaps       []Gap         `json:"gaps,omitempty"`
	Took       time.Duration `json:"took_ns"`
	// FullSweep là thời gian để mọi phần được đếm lại một lần; 0 khi mỗi lượt đếm hết.
	FullSweep time.Duration `json:"full_sweep_ns,omitempty"`
}

// Gap là một dải thiếu của một partition.
type Gap struct {
	Partition int32 `json:"partition"`
	offsets.Range
}

// ReadReport lấy báo cáo của lượt tốt gần nhất ra khỏi trạng thái việc; ok = false khi chưa có lượt nào.
func ReadReport(s lease.Status) (rep Report, ok bool) {
	if s.LastOK.IsZero() || len(s.Report) == 0 || json.Unmarshal(s.Report, &rep) != nil {
		return Report{}, false
	}
	return rep, true
}

// run là một lượt đối soát. Đọc trước, ghi mốc sau cùng trong một giao dịch có kiểm thế hệ, nên lỗi ở bất
// cứ bước nào thì mốc đứng yên và lượt sau làm lại từ đầu.
func (r *Reconciler) run(ctx context.Context, h *lease.Held) (lease.Outcome, error) {
	started := time.Now()
	rep := Report{Topic: r.cfg.Topic, CheckedTo: started}
	parts, err := r.scope(ctx, started, &rep)
	if err != nil {
		return lease.Outcome{}, err
	}
	topicID := rep.TopicID
	todo, behind, rounds := plan(parts, r.limits)
	rep.FullSweep = time.Duration(rounds) * every
	out := lease.Outcome{Again: behind}
	tails, sweeps := map[int32]*span{}, map[int32]*span{}
	for _, p := range parts {
		w := todo[p.id]
		tail, crowded, err := r.tail(ctx, topicID, p, w.tail)
		if err != nil {
			return lease.Outcome{}, err
		}
		if crowded {
			out.Problems = append(out.Problems, lease.Problem{
				Key: fmt.Sprintf("reconcile-excused-%d", p.id), Urgent: true,
				Text: fmt.Sprintf("partition %d của %s có quá %d dải thiếu có lý do: chỉ phần mới được kiểm", p.id, r.cfg.Topic, r.limits.excused),
			})
		}
		tails[p.id] = tail
		if sweeps[p.id], err = r.span(ctx, topicID, p.id, w.slice); err != nil {
			return lease.Outcome{}, err
		}
	}
	for _, spans := range []map[int32]*span{tails, sweeps} {
		if err := r.compare(ctx, topicID, spans); err != nil {
			return lease.Outcome{}, err
		}
	}

	save := make([]progress, 0, len(parts))
	for _, p := range parts {
		tail, sweep, w := tails[p.id], sweeps[p.id], todo[p.id]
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
		for _, s := range []*span{tail, sweep} {
			rep.Checked += s.r.Len()
			rep.Excused += s.excused
			rep.Missing += s.missing
			for _, g := range s.gaps.Ranges() {
				if len(rep.Gaps) < shownGaps {
					rep.Gaps = append(rep.Gaps, Gap{Partition: p.id, Range: g})
				}
			}
		}
	}
	if err := h.Tx(ctx, func(tx pgx.Tx) error { return write(ctx, tx, topicID, save) }); err != nil {
		return lease.Outcome{}, err
	}
	rep.Took = time.Since(started)
	if rep.Missing > 0 {
		text := fmt.Sprintf("kho thiếu %d sự kiện của %s mà không rõ lý do, chỗ đầu tiên là partition %d offset %s",
			rep.Missing, r.cfg.Topic, rep.Gaps[0].Partition, rep.Gaps[0].Range)
		out.Problems = append(out.Problems, lease.Problem{Key: "reconcile-missing", Urgent: true, Text: text})
		r.cfg.Log.ErrorContext(ctx, "committed events are missing from the store",
			logging.KeyTopic, r.cfg.Topic, logging.KeyCount, rep.Missing,
			logging.KeyPartition, rep.Gaps[0].Partition, logging.KeyOffset, rep.Gaps[0].From)
	}
	out.Report = rep
	return out, nil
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
			to: max(m.verified, done),
		})
	}
	return parts, nil
}

// span là một dải đang được kiểm và kết quả của nó.
type span struct {
	r       offsets.Range
	want    offsets.Set // r trừ phần có lý do: những offset phải có trong kho
	excused int64
	missing int64       // số offset của want không có trong kho
	gaps    offsets.Set // chúng ở đâu; có thể chưa đủ missing khi có quá nhiều chỗ
}

// span dựng dải r của một partition cùng phần có lý do trong đó. Có quá nhiều dải có lý do thì r bị cắt
// ngắn lại ở chỗ đọc được tới.
func (r *Reconciler) span(ctx context.Context, topicID [16]byte, id int32, rng offsets.Range) (*span, error) {
	if rng.Len() == 0 {
		return &span{r: rng}, nil
	}
	excused, covered, err := readExcused(ctx, r.cfg.DB, topicID, id, rng, r.limits.excused)
	if err != nil {
		return nil, err
	}
	return &span{r: covered, want: offsets.NewSet(covered).Minus(excused), excused: excused.Len()}, nil
}

// tail dựng dải chính của partition p. Quá nhiều dải có lý do (crowded) thì bỏ phần kiểm lại và chỉ giữ
// phần chưa kiểm: mốc đi tiếp được quan trọng hơn đếm lại phần cũ.
func (r *Reconciler) tail(ctx context.Context, topicID [16]byte, p partition, rng offsets.Range) (s *span, crowded bool, err error) {
	if s, err = r.span(ctx, topicID, p.id, rng); err != nil || s.r.To == rng.To {
		return s, false, err
	}
	s, err = r.span(ctx, topicID, p.id, offsets.Range{From: p.verified, To: rng.To})
	return s, true, err
}

// compare đếm mọi span trong một câu, rồi đi tìm chỗ thiếu ở những span không đủ. Hai câu trả lời mâu
// thuẫn nhau thì ErrCountMismatch.
func (r *Reconciler) compare(ctx context.Context, topicID [16]byte, spans map[int32]*span) error {
	sets := make(map[int32]offsets.Set, len(spans))
	for id, s := range spans {
		sets[id] = s.want
	}
	have, err := r.cfg.Replica.CountOffsets(ctx, topicID, sets)
	if err != nil {
		return err
	}
	for _, id := range slices.Sorted(maps.Keys(spans)) {
		s := spans[id]
		s.missing = s.want.Len() - have[id]
		if s.missing < 0 {
			return fmt.Errorf("%w: partition %d has %d offsets where only %d exist", ErrCountMismatch, id, have[id], s.want.Len())
		}
		if s.missing == 0 {
			continue
		}
		if s.gaps, err = r.cfg.Replica.MissingOffsets(ctx, topicID, id, s.want); err != nil {
			return err
		}
		if n := s.gaps.Len(); n == 0 || n > s.missing {
			return fmt.Errorf("%w: partition %d misses %d offsets, but %d were found missing", ErrCountMismatch, id, s.missing, n)
		}
	}
	return nil
}

// verified trả mốc mới của partition sau khi kiểm span này, biết mốc cũ: cuối dải khi đủ, hay chỗ thiếu
// đầu tiên phía trên mốc cũ. Chỗ thiếu phía dưới mốc cũ không kéo mốc lùi.
func (s *span) verified(old int64) int64 {
	for _, g := range s.gaps.Ranges() {
		if g.To > old {
			return max(old, g.From)
		}
	}
	if s.gaps.Len() < s.missing {
		return old // còn chỗ thiếu chưa tìm ra, và nó có thể nằm phía trên
	}
	return max(old, s.r.To)
}
