package monitor

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
)

// Hai câu hỏi về phần log đã nhận mà chưa vào kho: nó còn chỗ không (LLD 06 mục 3.12), và nó chờ bao lâu rồi (mục 3.4). Hai việc riêng vì cách hỏng khác nhau: câu đầu luôn
// trả lời được, kể cả "không đo được"; câu sau cần Kafka, và Kafka chết thì phải đứng yên chứ không được nói là hết chờ.

// Tên hai việc trong siem.job_state.
const (
	QueueJobName = "queue-check"
	StoreJobName = "store-check"
)

const (
	checkEvery = time.Minute
	// Hàng đợi từ queueHalf là đáng xem, từ queueHigh là gấp. queueAhead là lúc dự báo thành chuyện: đủ dài để một người đang ngủ dậy kịp.
	queueHalf  = 0.50
	queueHigh  = 0.80
	queueAhead = 6 * time.Hour
	// queueBlind là lúc mất số đo thành sự cố, cùng số với phép đo của ingest (ADR-0042).
	queueBlind = 5 * time.Minute
	// storeLate là tuổi của bản ghi cũ nhất chưa vào kho mà quá đó là sự cố gấp: từ đó tìm kiếm và luật đang nhìn vào quá khứ.
	storeLate = 5 * time.Minute

	queueFilling = "queue-filling:"
)

// Queue là một hàng đợi Kafka cần canh.
type Queue struct {
	Name   string // tên topic không có tiền tố của bản cài: nó nằm trong khoá sự cố
	Status func() kafkax.FillStatus
}

// QueueReport là số đo của một hàng đợi, lưu trong job_state.
type QueueReport struct {
	Measured bool          `json:"measured"`
	Ratio    float64       `json:"ratio"`
	Stopped  bool          `json:"stopped"`
	StopIn   time.Duration `json:"stop_in_ns,omitempty"`
}

// QueueJob là việc nền báo khi hàng đợi sắp đầy. ingest và normalizer tự đo và tự dừng được, nhưng chúng không được cần tới PostgreSQL (INV-15), nên không mở sự cố được: jobs
// đo riêng để nói hộ. Nó chỉ đọc số đo có sẵn trong tiến trình, và sự cố của lượt trước trong db: hàng đợi không đo được thì sự cố cũ của nó phải còn nguyên, kể cả ngay sau khi jobs khởi động lại.
func QueueJob(db lease.DB, queues []Queue) lease.Job {
	return lease.Job{Name: QueueJobName, Period: checkEvery, Retry: checkEvery, Run: func(ctx context.Context, _ *lease.Held) (lease.Outcome, error) {
		old, err := lease.ReadStatus(ctx, db, QueueJobName)
		if err != nil && !errors.Is(err, lease.ErrUnknownJob) {
			return lease.Outcome{}, err
		}
		status, report := make([]kafkax.FillStatus, len(queues)), map[string]QueueReport{}
		for i, q := range queues {
			s := q.Status()
			status[i], report[q.Name] = s, QueueReport{Measured: s.Measured, Ratio: s.Ratio, Stopped: s.Stopped, StopIn: s.StopIn}
		}
		return lease.Outcome{Report: report, Problems: queueProblems(queues, status, old.Problems)}, nil
	}}
}

// queueProblems đổi số đo thành sự cố; status[i] là của queues[i]. Các hàng đợi không đo được gom vào một sự cố: nguyên nhân luôn là Kafka. Chưa đo được, hay số đã quá cũ, là "không biết": khi đó sự cố của hàng đợi ấy trong old, tức lượt trước, đứng yên. Bỏ nó
// thì "sắp đầy" tự đóng đúng lúc Kafka chết (INV-06).
func queueProblems(queues []Queue, status []kafkax.FillStatus, old []lease.Problem) []lease.Problem {
	var out []lease.Problem
	var blind []string
	for i, s := range status {
		name := queues[i].Name
		if s.Age > queueBlind {
			blind = append(blind, name)
		}
		if !s.Measured || s.Age > queueBlind {
			for _, p := range old {
				if p.Key == queueFilling+name {
					out = append(out, p)
				}
			}
			continue
		}
		if s.Ratio < queueHalf && !s.Stopped && (s.StopIn == 0 || s.StopIn > queueAhead) {
			continue
		}
		text := fmt.Sprintf("hàng đợi %s đầy %d%%", name, int(s.Ratio*100))
		switch {
		case s.Stopped && s.Ratio < queueHalf:
			text += "; ổ đĩa của Kafka sắp hết chỗ nên siem-go đã ngừng nhận thêm"
		case s.Stopped:
			text += "; siem-go đã ngừng ghi thêm vào đó để Kafka không xoá phần chưa đọc"
		case s.StopIn > 0:
			text += fmt.Sprintf(", cứ thế này thì %s nữa siem-go phải ngừng nhận thêm", s.StopIn.Round(time.Minute))
		}
		out = append(out, lease.Problem{Key: queueFilling + name, Urgent: s.Stopped || s.Ratio >= queueHigh, Text: text})
	}
	if len(blind) > 0 {
		out = append(out, lease.Problem{Key: queueUnmeasured, Urgent: true, Text: "không đo được hàng đợi " + strings.Join(blind, ", ") + " quá 5 phút: Kafka không trả lời, hay thiếu quyền"})
	}
	return out
}

// Stage là một chặng trên đường vào kho.
type Stage struct {
	Name string // topic mà chặng đọc, không có tiền tố
	// Oldest trả lúc CỬA NHẬN nhận bản ghi cũ nhất mà chặng chưa đọc xong; ok là false khi đã đọc hết. Không phải lúc bản ghi vào topic của chặng: normalizer vừa đọc bù một giờ tồn đọng thì mọi bản ghi nó ghi ra đều mới tinh, và mốc sẽ nói kho đã đủ tới bây giờ.
	Oldest func(ctx context.Context) (at time.Time, ok bool, err error)
}

// Pipeline là đường từ cửa nhận tới kho, theo thứ tự các chặng. Hai việc hỏi nó: store-check, và source-check để không đổ oan cho nguồn khi chính đường này đang kẹt.
type Pipeline struct {
	stages []Stage
	age    prometheus.Gauge
}

// NewPipeline đăng ký số đo vào reg.
func NewPipeline(stages []Stage, reg prometheus.Registerer) (*Pipeline, error) {
	p := &Pipeline{stages: stages, age: prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "siem_unstored_age_seconds",
		Help: "Age of the oldest accepted record that is not in the event store yet; NaN when Kafka did not answer.",
	})}
	p.age.Set(math.NaN())
	if err := reg.Register(p.age); err != nil {
		return nil, fmt.Errorf("register pipeline metrics: %w", err)
	}
	return p, nil
}

// through trả lúc mà mọi log nhận trước đó đã vào kho, và chặng đang giữ mốc đó lại; không chặng nào giữ thì là lúc bắt đầu hỏi. Một chặng không trả lời thì không có mốc nào: nó có thể chính là chặng đang kẹt.
func (p *Pipeline) through(ctx context.Context) (at time.Time, stuck string, err error) {
	now := time.Now() // trước khi hỏi: log tới trong lúc hỏi không được tính là đã vào kho
	at = now
	for _, s := range p.stages {
		oldest, ok, err := s.Oldest(ctx)
		if err != nil {
			p.age.Set(math.NaN())
			return time.Time{}, "", fmt.Errorf("read the oldest waiting record of %s: %w", s.Name, err)
		}
		if ok && oldest.Before(at) {
			at, stuck = oldest, s.Name
		}
	}
	p.age.Set(now.Sub(at).Seconds())
	return at.UTC(), stuck, nil
}

// StoreReport là kết quả một lượt của store-check, lưu trong job_state.
type StoreReport struct {
	// Through là lúc mà mọi log nhận trước đó đã vào kho.
	Through time.Time `json:"through"`
}

// StoreJob là việc nền báo khi log đã nhận chờ quá lâu mà chưa vào kho. Hỏi Kafka chứ không hỏi ClickHouse, nên kho chết vẫn báo được (ca nano số 8). Một chặng không trả lời thì cả lượt hỏng,
// và sự cố đang mở giữ nguyên.
func (p *Pipeline) StoreJob(db lease.DB) lease.Job {
	return lease.Job{Name: StoreJobName, Period: checkEvery, Retry: checkEvery, Run: func(ctx context.Context, _ *lease.Held) (lease.Outcome, error) {
		oldest, stuck, err := p.through(ctx)
		if err != nil {
			return lease.Outcome{}, err
		}
		out := lease.Outcome{Report: StoreReport{Through: oldest}}
		age := time.Since(oldest)
		if age <= storeLate {
			return out, nil
		}
		// Bật máy buổi sáng thì phần dở của tối qua già tám giờ, mà siem-go mới có một phút để đọc nó.
		awake, err := lease.Uptime(ctx, db, age)
		if err != nil {
			return lease.Outcome{}, err
		}
		if awake > storeLate {
			out.Problems = []lease.Problem{{Key: storeLateKey, Urgent: true, Text: fmt.Sprintf(
				"log nhận từ %s chưa vào kho, đang chờ ở %s từ %s; tìm kiếm và luật chưa thấy phần đó", oldest.Format(time.RFC3339), stuck, age.Truncate(time.Minute))}}
		}
		return out, nil
	}}
}
