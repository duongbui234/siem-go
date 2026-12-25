package monitor

import (
	"context"
	"fmt"
	"strings"
	"time"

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
// đo riêng để nói hộ. Nó chỉ đọc số đo có sẵn trong tiến trình, không bao giờ lỗi.
func QueueJob(queues []Queue) lease.Job {
	return lease.Job{Name: QueueJobName, Period: checkEvery, Retry: checkEvery, Run: func(context.Context, *lease.Held) (lease.Outcome, error) {
		status, report := make([]kafkax.FillStatus, len(queues)), map[string]QueueReport{}
		for i, q := range queues {
			s := q.Status()
			status[i], report[q.Name] = s, QueueReport{Measured: s.Measured, Ratio: s.Ratio, Stopped: s.Stopped, StopIn: s.StopIn}
		}
		return lease.Outcome{Report: report, Problems: queueProblems(queues, status)}, nil
	}}
}

// queueProblems đổi số đo thành sự cố; status[i] là của queues[i]. Các hàng đợi không đo được gom vào một sự cố: nguyên nhân luôn là Kafka.
func queueProblems(queues []Queue, status []kafkax.FillStatus) []lease.Problem {
	var out []lease.Problem
	var blind []string
	for i, s := range status {
		name := queues[i].Name
		if s.Age > queueBlind {
			blind = append(blind, name)
			continue // số cũ quá năm phút thì không nói thêm gì từ nó
		}
		if !s.Measured || s.Ratio < queueHalf && !s.Stopped && (s.StopIn == 0 || s.StopIn > queueAhead) {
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
		out = append(out, lease.Problem{Key: "queue-filling:" + name, Urgent: s.Stopped || s.Ratio >= queueHigh, Text: text})
	}
	if len(blind) > 0 {
		out = append(out, lease.Problem{Key: "queue-unmeasured", Urgent: true, Text: "không đo được hàng đợi " + strings.Join(blind, ", ") + " quá 5 phút: Kafka không trả lời, hay thiếu quyền"})
	}
	return out
}

// Stage là một chặng trên đường vào kho.
type Stage struct {
	Name string // topic mà chặng đọc, không có tiền tố
	// Oldest trả giờ của bản ghi cũ nhất mà chặng chưa đọc xong; ok là false khi đã đọc hết.
	Oldest func(ctx context.Context) (at time.Time, ok bool, err error)
}

// StoreReport là kết quả một lượt của store-check, lưu trong job_state.
type StoreReport struct {
	// Through là lúc mà mọi log nhận trước đó đã vào kho. Kho trễ thì nó đứng lại, nên ai xét "nguồn này im bao lâu" bằng nó sẽ không đổ oan cho nguồn.
	Through time.Time `json:"through"`
}

// StoreJob là việc nền báo khi log đã nhận chờ quá lâu mà chưa vào kho. Hỏi Kafka chứ không hỏi ClickHouse, nên kho chết vẫn báo được (ca nano số 8). Một chặng không trả lời thì cả lượt hỏng,
// và sự cố đang mở giữ nguyên.
func StoreJob(db lease.DB, stages []Stage) lease.Job {
	return lease.Job{Name: StoreJobName, Period: checkEvery, Retry: checkEvery, Run: func(ctx context.Context, _ *lease.Held) (lease.Outcome, error) {
		now := time.Now() // trước khi hỏi: log tới trong lúc hỏi không được tính là đã vào kho
		oldest, stuck := now, ""
		for _, s := range stages {
			at, ok, err := s.Oldest(ctx)
			if err != nil {
				return lease.Outcome{}, fmt.Errorf("read the oldest waiting record of %s: %w", s.Name, err)
			}
			if ok && at.Before(oldest) {
				oldest, stuck = at, s.Name
			}
		}
		out := lease.Outcome{Report: StoreReport{Through: oldest.UTC()}}
		age := now.Sub(oldest)
		if age <= storeLate {
			return out, nil
		}
		// Bật máy buổi sáng thì phần dở của tối qua già tám giờ, mà siem-go mới có một phút để đọc nó.
		awake, err := lease.Uptime(ctx, db, age)
		if err != nil {
			return lease.Outcome{}, err
		}
		if awake > storeLate {
			out.Problems = []lease.Problem{{Key: "store-late", Urgent: true, Text: fmt.Sprintf(
				"log nhận từ %s chưa vào kho, đang chờ ở %s từ %s; tìm kiếm và luật chưa thấy phần đó", oldest.UTC().Format(time.RFC3339), stuck, age.Truncate(time.Minute))}}
		}
		return out, nil
	}}
}
