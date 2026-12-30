package detect

import (
	"context"
	"fmt"
	"time"

	"github.com/duongbui234/siem-go/internal/lease"
)

// Tệp này là việc canh hai nhóm đọc của đường luật tức thời (LLD 12 mục 3.8). Luật tức thời không chạy theo lịch nên
// không có "chạy trễ": mọi matcher chết thì không gì khác thấy, vì event-sink vẫn chạy và log vẫn vào kho; jobs kẹt ở một
// lô thì cũng vậy. Dấu hiệu chung là offset đã commit đứng yên trong khi còn bản ghi chưa đọc.

// MatcherCheckName là tên việc trong siem.job_state.
const MatcherCheckName = "matcher-check"

// stuckAfter là quãng một partition đứng yên, còn phần chưa đọc, thì coi là kẹt.
const stuckAfter = 5 * time.Minute

// Progress hỏi Kafka tiến độ đọc; app đưa hiện thực vào. Gọi được đồng thời.
type Progress interface {
	// Committed trả offset đã commit của group ở mỗi partition của topic; partition nhóm chưa commit lần nào thì vắng.
	Committed(ctx context.Context, group, topic string) (map[int32]int64, error)
	// Ends trả offset sẽ cấp cho bản ghi kế tiếp của mỗi partition.
	Ends(ctx context.Context, topic string) (map[int32]int64, error)
}

// AlertGroup là tên gốc của nhóm đọc topic alert của jobs. Ở gói này để app (đọc), việc canh matcher và
// `siemctl doctor` cùng dùng một tên.
const AlertGroup = "alerts"

// Stream là một topic cùng nhóm đọc nó, tên thật đã ghép tiền tố của bản cài.
type Stream struct {
	Group, Topic string
}

// mark là offset đã commit của một partition và lúc nó đổi lần cuối, hay lần cuối không còn gì để đọc.
type mark struct {
	committed int64
	since     time.Time
}

// progressWatch nhớ tiến độ giữa các lượt chạy. Chỉ một lượt chạy một lúc, do lease.
type progressWatch struct {
	kafka Progress
	now   func() time.Time
	seen  map[Stream]map[int32]mark
	last  time.Time // lượt chạy trước
}

// stuck trả lúc partition kẹt lâu nhất của s bắt đầu đứng; ok = false khi không partition nào kẹt. Partition nhóm chưa
// commit lần nào thì không canh: chưa biết có ai định đọc nó.
func (w *progressWatch) stuck(ctx context.Context, s Stream) (since time.Time, ok bool, err error) {
	committed, err := w.kafka.Committed(ctx, s.Group, s.Topic)
	if err != nil {
		return time.Time{}, false, err
	}
	ends, err := w.kafka.Ends(ctx, s.Topic)
	if err != nil {
		return time.Time{}, false, err
	}
	now := w.now()
	marks := w.seen[s]
	if marks == nil {
		marks = map[int32]mark{}
		w.seen[s] = marks
	}
	for p, at := range committed {
		old, known := marks[p]
		if !known || old.committed != at || at >= ends[p] {
			marks[p] = mark{committed: at, since: now}
			continue
		}
		if now.Sub(old.since) >= stuckAfter && (!ok || old.since.Before(since)) {
			since, ok = old.since, true
		}
	}
	return since, ok, nil
}

// MatcherCheckJob là việc nền canh nhóm matcher trên events (events.norm) và nhóm của jobs trên alerts, mỗi phút một lần.
// Trí nhớ ở trong tiến trình: khởi động lại hay quyền chuyển sang bản khác thì đếm lại năm phút. now là đồng hồ.
func MatcherCheckJob(kafka Progress, events, alerts Stream, now func() time.Time) lease.Job {
	w := &progressWatch{kafka: kafka, now: now, seen: map[Stream]map[int32]mark{}}
	return lease.Job{Name: MatcherCheckName, Period: checkEvery, Retry: checkEvery, Run: func(ctx context.Context, _ *lease.Held) (lease.Outcome, error) {
		// Bỏ trí nhớ cũ sau một quãng không chạy: một nhóm rảnh cả quãng đó, vừa có việc, trông y như kẹt.
		if at := w.now(); at.Sub(w.last) > 2*checkEvery {
			clear(w.seen)
		}
		w.last = w.now()
		var out lease.Outcome
		since, stuck, err := w.stuck(ctx, events)
		if err != nil {
			return lease.Outcome{}, err
		}
		if stuck {
			out.Problems = append(out.Problems, lease.Problem{Key: "matcher-stuck", Urgent: true, Text: fmt.Sprintf(
				"matcher đứng từ %s trong khi còn log chưa khớp: luật tức thời không ra cảnh báo; xem tiến trình matcher",
				since.UTC().Format(time.RFC3339))})
		}
		since, stuck, err = w.stuck(ctx, alerts)
		if err != nil {
			return lease.Outcome{}, err
		}
		if stuck {
			out.Problems = append(out.Problems, lease.Problem{Key: "alerts-stuck", Urgent: true, Text: fmt.Sprintf(
				"jobs đứng ở topic alert từ %s: tín hiệu của luật tức thời chưa thành cảnh báo; xem log của jobs",
				since.UTC().Format(time.RFC3339))})
		}
		return out, nil
	}}
}
