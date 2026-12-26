package reconcile

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/lease"
)

// Mốc đối soát đứng (ADR-0024, LLD 06 mục 3.13). Đây là lưới sau cùng của INV-12: việc đối soát chạy tốt mà một partition vẫn
// không được kiểm tới nơi, vì một lý do chưa ai nghĩ tới, thì không báo động nào khác nói. Việc canh đứng riêng và chỉ đọc
// PostgreSQL, để thứ nó canh không tự chấm điểm cho mình.

// WatermarkJobName là tên việc trong siem.job_state. Không đặt "reconcile-check": internal/monitor so hệ quả theo phần đầu của
// khoá, nên thứ gì che "job-late:reconcile" sẽ che luôn một việc tên như vậy.
const WatermarkJobName = "watermark-check"

const (
	watermarkEvery = time.Minute
	// Mốc đứng quá lateAfter, tính bằng thời gian siem-go chạy, là sự cố; quá lateUrgent là gấp, cùng mức với bản lưu trễ.
	lateAfter  = time.Hour
	lateUrgent = 24 * time.Hour
)

// lateKey là khoá của sự cố; internal/monitor nêu lại chuỗi này để xếp nó sau các nguyên nhân.
const lateKey = "reconcile-late"

const readWatermarks = `SELECT partition, verified_to, verified_time FROM siem.reconcile_state WHERE topic_id = $1 ORDER BY partition`

// WatermarkReport là trí nhớ giữa hai lượt. Partition chưa đuổi kịp lần nào thì bảng không có giờ nào để tính, nên giờ việc
// canh thấy nó lần đầu được giữ ở đây; đuổi kịp rồi thì mất khỏi danh sách. Trí nhớ gắn với một topic: topic tạo lại thì
// partition cùng số là một partition khác.
type WatermarkReport struct {
	TopicID   uuid.UUID           `json:"topic_id"`
	FirstSeen map[int32]time.Time `json:"first_seen,omitempty"`
}

// WatermarkJob là việc nền canh mốc đối soát, mỗi phút một lần. db đăng nhập bằng siem_app.
func WatermarkJob(db lease.DB) lease.Job {
	return lease.Job{Name: WatermarkJobName, Period: watermarkEvery, Retry: watermarkEvery, Run: func(ctx context.Context, _ *lease.Held) (lease.Outcome, error) {
		return watermarks(ctx, db, time.Now())
	}}
}

// reportOf đọc báo cáo của lượt tốt gần nhất của việc job; việc chưa đăng ký hay chưa có lượt nào thì ok = false.
func reportOf[R any](ctx context.Context, db lease.DB, job string) (rep R, ok bool, err error) {
	s, err := lease.ReadStatus(ctx, db, job)
	if errors.Is(err, lease.ErrUnknownJob) {
		return rep, false, nil
	}
	if err != nil {
		return rep, false, err
	}
	rep, ok = lease.ReportOf[R](s)
	return rep, ok, nil
}

// watermarks là một lượt canh lúc now. Chỉ xét topic mà lượt đối soát tốt gần nhất làm việc trên đó: topic đã xoá thì không ai
// kiểm nữa, mốc của nó đứng là đúng. Chưa có lượt đối soát tốt nào thì job-late:reconcile nói thay.
func watermarks(ctx context.Context, db lease.DB, now time.Time) (lease.Outcome, error) {
	last, ok, err := reportOf[Report](ctx, db, JobName)
	if err != nil || !ok {
		return lease.Outcome{}, err
	}
	seen, _, err := reportOf[WatermarkReport](ctx, db, WatermarkJobName)
	if err != nil {
		return lease.Outcome{}, err
	}
	type mark struct {
		partition int32
		verified  int64
	}
	var (
		marks []mark
		since []time.Time // song song với marks
		next  = WatermarkReport{TopicID: last.TopicID}
		m     mark
		at    *time.Time
	)
	rows, err := db.Query(ctx, readWatermarks, last.TopicID)
	if err != nil {
		return lease.Outcome{}, fmt.Errorf("read reconcile watermarks: %w", err)
	}
	if _, err := pgx.ForEachRow(rows, []any{&m.partition, &m.verified, &at}, func() error {
		from := now
		switch {
		case at != nil:
			from = *at
		default:
			if first, ok := seen.FirstSeen[m.partition]; ok && seen.TopicID == last.TopicID {
				from = first
			}
			if next.FirstSeen == nil {
				next.FirstSeen = map[int32]time.Time{}
			}
			next.FirstSeen[m.partition] = from
		}
		marks, since = append(marks, m), append(since, from)
		return nil
	}); err != nil {
		return lease.Outcome{}, fmt.Errorf("read reconcile watermarks: %w", err)
	}
	// Chỉ tính lúc siem-go chạy: bật máy buổi sáng thì mốc cũ tám giờ, và lượt đối soát đầu còn chưa chạy.
	awake, err := lease.UptimeSince(ctx, db, since, now)
	if err != nil {
		return lease.Outcome{}, err
	}
	var (
		late  int
		worst = -1 // chỉ số trong marks của partition đứng lâu nhất
	)
	for i := range marks {
		if awake[i] <= lateAfter {
			continue
		}
		late++
		if worst < 0 || awake[i] > awake[worst] {
			worst = i
		}
	}
	out := lease.Outcome{Report: next}
	if late > 0 {
		out.Problems = []lease.Problem{{Key: lateKey, Urgent: awake[worst] >= lateUrgent, Text: fmt.Sprintf(
			"mốc đối soát đã đứng %s ở %d partition; lâu nhất là partition %d, mới kiểm tới offset %d. Phần sau đó chưa chắc đã đủ trong kho, và chưa được đưa vào bản lưu; xem siemctl reconcile status",
			awake[worst].Truncate(time.Minute), late, marks[worst].partition, marks[worst].verified)}}
	}
	return out, nil
}
