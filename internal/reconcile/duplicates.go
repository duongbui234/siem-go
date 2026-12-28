package reconcile

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/lease"
)

// Đánh dấu giờ sự kiện có bản trùng (LLD 08 mục 3.9, INV-11). Đếm đúng phải bỏ trùng theo event_id, và ở cả một ngày thì
// phép đó quá đắt; việc nền này cho đường đếm nhanh biết giờ nào đếm thẳng dòng được. Sai theo hướng đánh dấu thừa chỉ
// làm chậm, sai theo hướng thiếu làm con số thừa, nên mốc đã xét chỉ tiến khi mọi giờ tìm được đã ghi xong.

// DuplicateJobName là tên việc trong siem.job_state.
const DuplicateJobName = "duplicate-scan"

const (
	duplicateEvery = 5 * time.Minute
	duplicateRetry = time.Minute
	// ingestSlack: kho đóng dấu ingest_time lúc INSERT bắt đầu còn dòng hiện ra lúc INSERT xong, tối đa 30 giây sau. Lượt
	// sau hỏi lùi lại chừng này so với mốc để không sót dòng đang ghi dở.
	ingestSlack = time.Minute
)

const (
	readScanned = `SELECT scanned_until FROM siem.duplicate_scan`
	markHours   = `INSERT INTO siem.duplicate_hours (hour) SELECT unnest($1::timestamptz[]) ON CONFLICT DO NOTHING`
	moveScanned = `INSERT INTO siem.duplicate_scan (singleton, scanned_until) VALUES (true, $1)
ON CONFLICT (singleton) DO UPDATE SET scanned_until = EXCLUDED.scanned_until`
)

// DuplicateStore là kho sự kiện, nhìn như nơi tìm bản trùng. storage.Events hiện thực nó.
type DuplicateStore interface {
	// DuplicateHours trả các giờ sự kiện có bản trùng liên quan dòng kho nhận từ since, và giờ kho lúc bắt đầu xét.
	DuplicateHours(ctx context.Context, since time.Time) (hours []time.Time, until time.Time, err error)
}

// DuplicateReport là báo cáo của một lượt tốt.
type DuplicateReport struct {
	ScannedUntil time.Time `json:"scanned_until"`
	Found        int       `json:"found"` // số giờ lượt này thấy có trùng, kể cả giờ đã đánh dấu trước
}

// DuplicateJob là việc nền đánh dấu giờ có bản trùng, mỗi 5 phút. db đăng nhập bằng siem_app. Lỗi khi không đăng ký được
// số đo vào reg.
func DuplicateJob(store DuplicateStore, db lease.DB, reg prometheus.Registerer) (lease.Job, error) {
	marked := prometheus.NewCounter(prometheus.CounterOpts{
		Name: "siem_duplicate_hours_total",
		Help: "Event hours newly marked as holding duplicate events.",
	})
	if err := reg.Register(marked); err != nil {
		return lease.Job{}, fmt.Errorf("register duplicate scan metric: %w", err)
	}
	return lease.Job{Name: DuplicateJobName, Period: duplicateEvery, Retry: duplicateRetry, Run: func(ctx context.Context, h *lease.Held) (lease.Outcome, error) {
		scanned := time.Unix(0, 0)
		if err := db.QueryRow(ctx, readScanned).Scan(&scanned); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return lease.Outcome{}, fmt.Errorf("read the duplicate scan mark: %w", err)
		}
		since := scanned.Add(-ingestSlack)
		if since.Before(time.Unix(0, 0)) {
			since = time.Unix(0, 0)
		}
		hours, until, err := store.DuplicateHours(ctx, since)
		if err != nil {
			return lease.Outcome{}, err
		}
		// Một giao dịch: mốc không bao giờ tiến mà thiếu giờ.
		var added int64
		if err := h.Tx(ctx, func(tx pgx.Tx) error {
			if len(hours) > 0 {
				tag, err := tx.Exec(ctx, markHours, hours)
				if err != nil {
					return fmt.Errorf("mark duplicate hours: %w", err)
				}
				added = tag.RowsAffected()
			}
			if _, err := tx.Exec(ctx, moveScanned, until); err != nil {
				return fmt.Errorf("move the duplicate scan mark: %w", err)
			}
			return nil
		}); err != nil {
			return lease.Outcome{}, err
		}
		marked.Add(float64(added))
		return lease.Outcome{Report: DuplicateReport{ScannedUntil: until, Found: len(hours)}}, nil
	}}, nil
}
