package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/logging"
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

// Marks đọc những gì duplicate-scan đã ghi, cho đường đếm nhanh của câu tìm. Dùng đồng thời được.
type Marks struct {
	DB  lease.DB     // đăng nhập bằng siem_api hay siem_app
	Log *slog.Logger // không nil: câu tìm không báo lỗi đọc mốc cho ai, nên chỗ này là dấu vết duy nhất
}

// readDuplicateMarks đọc mốc và các giờ trong MỘT câu, tức từ một ảnh: đọc hai câu thì việc nền có thể ghi xen giữa, và mốc mới
// đi với danh sách cũ là sót giờ.
const readDuplicateMarks = `SELECT scanned_until,
       ARRAY(SELECT hour FROM siem.duplicate_hours WHERE hour >= $1 AND hour <= $2 ORDER BY hour)
FROM siem.duplicate_scan`

// DuplicateMarks trả mốc đã xét, zero khi chưa lượt nào xong, và các giờ đã đánh dấu trong [from, to]. Lỗi được ghi log
// tại đây rồi trả về: câu tìm vẫn ra số đúng bằng đường chậm, nên không ai khác thấy đường nhanh đã tắt. PostgreSQL
// tạm thời không trả lời là WARN; lỗi khác (thiếu quyền, lược đồ lệch) là ERROR vì nó không tự hết.
func (m Marks) DuplicateMarks(ctx context.Context, from, to time.Time) (time.Time, []time.Time, error) {
	// Kho chặn giờ trước 1970 về 1970 và đánh dấu giờ đã chặn, nên khoảng cũng chặn như vậy.
	epoch := time.Unix(0, 0)
	lo, hi := from.Truncate(time.Hour), to
	if lo.Before(epoch) {
		lo = epoch
	}
	if hi.Before(epoch) {
		hi = epoch
	}
	var (
		scanned time.Time
		hours   []time.Time
	)
	err := m.DB.QueryRow(ctx, readDuplicateMarks, lo, hi).Scan(&scanned, &hours)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, nil, nil
	}
	if err != nil {
		if ctx.Err() == nil { // câu bị huỷ thì không phải sự cố
			level := slog.LevelError
			if errclass.Of(err) == errclass.Transient {
				level = slog.LevelWarn
			}
			m.Log.Log(ctx, level, "duplicate marks unavailable, searches count the slow way", logging.KeyError, err)
		}
		return time.Time{}, nil, fmt.Errorf("read the duplicate marks: %w", err)
	}
	return scanned, hours, nil
}
