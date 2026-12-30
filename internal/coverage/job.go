package coverage

import (
	"cmp"
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/query"
)

// Việc nền field-seen (ADR-0059): năm phút một lần đọc phần mới vào kho và ghi nhóm sự kiện nào đã mang trường nào. Trang
// độ phủ đọc bảng nhỏ đó thay vì quét 24 giờ log lúc mở trang (đo: 22 giây cho 10 triệu sự kiện).

// JobName là tên việc trong siem.job_state; trang độ phủ đọc báo cáo của nó để biết số đo tới đâu.
const JobName = "field-seen"

const (
	every = 5 * time.Minute
	retry = time.Minute
	// ingestLag: kho đóng dấu ingest_time lúc INSERT bắt đầu còn dòng hiện ra lúc INSERT xong, nên lát đọc dừng trước giờ
	// kho một phút.
	ingestLag = time.Minute
	// maxSlice là quãng dài nhất một lượt đọc. Tụt xa hơn (mới cài, hay jobs vừa đứng) thì chạy tiếp ngay, mỗi lượt một
	// giờ: một câu đọc cả ngày sẽ chạm trần 30 giây của kho và không bao giờ xong.
	maxSlice = time.Hour
	// MaxRows là trần số dòng của bảng (T-86).
	MaxRows = 200_000
	// fullIssue là khoá sự cố khi bảng tới trần.
	fullIssue = "field-seen-full"
)

// Warehouse là kho sự kiện, nhìn như nơi hỏi "quãng này đã mang trường nào". app cài nó trên storage.Events.
type Warehouse interface {
	// Now trả giờ của kho; ingest_time do nó đóng dấu nên lát đọc phải đo bằng đồng hồ của nó.
	Now(ctx context.Context) (time.Time, error)
	// FieldsSeen trả các nhóm sự kiện vào kho trong khoảng ingest.
	FieldsSeen(ctx context.Context, ingest query.TimeRange) ([]Group, error)
}

// Report là báo cáo của một lượt tốt, nằm trong job_state.detail: vừa là mốc cho lượt sau, vừa là "số đo tới giờ nào"
// cho trang độ phủ.
type Report struct {
	Until   time.Time `json:"until"`             // đã đọc mọi sự kiện vào kho trước giờ này
	Rows    int       `json:"rows"`              // số dòng của siem.field_seen
	Skipped int       `json:"skipped,omitempty"` // dòng mới của lượt này không ghi được vì bảng đã đầy
}

// JobConfig là thứ việc field-seen cần. DB, Warehouse và Metrics bắt buộc.
type JobConfig struct {
	DB        lease.DB // role siem_app
	Warehouse Warehouse
	MaxRows   int // 0 là MaxRows; test đặt nhỏ
	Metrics   prometheus.Registerer
}

// Job dựng việc field-seen cho vòng việc nền. Lỗi khi không đăng ký được số đo siem_jobs_field_seen_rows.
func Job(cfg JobConfig) (lease.Job, error) {
	cfg.MaxRows = cmp.Or(cfg.MaxRows, MaxRows)
	rows := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "siem_jobs_field_seen_rows",
		Help: "Rows of the table of fields seen in ingested events, used by the ATT&CK coverage page.",
	})
	if err := cfg.Metrics.Register(rows); err != nil {
		return lease.Job{}, fmt.Errorf("register field-seen metric: %w", err)
	}
	return lease.Job{Name: JobName, Period: every, Retry: retry, Run: func(ctx context.Context, h *lease.Held) (lease.Outcome, error) {
		out, report, err := run(ctx, h, cfg)
		if err == nil {
			rows.Set(float64(report.Rows))
		}
		return out, err
	}}, nil
}

// run làm một lượt: tính lát [mốc, giờ kho − 1 phút), tối đa một giờ, hỏi kho, rồi ghi trong một giao dịch có canh quyền.
// Mốc nằm trong báo cáo của lượt tốt cuối, mà lượt lỗi không đụng tới, nên lỗi giữa chừng chỉ làm lượt sau đọc lại đúng
// quãng đó; ghi lại một quãng không đổi gì ngoài last_seen.
func run(ctx context.Context, h *lease.Held, cfg JobConfig) (lease.Outcome, Report, error) {
	var none Report
	status, err := lease.ReadStatus(ctx, cfg.DB, JobName)
	if err != nil {
		return lease.Outcome{}, none, fmt.Errorf("read the field-seen mark: %w", err)
	}
	old, _ := lease.ReportOf[Report](status)
	now, err := cfg.Warehouse.Now(ctx)
	if err != nil {
		return lease.Outcome{}, none, err
	}
	end := now.Add(-ingestLag)
	// Chưa có mốc, hay mốc cũ hơn quãng trang đọc: bắt đầu từ 24 giờ trước, để nâng cấp xong là trang có số của cả ngày.
	from := old.Until
	if from.Before(end.Add(-Window)) {
		from = end.Add(-Window)
	}
	// Giờ kho vừa bị chỉnh lùi: giữ mốc và báo cáo cũ, chờ giờ đuổi kịp.
	if !from.Before(end) {
		return outcome(old, false), old, nil
	}
	to := from.Add(maxSlice)
	if to.After(end) {
		to = end
	}
	groups, err := cfg.Warehouse.FieldsSeen(ctx, query.TimeRange{From: from, To: to})
	if err != nil {
		return lease.Outcome{}, none, err
	}
	var written saved
	if err := h.Tx(ctx, func(tx pgx.Tx) (err error) {
		written, err = save(ctx, tx, groups, cfg.MaxRows)
		return err
	}); err != nil {
		return lease.Outcome{}, none, err
	}
	report := Report{Until: to, Rows: written.rows, Skipped: written.skipped}
	return outcome(report, to.Before(end)), report, nil
}

// outcome đóng một báo cáo thành kết quả của lượt, kèm sự cố khi bảng đã đầy.
func outcome(report Report, again bool) lease.Outcome {
	out := lease.Outcome{Report: report, Again: again}
	if report.Skipped > 0 {
		out.Problems = []lease.Problem{{Key: fullIssue, Text: fmt.Sprintf(
			"Bảng trường đã thấy của trang độ phủ đã đầy (%d dòng): %d trường mới không được ghi, nên trang độ phủ có thể báo thiếu. "+
				"Thường do một nguồn gửi log có tên khoá đổi liên tục; xem nguồn mới đổi định dạng.", report.Rows, report.Skipped)}}
	}
	return out
}
