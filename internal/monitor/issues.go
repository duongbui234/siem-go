// Package monitor biết siem-go đang hỏng gì: nó gom sự cố mà các việc nền thấy vào một bảng, siem.health_issues, mở khi mới thấy và đóng khi đã hết (LLD 06). Mọi câu
// SQL lên bảng đó nằm ở đây.
//
// Không việc nào tự mở hay đóng sự cố của mình. Mỗi việc chỉ trả danh sách những gì đang sai ở lượt đó (lease.Problem); so với lượt trước là việc của gói này. Nhờ vậy
// "một sự cố, một tin" chỉ phải đúng ở một chỗ, và một việc đã chết vẫn có người nói hộ là nó chết.
package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// JobName là tên việc trong siem.job_state.
const JobName = "issues"

const (
	// every là nhịp so. NFR-27 cho 10 phút từ lúc nguồn im tới lúc có tin: 8 phút im, 1 phút hỏi kho, nhịp này, rồi vài giây gửi.
	every = 30 * time.Second
	// forgetAfter là số chu kỳ mà quá đó danh sách của một việc không còn nói về hiện tại.
	forgetAfter = 3

	// Một việc nền chưa chạy tốt lâu hơn forgetAfter chu kỳ, và ít nhất lateFloor, là sự cố nhẹ; gấp khi lâu gấp đôi thế và ít nhất urgentFloor. Có sàn vì việc chạy mỗi phút mà lỡ ba phút thì
	// thường tự lấy lại được.
	lateFloor   = 5 * time.Minute
	urgentFloor = time.Hour
)

const (
	// syncIssues đưa bảng về đúng danh sách $2 của việc $1, trong một câu, và trả những gì vừa đổi.
	//
	// seen gộp khoá trùng: một câu INSERT chạm hai lần vào cùng một dòng là lỗi, và khi đó cả danh sách không tới nơi. Đã gấp thì giữ gấp tới khi đóng: tin gấp đã gửi đi
	// rồi, hạ xuống chỉ làm người đọc phân vân. WHERE của DO UPDATE chặn một việc sửa sự cố của việc khác khi hai bên lỡ dùng chung một khoá.
	//
	// told ghi một tin cho mỗi kênh nhận loại này. Có kênh đang đỏ (hỏng từ ba lần liền) mà đáng lẽ nhận tin này thì mọi kênh khác nhận thay, dù chúng chọn chỉ nhận chuyện gấp.
	syncIssues = `WITH seen AS (
    SELECT key, bool_or(urgent) AS urgent, string_agg(text, '; ' ORDER BY text) AS text
    FROM jsonb_to_recordset($2::text::jsonb) AS p(key text, urgent boolean, text text) GROUP BY key
), closed AS (
    UPDATE siem.health_issues AS i SET closed_at = now()
    WHERE i.origin = $1 AND i.closed_at IS NULL AND NOT EXISTS (SELECT FROM seen s WHERE s.key = i.issue_key)
    RETURNING i.issue_key, i.urgent, 'closed' AS change
), raised AS (
    INSERT INTO siem.health_issues AS i (issue_key, origin, urgent, summary, urgent_at)
    SELECT key, $1, urgent, text, CASE WHEN urgent THEN now() END FROM seen
    ON CONFLICT (issue_key) WHERE closed_at IS NULL DO UPDATE
    SET seen_at = now(), summary = excluded.summary, urgent = i.urgent OR excluded.urgent, urgent_at = coalesce(i.urgent_at, excluded.urgent_at)
    WHERE i.origin = excluded.origin
    RETURNING i.id, i.issue_key, i.urgent, i.summary, i.opened_at, CASE WHEN old.id IS NULL THEN 'opened' WHEN i.urgent AND NOT old.urgent THEN 'urgent' END AS change
), told AS (
    INSERT INTO siem.outbox (channel_id, kind, ref_id, payload)
    SELECT c.id, 'issue', r.id || ':' || why, jsonb_build_object('key', r.issue_key, 'urgent', r.urgent, 'text', r.summary, 'opened_at', r.opened_at, 'why', why)
    FROM raised AS r CROSS JOIN LATERAL (SELECT CASE r.change WHEN 'opened' THEN 'open' ELSE r.change END AS why) AS w CROSS JOIN siem.notify_channels AS c
    WHERE r.change IS NOT NULL AND c.enabled AND (r.urgent OR NOT c.urgent_only
        OR EXISTS (SELECT FROM siem.notify_channels AS red WHERE red.enabled AND red.failures >= 3 AND NOT red.urgent_only))
    ON CONFLICT DO NOTHING
)
SELECT issue_key, urgent, change FROM closed
UNION ALL SELECT issue_key, urgent, change FROM raised WHERE change IS NOT NULL
ORDER BY issue_key`

	// remind nhắc đúng một lần về mỗi sự cố còn mở sau 24 giờ. Khoá duy nhất của outbox giữ cho nó là một lần, nên câu này chạy lại mỗi lượt được.
	remind = `INSERT INTO siem.outbox (channel_id, kind, ref_id, payload)
SELECT c.id, 'issue', i.id || ':remind', jsonb_build_object('key', i.issue_key, 'urgent', i.urgent, 'text', i.summary, 'opened_at', i.opened_at, 'why', 'remind')
FROM siem.health_issues AS i CROSS JOIN siem.notify_channels AS c
WHERE i.closed_at IS NULL AND i.opened_at < now() - interval '24 hours' AND c.enabled AND (i.urgent OR NOT c.urgent_only
    OR EXISTS (SELECT FROM siem.notify_channels AS red WHERE red.enabled AND red.failures >= 3 AND NOT red.urgent_only))
ON CONFLICT DO NOTHING`

	// orphans là những việc còn sự cố mở mà bản cài không còn chạy.
	orphans = `SELECT DISTINCT origin FROM siem.health_issues WHERE closed_at IS NULL AND origin <> ALL ($1)`

	countOpen = `SELECT count(*), count(*) FILTER (WHERE urgent) FROM siem.health_issues WHERE closed_at IS NULL`

	// readIssues: đang mở trước, gấp trước nhẹ, cũ trước mới; rồi tới cái đã đóng, vừa đóng trước.
	readIssues = `SELECT id, issue_key, origin, urgent, summary, opened_at, closed_at FROM siem.health_issues
WHERE closed_at IS NULL OR closed_at > now() - $1::interval
ORDER BY closed_at IS NOT NULL, CASE WHEN closed_at IS NULL THEN NOT urgent END, closed_at DESC, opened_at, issue_key`
)

// Config là những gì một Monitor cần; mọi trường bắt buộc.
type Config struct {
	DB   lease.DB // đăng nhập bằng siem_app
	Jobs []string // mọi việc nền mà bản cài này chạy, trừ chính việc issues
	Log  *slog.Logger
}

// Monitor là việc gom sự cố.
type Monitor struct {
	cfg  Config
	open *prometheus.GaugeVec
}

// New đăng ký số đo và trả Monitor; chưa đụng tới PostgreSQL.
func New(cfg Config, reg prometheus.Registerer) (*Monitor, error) {
	m := &Monitor{cfg: cfg, open: prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "siem_issues_open",
		Help: "Open issues of siem-go itself, by whether they are urgent; NaN until counted once.",
	}, []string{"urgent"})}
	m.show(math.NaN(), math.NaN()) // 0 nghĩa là "không có gì hỏng"; trước lượt đầu thì chưa biết
	if err := reg.Register(m.open); err != nil {
		return nil, fmt.Errorf("register issue metrics: %w", err)
	}
	return m, nil
}

// show đặt số đo.
func (m *Monitor) show(minor, urgent float64) {
	m.open.WithLabelValues("false").Set(minor)
	m.open.WithLabelValues("true").Set(urgent)
}

// Report là kết quả một lượt, lưu trong job_state.
type Report struct {
	Open   int `json:"open"` // đang mở, gồm cả gấp
	Urgent int `json:"urgent"`
}

// Job trả việc để đưa cho vòng việc nền.
func (m *Monitor) Job() lease.Job {
	return lease.Job{Name: JobName, Period: every, Retry: every, Run: m.run, Observe: func(s lease.Status) {
		if rep, ok := lease.ReportOf[Report](s); ok {
			m.show(float64(rep.Open-rep.Urgent), float64(rep.Urgent))
		}
	}}
}

// run là một lượt: đưa bảng về đúng những gì các việc đang thấy. Mỗi việc một giao dịch riêng, nên danh sách hỏng của một việc không giữ sự cố của các việc khác lại; lượt đó vẫn là lỗi.
func (m *Monitor) run(ctx context.Context, h *lease.Held) (lease.Outcome, error) {
	if err := h.Tx(ctx, func(tx pgx.Tx) error { return lease.Tick(ctx, tx) }); err != nil {
		return lease.Outcome{}, err
	}
	jobs, err := lease.ReadAll(ctx, m.cfg.DB)
	if err != nil {
		return lease.Outcome{}, err
	}
	late, err := m.late(ctx, jobs)
	if err != nil {
		return lease.Outcome{}, err
	}
	errs := []error{m.sync(ctx, h, JobName, late)}
	for _, name := range m.cfg.Jobs {
		if s, ok := jobs[name]; ok && known(s) {
			errs = append(errs, m.sync(ctx, h, name, s.Problems))
		}
	}
	gone, err := m.gone(ctx)
	if err != nil {
		return lease.Outcome{}, errors.Join(append(errs, err)...)
	}
	for _, name := range gone {
		errs = append(errs, m.sync(ctx, h, name, nil))
	}
	if err := h.Tx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, remind)
		return err
	}); err != nil {
		errs = append(errs, fmt.Errorf("remind of issues still open: %w", err))
	}
	if err := errors.Join(errs...); err != nil {
		return lease.Outcome{}, err
	}
	var rep Report
	if err := m.cfg.DB.QueryRow(ctx, countOpen).Scan(&rep.Open, &rep.Urgent); err != nil {
		return lease.Outcome{}, fmt.Errorf("count open issues: %w", err)
	}
	return lease.Outcome{Report: rep}, nil
}

// known báo danh sách sự cố của một việc có nói về hiện tại không. Lượt cuối hỏng, hay việc đã thôi chạy, thì không: danh sách đang lưu là của lượt tốt cũ. Khi đó các sự cố của nó phải đứng yên.
// Coi như đã hết thì mọi sự cố tự đóng đúng lúc hệ đang hỏng (INV-06).
func known(s lease.Status) bool {
	return !s.LastOK.IsZero() && s.LastError == "" && s.Age <= forgetAfter*s.Period
}

// late trả một sự cố cho mỗi việc nền đã quá lâu chưa chạy tốt, kể cả việc chưa chạy tốt lần nào từ khi đăng ký. Danh sách sự cố của chính việc đó khi ấy không còn tin được, nên phải có người khác nói hộ.
// Chỉ tính thời gian siem-go chạy: bật máy buổi sáng thì mọi việc đều đã lỡ cả đêm.
func (m *Monitor) late(ctx context.Context, jobs map[string]lease.Status) ([]lease.Problem, error) {
	var out []lease.Problem
	for _, name := range m.cfg.Jobs {
		s, ok := jobs[name]
		limit := max(forgetAfter*s.Period, lateFloor)
		if !ok || s.Age < limit { // giờ tường còn chưa quá thì thời gian chạy cũng chưa
			continue
		}
		up, err := lease.Uptime(ctx, m.cfg.DB, s.Age)
		if err != nil {
			return nil, err
		}
		if up < limit {
			continue
		}
		text := fmt.Sprintf("việc nền %s đã %s chưa chạy xong lượt nào, trong khi chu kỳ của nó là %s", name, up.Truncate(time.Minute), s.Period)
		if s.LastOK.IsZero() {
			text = fmt.Sprintf("việc nền %s chưa chạy xong lần nào từ khi có, đã %s", name, up.Truncate(time.Minute))
		}
		if s.LastError != "" {
			text += "; lượt gần nhất lỗi: " + s.LastError
		}
		out = append(out, lease.Problem{Key: "job-late:" + name, Urgent: up >= max(2*limit, urgentFloor), Text: text + ". Xem log của target jobs"})
	}
	return out, nil
}

// gone trả những việc đã bị gỡ khỏi cấu hình mà còn sự cố mở. Không ai chạy chúng nữa nên cũng không ai đóng hộ: tắt bản lưu thì "bản lưu trễ" không còn là chuyện phải xem.
func (m *Monitor) gone(ctx context.Context) ([]string, error) {
	rows, err := m.cfg.DB.Query(ctx, orphans, append([]string{JobName}, m.cfg.Jobs...))
	if err != nil {
		return nil, fmt.Errorf("find issues of removed jobs: %w", err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("find issues of removed jobs: %w", err)
	}
	return names, nil
}

// sync đưa các sự cố của việc origin về đúng danh sách problems, trong một giao dịch, rồi log những gì đã đổi. Log sau khi giao dịch xong: dòng log về một sự cố chưa được ghi là dòng log sai.
func (m *Monitor) sync(ctx context.Context, h *lease.Held, origin string, problems []lease.Problem) error {
	if problems == nil {
		problems = []lease.Problem{} // nil thành "null" trong JSON, và PostgreSQL từ chối
	}
	list, err := json.Marshal(problems)
	if err != nil {
		return fmt.Errorf("encode problems of job %s: %w", origin, err)
	}
	type change struct {
		Key    string
		Urgent bool
		What   string
	}
	var done []change
	if err := h.Tx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, syncIssues, origin, string(list))
		if err != nil {
			return err
		}
		done, err = pgx.CollectRows(rows, pgx.RowToStructByPos[change])
		return err
	}); err != nil {
		return fmt.Errorf("record issues of job %s: %w", origin, err)
	}
	for _, c := range done {
		log := m.cfg.Log.With(logging.KeyIssue, c.Key, logging.KeyUrgent, c.Urgent, logging.KeyJob, origin)
		switch c.What {
		case "opened":
			log.WarnContext(ctx, "issue opened")
		case "urgent":
			log.ErrorContext(ctx, "issue became urgent")
		case "closed":
			log.InfoContext(ctx, "issue closed")
		}
	}
	return nil
}

// Issue là một sự cố đã ghi.
type Issue struct {
	ID       uuid.UUID
	Key      string // ví dụ archive-late
	Origin   string // việc đã thấy nó
	Urgent   bool
	Summary  string
	OpenedAt time.Time
	ClosedAt time.Time // zero khi còn mở
}

// Open trả các sự cố đang mở, gấp trước.
func Open(ctx context.Context, db lease.DB) ([]Issue, error) { return Recent(ctx, db, 0) }

// Recent như Open, thêm những cái đã đóng trong khoảng within vừa qua, đứng sau.
func Recent(ctx context.Context, db lease.DB, within time.Duration) ([]Issue, error) {
	rows, err := db.Query(ctx, readIssues, within)
	if err != nil {
		return nil, fmt.Errorf("read issues: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (i Issue, err error) {
		var closed *time.Time
		if err := r.Scan(&i.ID, &i.Key, &i.Origin, &i.Urgent, &i.Summary, &i.OpenedAt, &closed); err != nil {
			return i, err
		}
		if closed != nil {
			i.ClosedAt = *closed
		}
		return i, nil
	})
	if err != nil {
		return nil, fmt.Errorf("read issues: %w", err)
	}
	return out, nil
}
