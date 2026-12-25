package monitor

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/lease"
)

// Nguồn ngừng gửi (LLD 06 mục 3.6). Một nguồn im là chỗ mù mà không gì khác thấy được: không có log thì không luật nào chạy, và không có luật nào chạy thì trông như không có tấn công.

// SourceJobName là tên việc trong siem.job_state.
const SourceJobName = "source-check"

const (
	// seenOverlap là phần của lượt trước được hỏi lại: ingest_time đóng dấu lúc bắt đầu một câu INSERT, còn dòng của nó hiện ra lúc xong, trễ tối đa 30 giây.
	seenOverlap = 2 * time.Minute
	// seenAtFirst là quãng mà lượt đầu tiên nhìn lại. Nguồn im từ trước đó thì coi như chưa gửi lần nào, và chưa gửi thì chưa canh.
	seenAtFirst = 24 * time.Hour
	// manySources là số nguồn cùng im mà từ đó gom thành một sự cố: nguyên nhân chung, như mạng hay một bộ chuyển log.
	manySources = 4

	silentKey  = "source-silent:"
	silentMany = silentKey + "many"
)

const (
	// noteSeen ghi giờ nhận mới nhất. Nguồn không còn trong bảng thì bỏ qua; giờ không bao giờ lùi, vì log cũ có thể vào kho sau log mới.
	noteSeen = `INSERT INTO siem.source_seen AS s (source_id, last_at)
SELECT n.source_id, n.last_at FROM unnest($1::text[], $2::timestamptz[]) AS n(source_id, last_at) JOIN siem.sources USING (source_id)
ON CONFLICT (source_id) DO UPDATE SET last_at = excluded.last_at WHERE excluded.last_at > s.last_at`

	// quietSources ghi quãng im dài nhất của hôm nay cho mọi nguồn, và trả những nguồn quá ngưỡng của mình. Quãng im đi từ log cuối tới $1, lúc mà kho đã đủ tới, và chỉ tính lúc siem-go chạy (như lease.Uptime,
	// viết lại ở đây để cả nghìn nguồn là một câu hỏi). Không còn token hay chứng chỉ nào thì nguồn đã bị cho nghỉ, im là đúng.
	quietSources = `WITH quiet AS MATERIALIZED (
    SELECT s.source_id, s.silent_after, seen.last_at, up.awake
    FROM siem.sources AS s JOIN siem.source_seen AS seen USING (source_id)
    CROSS JOIN LATERAL (
        SELECT coalesce(sum(upper(o) - lower(o)), interval '0') AS awake
        FROM (SELECT tstzrange(started_at, last_tick_at) * tstzrange(seen.last_at, greatest($1, seen.last_at)) AS o
              FROM siem.run_spans WHERE last_tick_at > seen.last_at) AS spans
        WHERE NOT isempty(o)
    ) AS up
    WHERE EXISTS (SELECT FROM siem.source_identities AS i WHERE i.source_id = s.source_id AND i.revoked_at IS NULL)
), noted AS (
    INSERT INTO siem.source_gaps AS g (source_id, day, longest)
    SELECT source_id, (now() AT TIME ZONE 'UTC')::date, awake FROM quiet WHERE awake >= interval '1 minute'
    ON CONFLICT (source_id, day) DO UPDATE SET longest = excluded.longest WHERE excluded.longest > g.longest
)
SELECT source_id, last_at, silent_after FROM quiet WHERE awake > silent_after ORDER BY source_id`

	dropGaps = `DELETE FROM siem.source_gaps WHERE day <= (now() AT TIME ZONE 'UTC')::date - 7`
)

// LastReceived hỏi kho giờ nhận mới nhất của từng nguồn, trong phần vào kho từ since trở đi. until là giờ của kho lúc hỏi: since của lượt sau tính từ nó, nên hai đồng hồ lệch nhau cũng không hở quãng nào.
type LastReceived func(ctx context.Context, since time.Time) (last map[string]time.Time, until time.Time, err error)

// SourceReport là kết quả một lượt, lưu trong job_state.
type SourceReport struct {
	Until  time.Time `json:"until"` // LastReceived đã hỏi tới đây
	Silent []string  `json:"silent"`
}

// SourceJob là việc nền báo nguồn ngừng gửi, mỗi phút một lần. Kafka hay kho không trả lời thì lượt hỏng: không nguồn nào bị báo thêm, và không sự cố nào bị đóng.
func (p *Pipeline) SourceJob(db lease.DB, last LastReceived) lease.Job {
	return lease.Job{Name: SourceJobName, Period: checkEvery, Retry: checkEvery, Run: func(ctx context.Context, h *lease.Held) (lease.Outcome, error) {
		old, grouped, err := lastSourceReport(ctx, db)
		if err != nil {
			return lease.Outcome{}, err
		}
		// Nhịp của run_spans có thể đã cũ 30 giây, và nửa phút đó ăn vào mười phút của NFR-27.
		if err := lease.Tick(ctx, db); err != nil {
			return lease.Outcome{}, err
		}
		// Hỏi mốc trước, hỏi kho sau: mọi log nhận trước mốc thì câu hỏi sau thấy được.
		through, _, err := p.through(ctx)
		if err != nil {
			return lease.Outcome{}, err
		}
		since := time.Now().Add(-seenAtFirst)
		if !old.Until.IsZero() {
			since = old.Until.Add(-seenOverlap)
		}
		seen, until, err := last(ctx, since)
		if err != nil {
			return lease.Outcome{}, fmt.Errorf("read when each source last sent: %w", err)
		}
		var silent []silentSource
		if err := h.Tx(ctx, func(tx pgx.Tx) (err error) {
			silent, err = quiet(ctx, tx, seen, through)
			return err
		}); err != nil {
			return lease.Outcome{}, err
		}
		report := SourceReport{Until: until.UTC(), Silent: []string{}}
		for _, s := range silent {
			report.Silent = append(report.Silent, s.ID)
		}
		return lease.Outcome{Report: report, Problems: silenceProblems(silent, grouped)}, nil
	}}
}

// lastSourceReport đọc báo cáo của lượt tốt gần nhất, và lượt đó có đang gom hay không.
func lastSourceReport(ctx context.Context, db lease.DB) (r SourceReport, grouped bool, err error) {
	s, err := lease.ReadStatus(ctx, db, SourceJobName)
	if err != nil && !errors.Is(err, lease.ErrUnknownJob) {
		return r, false, err
	}
	grouped = slices.ContainsFunc(s.Problems, func(p lease.Problem) bool { return p.Key == silentMany })
	r, _ = lease.ReportOf[SourceReport](s) // chưa có, hay của một bản khác: nhìn lại từ đầu
	return r, grouped, nil
}

// silentSource là một nguồn im quá ngưỡng của nó.
type silentSource struct {
	ID    string
	Last  time.Time
	After time.Duration
}

// quiet ghi giờ mới nhất của từng nguồn vào seen, rồi trả các nguồn im quá ngưỡng, xếp theo tên.
func quiet(ctx context.Context, tx pgx.Tx, seen map[string]time.Time, through time.Time) ([]silentSource, error) {
	names, times := make([]string, 0, len(seen)), make([]time.Time, 0, len(seen))
	for name, at := range seen {
		names, times = append(names, name), append(times, at)
	}
	if _, err := tx.Exec(ctx, noteSeen, names, times); err != nil {
		return nil, fmt.Errorf("record when each source last sent: %w", err)
	}
	rows, err := tx.Query(ctx, quietSources, through)
	if err != nil {
		return nil, fmt.Errorf("find silent sources: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[silentSource])
	if err != nil {
		return nil, fmt.Errorf("find silent sources: %w", err)
	}
	if _, err := tx.Exec(ctx, dropGaps); err != nil {
		return nil, fmt.Errorf("drop old silence records: %w", err)
	}
	return out, nil
}

// silenceProblems trả một sự cố cho mỗi nguồn im, hay một sự cố chung khi có từ manySources nguồn. Đã gom thì gom tiếp tới khi hết hẳn: tách ra khi còn ba nguồn thì ba sự cố mới mở ra, tức ba tin, đúng lúc mọi thứ
// đang tốt lên.
func silenceProblems(silent []silentSource, grouped bool) []lease.Problem {
	if len(silent) >= manySources || grouped && len(silent) > 0 {
		names := make([]string, 0, manySources)
		for _, s := range silent[:min(len(silent), manySources)] {
			names = append(names, s.ID)
		}
		text := fmt.Sprintf("%d nguồn cùng im lặng: %s", len(silent), strings.Join(names, ", "))
		if len(silent) > len(names) {
			text += ", …"
		}
		return []lease.Problem{{Key: silentMany, Text: text + "; thường là mạng hay một bộ chuyển log chung. Xem siemctl source health"}}
	}
	var out []lease.Problem
	for _, s := range silent {
		out = append(out, lease.Problem{Key: silentKey + s.ID, Text: fmt.Sprintf(
			"nguồn %s im từ %s, quá ngưỡng %s của nó: nó ngừng gửi, hay đường tới siem-go đứt", s.ID, s.Last.UTC().Format(time.RFC3339), Span(s.After))})
	}
	return out
}

// Span viết một khoảng thời gian cho người đọc, bỏ phần 0 ở cuối: "8m", "38h", "1h30m".
func Span(d time.Duration) string {
	s := d.Truncate(time.Second).String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// readSources đọc mọi nguồn cùng thời gian im của chúng, cho siemctl.
const readSources = `SELECT s.source_id, s.silent_after, seen.last_at,
    coalesce((SELECT max(longest) FROM siem.source_gaps AS g WHERE g.source_id = s.source_id), interval '0'),
    EXISTS (SELECT FROM siem.source_identities AS i WHERE i.source_id = s.source_id AND i.revoked_at IS NULL)
FROM siem.sources AS s LEFT JOIN siem.source_seen AS seen USING (source_id) ORDER BY s.source_id`

// SourceHealth là một nguồn, theo những gì source-check đã ghi.
type SourceHealth struct {
	ID      string
	After   *time.Duration // ngưỡng im lặng; nil là không canh
	Last    *time.Time     // giờ nhận của log mới nhất trong kho; nil là chưa gửi lần nào
	Longest time.Duration  // quãng im dài nhất trong bảy ngày, chỉ tính lúc siem-go chạy
	Active  bool           // còn ít nhất một token hay chứng chỉ chưa thu hồi
}

// ReadSources trả mọi nguồn, xếp theo tên. Chỉ đọc.
func ReadSources(ctx context.Context, db lease.DB) ([]SourceHealth, error) {
	rows, err := db.Query(ctx, readSources)
	if err != nil {
		return nil, fmt.Errorf("read source health: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[SourceHealth])
	if err != nil {
		return nil, fmt.Errorf("read source health: %w", err)
	}
	return out, nil
}

// Suggest trả ngưỡng nên đặt, 0 khi ngưỡng đang có là vừa: gấp đôi quãng im dài nhất đã thấy, tròn lên. Chỉ gợi ý nới ra. Siết lại thì cần biết nguồn này quan trọng cỡ nào, và siem-go không biết.
func (s SourceHealth) Suggest() time.Duration {
	if s.After == nil || s.Longest <= *s.After {
		return 0
	}
	unit := time.Minute
	if s.Longest >= time.Hour {
		unit = time.Hour
	}
	return (2*s.Longest + unit - 1).Truncate(unit)
}
