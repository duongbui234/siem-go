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

	// settleAfter là quãng cửa nhận phải thông liên tục trước khi một nguồn im bị coi là lỗi của nguồn. siem-go vừa từ chối log mười phút thì nguồn nào cũng im mười phút, và bộ chuyển log cần một lúc để gửi lại phần nó giữ.
	settleAfter = 5 * time.Minute
	// steadyGap là khoảng cách tối đa giữa hai lượt tốt mà đường nhận log còn được coi là thông suốt: một lượt cộng một lần jobs khởi động lại. Xa hơn thì Kafka, kho hay chính jobs đã chết ở giữa.
	steadyGap = 3 * time.Minute
)

const (
	// noteSeen ghi giờ nhận mới nhất; giờ không bao giờ lùi, vì log cũ có thể vào kho sau log mới.
	noteSeen = `INSERT INTO siem.source_seen AS s (source_id, last_at) SELECT * FROM unnest($1::text[], $2::timestamptz[])
ON CONFLICT (source_id) DO UPDATE SET last_at = excluded.last_at WHERE excluded.last_at > s.last_at`

	readLast = `SELECT source_id, last_at FROM siem.source_seen WHERE source_id = ANY ($1) ORDER BY source_id`

	// noteGaps ghi quãng im dài nhất của hôm nay cho mỗi nguồn. Độ mịn một phút, vì ghi ở mỗi lượt.
	noteGaps = `INSERT INTO siem.source_gaps AS g (source_id, day, longest)
SELECT source_id, (now() AT TIME ZONE 'UTC')::date, quiet FROM unnest($1::text[], $2::interval[]) AS n(source_id, quiet) WHERE quiet >= interval '1 minute'
ON CONFLICT (source_id, day) DO UPDATE SET longest = excluded.longest WHERE excluded.longest > g.longest`

	// failing hỏi có sự cố "cửa nhận từ chối sự kiện thử" đang mở không.
	failing = `SELECT EXISTS (SELECT FROM siem.health_issues WHERE issue_key = '` + ingestFailing + `' AND closed_at IS NULL)`

	dropGaps = `DELETE FROM siem.source_gaps WHERE day <= (now() AT TIME ZONE 'UTC')::date - 7`
)

// Source là một nguồn, theo bảng nguồn. Gói source giữ bảng đó; người gọi đọc nó rồi đưa vào đây.
type Source struct {
	ID          string
	SilentAfter *time.Duration // nil là không canh
	Active      bool           // còn ít nhất một token hay chứng chỉ chưa thu hồi; hết thì nguồn đã được cho nghỉ, im là đúng
}

// LastReceived hỏi kho giờ nhận mới nhất của từng nguồn, trong phần vào kho từ since trở đi. until là giờ của kho lúc hỏi: since của lượt sau tính từ nó, nên hai đồng hồ lệch nhau cũng không hở quãng nào.
type LastReceived func(ctx context.Context, since time.Time) (last map[string]time.Time, until time.Time, err error)

// SourceReport là kết quả một lượt, lưu trong job_state.
type SourceReport struct {
	Until  time.Time `json:"until"` // LastReceived đã hỏi tới đây
	Silent []string  `json:"silent"`
	Steady time.Time `json:"steady"` // cửa nhận và đường vào kho thông liên tục từ lúc này
}

// SilenceConfig là những gì việc canh nguồn im cần; mọi trường bắt buộc.
type SilenceConfig struct {
	DB   lease.DB
	Last LastReceived
	// Sources trả mọi nguồn đã khai, xếp theo tên.
	Sources func(ctx context.Context) ([]Source, error)
	// Stopped báo ingest đang ngừng nhận vì hàng đợi đầy hay vì đĩa. Không hỏi gì bên ngoài.
	Stopped func() bool
}

// SourceJob là việc nền báo nguồn ngừng gửi, mỗi phút một lần. Kafka hay kho không trả lời thì lượt hỏng: không nguồn nào bị báo thêm, và không sự cố nào bị đóng.
func (p *Pipeline) SourceJob(cfg SilenceConfig) lease.Job {
	return lease.Job{Name: SourceJobName, Period: checkEvery, Retry: checkEvery, Run: func(ctx context.Context, h *lease.Held) (lease.Outcome, error) {
		old, err := lastSourceReport(ctx, cfg.DB)
		if err != nil {
			return lease.Outcome{}, err
		}
		// Nhịp của run_spans có thể đã cũ 30 giây, và nửa phút đó ăn vào mười phút của NFR-27.
		if err := lease.Tick(ctx, cfg.DB); err != nil {
			return lease.Outcome{}, err
		}
		steady, err := cfg.steadySince(ctx, old)
		if err != nil {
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
		seen, until, err := cfg.Last(ctx, since)
		if err != nil {
			return lease.Outcome{}, fmt.Errorf("read when each source last sent: %w", err)
		}
		sources, err := cfg.Sources(ctx)
		if err != nil {
			return lease.Outcome{}, err
		}
		var silent []silentSource
		if err := h.Tx(ctx, func(tx pgx.Tx) (err error) {
			silent, err = quiet(ctx, tx, sources, seen, through)
			return err
		}); err != nil {
			return lease.Outcome{}, err
		}
		if through.Sub(steady) < settleAfter {
			// Chưa đủ lâu để đổ cho nguồn. Nguồn đã bị báo từ trước mà vẫn chưa gửi gì thì khác: đóng sự cố của nó lúc này là nói rằng nó đã gửi lại.
			silent = slices.DeleteFunc(silent, func(s silentSource) bool { return !slices.Contains(old.Silent, s.ID) })
		}
		report := SourceReport{Until: until.UTC(), Silent: []string{}, Steady: steady.UTC()}
		for _, s := range silent {
			report.Silent = append(report.Silent, s.ID)
		}
		return lease.Outcome{Report: report, Problems: silenceProblems(silent, old.grouped)}, nil
	}}
}

// steadySince trả lúc mà từ đó tới giờ không có gì ở phía siem-go cản log vào. Tính lại từ đầu khi lượt tốt trước đã quá steadyGap, hay khi cửa nhận đang từ chối.
func (cfg SilenceConfig) steadySince(ctx context.Context, old lastReport) (time.Time, error) {
	now := time.Now()
	refusing, err := cfg.refusing(ctx)
	if err != nil {
		return now, err
	}
	if refusing || cfg.Stopped() || old.age < 0 || old.age > steadyGap || old.Steady.IsZero() || old.Steady.After(now) {
		return now, nil
	}
	return old.Steady, nil
}

// refusing báo cửa nhận có đang từ chối sự kiện thử không: nguồn thật khi đó cũng vậy. Phải đủ cả hai: sự cố đang mở, để một yêu cầu rớt lẻ không tính; và lượt thử gần nhất còn bị từ chối, vì sự cố đó còn mở nửa giờ sau khi cửa đã thông.
func (cfg SilenceConfig) refusing(ctx context.Context) (bool, error) {
	var open bool
	if err := cfg.DB.QueryRow(ctx, failing).Scan(&open); err != nil {
		return false, fmt.Errorf("ask whether the ingest door refuses events: %w", err)
	}
	if !open {
		return false, nil
	}
	probe, err := lease.ReadStatus(ctx, cfg.DB, ProbeJobName)
	if err != nil && !errors.Is(err, lease.ErrUnknownJob) {
		return false, err
	}
	last, ok := lease.ReportOf[ProbeReport](probe)
	return !ok || last.Refused > 0, nil
}

// lastReport là những gì lượt tốt trước để lại.
type lastReport struct {
	SourceReport

	age     time.Duration // lượt đó xong đã bao lâu
	grouped bool          // nó đang gom nhiều nguồn thành một sự cố
}

// lastSourceReport đọc báo cáo của lượt tốt gần nhất; chưa có lượt nào thì mọi trường là zero.
func lastSourceReport(ctx context.Context, db lease.DB) (r lastReport, err error) {
	s, err := lease.ReadStatus(ctx, db, SourceJobName)
	if err != nil && !errors.Is(err, lease.ErrUnknownJob) {
		return r, err
	}
	r.age, r.grouped = s.Age, slices.ContainsFunc(s.Problems, func(p lease.Problem) bool { return p.Key == silentMany })
	r.SourceReport, _ = lease.ReportOf[SourceReport](s) // chưa có, hay của một bản khác: nhìn lại từ đầu
	return r, nil
}

// silentSource là một nguồn im quá ngưỡng của nó.
type silentSource struct {
	ID    string
	Last  time.Time
	After time.Duration
}

// quiet ghi giờ mới nhất của từng nguồn vào source_seen, rồi trả các nguồn im quá ngưỡng, xếp theo tên. Quãng im đi từ log cuối tới through, lúc mà kho đã đủ tới, và chỉ tính lúc siem-go chạy. Nguồn không còn khai thì bỏ qua dù kho có log của nó; nguồn không còn danh tính nào
// thì không xét, vì nó đã được cho nghỉ.
func quiet(ctx context.Context, tx pgx.Tx, sources []Source, seen map[string]time.Time, through time.Time) ([]silentSource, error) {
	var names, active []string
	var times []time.Time
	limits := map[string]time.Duration{} // vắng là không canh
	for _, s := range sources {
		if at, ok := seen[s.ID]; ok {
			names, times = append(names, s.ID), append(times, at)
		}
		if !s.Active {
			continue
		}
		active = append(active, s.ID)
		if s.SilentAfter != nil {
			limits[s.ID] = *s.SilentAfter
		}
	}
	if _, err := tx.Exec(ctx, noteSeen, names, times); err != nil {
		return nil, fmt.Errorf("record when each source last sent: %w", err)
	}
	rows, err := tx.Query(ctx, readLast, active)
	if err != nil {
		return nil, fmt.Errorf("read when each source last sent: %w", err)
	}
	names, times = nil, nil
	var (
		id string
		at time.Time
	)
	if _, err := pgx.ForEachRow(rows, []any{&id, &at}, func() error {
		names, times = append(names, id), append(times, at)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read when each source last sent: %w", err)
	}
	awake, err := lease.UptimeSince(ctx, tx, times, through)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, noteGaps, names, awake); err != nil {
		return nil, fmt.Errorf("record how long each source was silent: %w", err)
	}
	if _, err := tx.Exec(ctx, dropGaps); err != nil {
		return nil, fmt.Errorf("drop old silence records: %w", err)
	}
	var out []silentSource
	for i, name := range names {
		if limit, watched := limits[name]; watched && awake[i] > limit {
			out = append(out, silentSource{ID: name, Last: times[i], After: limit})
		}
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

// readSeen đọc những gì source-check đã ghi về các nguồn $1, cho siemctl.
const readSeen = `SELECT s.source_id, seen.last_at, coalesce((SELECT max(longest) FROM siem.source_gaps AS g WHERE g.source_id = s.source_id), interval '0')
FROM unnest($1::text[]) AS s(source_id) LEFT JOIN siem.source_seen AS seen USING (source_id)`

// SourceHealth là một nguồn, theo những gì source-check đã ghi.
type SourceHealth struct {
	Source

	Last    *time.Time    // giờ nhận của log mới nhất trong kho; nil là chưa gửi lần nào
	Longest time.Duration // quãng im dài nhất trong bảy ngày, chỉ tính lúc siem-go chạy
}

// ReadSources trả sources, giữ nguyên thứ tự, cùng những gì đã ghi về chúng. Chỉ đọc.
func ReadSources(ctx context.Context, db lease.DB, sources []Source) ([]SourceHealth, error) {
	out, at, names := make([]SourceHealth, len(sources)), map[string]int{}, make([]string, len(sources))
	for i, s := range sources {
		out[i].Source, at[s.ID], names[i] = s, i, s.ID
	}
	rows, err := db.Query(ctx, readSeen, names)
	if err != nil {
		return nil, fmt.Errorf("read source health: %w", err)
	}
	var (
		id      string
		last    *time.Time
		longest time.Duration
	)
	if _, err := pgx.ForEachRow(rows, []any{&id, &last, &longest}, func() error {
		out[at[id]].Last, out[at[id]].Longest = last, longest
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read source health: %w", err)
	}
	return out, nil
}

// Suggest trả ngưỡng nên đặt, 0 khi ngưỡng đang có là vừa: gấp đôi quãng im dài nhất đã thấy, tròn lên. Chỉ gợi ý nới ra. Siết lại thì cần biết nguồn này quan trọng cỡ nào, và siem-go không biết.
func (s SourceHealth) Suggest() time.Duration {
	if s.SilentAfter == nil || s.Longest <= *s.SilentAfter {
		return 0
	}
	unit := time.Minute
	if s.Longest >= time.Hour {
		unit = time.Hour
	}
	return (2*s.Longest + unit - 1).Truncate(unit)
}
