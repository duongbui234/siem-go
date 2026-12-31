package detect

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Luật chạy trễ, bị ngắt, hay bỏ sót một quãng (LLD 06 mục 3.11). Bộ chạy luật đã ghi cả ba vào PostgreSQL và ra số đo; tệp này đổi chúng thành sự cố để có người biết.

// CheckJobName là tên việc trong siem.job_state.
const CheckJobName = "rule-check"

const (
	checkEvery = time.Minute
	// Mốc của luật được cũ bằng chu kỳ của nó cộng ngần này. Từ lateUrgent là gấp.
	lateAfter  = 5 * time.Minute
	lateUrgent = time.Hour
	// Từ groupFrom luật cùng một chuyện thì gom thành một sự cố: nguyên nhân gần như chắc chắn là kho, và 200 tin không nói được gì hơn một tin.
	groupFrom = 4
)

// Luật tức thời không qua bộ lập lịch, nên việc này làm thay phần giữ trạng thái (LLD 12 mục 3.8). Với luật tức thời,
// covered_until nghĩa là "lần gần nhất thấy luật chạy được": lần sau thấy resumed_at mới hơn mốc đó thì quãng giữa là
// lúc luật tạm dừng hay về nháp, không được xét và không chạy bù (INV-06). Luật đã ghi kindQuery mà nay chạy được thì
// quãng từ mốc tới giờ là lúc nó hỏng: ghi thành khoảng hở rồi xoá lỗi, vì luật tức thời không có lần chạy nào xoá hộ.
// Mọi phần chung một câu để đọc cùng một mốc cũ.
const (
	keepState = `WITH wanted AS (
    SELECT * FROM unnest($1::text[], $2::int[], $3::timestamptz[]) AS w(rule_id, version, resumed_at)
), paused AS (
    INSERT INTO siem.rule_gaps AS g (rule_id, kind, from_time, to_time, reason)
    SELECT s.rule_id, 'event_window', s.covered_until, w.resumed_at, 'paused'
    FROM siem.rule_state AS s JOIN wanted AS w USING (rule_id) WHERE w.resumed_at > s.covered_until
    ON CONFLICT (rule_id, kind, from_time, reason) DO UPDATE SET to_time = greatest(g.to_time, excluded.to_time)
), broken AS (
    INSERT INTO siem.rule_gaps AS g (rule_id, kind, from_time, to_time, reason)
    SELECT s.rule_id, 'event_window', s.covered_until, now(), $5
    FROM siem.rule_state AS s JOIN wanted AS w USING (rule_id) WHERE s.last_error = $4 AND now() > s.covered_until
    ON CONFLICT (rule_id, kind, from_time, reason) DO UPDATE SET to_time = greatest(g.to_time, excluded.to_time)
)
INSERT INTO siem.rule_state AS t (rule_id, rule_version, config_version, covered_until)
SELECT rule_id, 1, version, now() FROM wanted
ON CONFLICT (rule_id) DO UPDATE SET covered_until = now(),
    last_error = nullif(t.last_error, $4), error_since = CASE WHEN t.last_error = $4 THEN NULL ELSE t.error_since END`
	// Bản matcher giữ một lần ngắt chết thì không ai gửi "bật lại": lỗi không còn nhịp 5 phút thì xoá, vì bản đọc tiếp
	// partition của nó đang thử luật bình thường, và ngắt lại nếu vẫn hỏng.
	forgetSilent = `UPDATE siem.rule_state SET last_error = NULL, error_since = NULL
WHERE rule_id = ANY($1) AND last_error = ANY($2) AND coalesce(last_run_at, error_since) < now() - interval '5 minutes'`
)

// keepRealtime tạo hay dời mốc trạng thái của mọi luật tức thời đang bật trong active, ghi khoảng hở của lần vừa bật lại
// và quên lỗi matcher đã im. Luật hỏng không tính: bộ lập lịch ghi lỗi của nó.
func keepRealtime(ctx context.Context, db lease.DB, active map[string]Rule) error {
	var ids []string
	var versions []int32
	var resumed []*time.Time
	for id, r := range active {
		if !r.Realtime || r.Broken != nil {
			continue
		}
		var at *time.Time
		if !r.ResumedAt.IsZero() {
			at = &r.ResumedAt
		}
		ids, versions, resumed = append(ids, id), append(versions, r.Version), append(resumed, at)
	}
	if len(ids) == 0 {
		return nil
	}
	if _, err := db.Exec(ctx, keepState, ids, versions, resumed, kindQuery, reasonBroken); err != nil {
		return fmt.Errorf("keep state of realtime rules: %w", err)
	}
	if _, err := db.Exec(ctx, forgetSilent, ids, matcherErrors); err != nil {
		return fmt.Errorf("forget silent matcher errors: %w", err)
	}
	return nil
}

// recentGaps gom khoảng hở ghi trong 24 giờ qua theo luật. Sau đó sự cố tự đóng; khoảng hở vẫn còn trong `siemctl rule status`.
const recentGaps = `SELECT rule_id, count(*), min(from_time), max(to_time), string_agg(DISTINCT reason, ', ' ORDER BY reason)
FROM siem.rule_gaps WHERE created_at > now() - interval '24 hours' GROUP BY rule_id ORDER BY rule_id`

// CheckJob là việc nền canh các luật đang chạy trong bảng luật, mỗi phút một lần, và canh mốc gom của "lần đầu thấy" mà
// luật lookup first_seen_* chờ. db đăng nhập bằng siem_app; tables đọc bảng tra để gắn thử các luật tức thời cần nó, nil
// là không gắn thử.
func CheckJob(db DB, log *slog.Logger, tables TableShapes) lease.Job {
	// chỉ việc này dùng, và lease không chạy chồng hai lượt của một việc
	loader := NewLoader(db).WithTables(tables)
	return lease.Job{Name: CheckJobName, Period: checkEvery, Retry: checkEvery, Run: func(ctx context.Context, _ *lease.Held) (lease.Outcome, error) {
		rules, err := loader.Load(ctx)
		if err != nil {
			return lease.Outcome{}, err
		}
		active := map[string]Rule{}
		for _, r := range rules {
			if r.Mode.Runs() {
				active[r.ID] = r
			}
		}
		if err := keepRealtime(ctx, db, active); err != nil {
			return lease.Outcome{}, err
		}
		problems, err := check(ctx, db, active)
		if err != nil {
			return lease.Outcome{}, err
		}
		// Đứng đầu danh sách: việc gom đứng là nguyên nhân, luật trễ sau đó là hệ quả.
		stalled, err := seenProblems(ctx, db)
		if err != nil {
			return lease.Outcome{}, err
		}
		problems = append(stalled, problems...)
		// Dọn ở đây vì đây là việc duy nhất của gói chạy đều mỗi phút dưới tài khoản được xoá. Dọn sau khi canh, và dọn
		// hỏng chỉ ghi log chứ không là lỗi của việc: việc lỗi thì không sự cố nào được ghi, tức một câu DELETE hỏng sẽ
		// làm câm mọi chuông của luật (INV-06). Không dọn được thì bảng chỉ phình dần, và đĩa đầy đã có chuông riêng.
		if _, err := db.Exec(ctx, oldSignals); err != nil && ctx.Err() == nil {
			log.WarnContext(ctx, "could not delete old rule signals", logging.KeyError, err)
		}
		return lease.Outcome{Problems: problems}, nil
	}}
}

// check đọc trạng thái và khoảng hở, rồi trả mọi sự cố. Dòng của luật đã gỡ hay đang tạm dừng thì bỏ qua: mốc của nó đứng yên là đúng.
func check(ctx context.Context, db lease.DB, active map[string]Rule) ([]lease.Problem, error) {
	status, _, err := Status(ctx, db, 0)
	if err != nil {
		return nil, err
	}
	var late, disabled, broken, gaps, uncovered []lease.Problem
	for _, s := range status {
		r, ok := active[s.ID]
		if !ok {
			continue
		}
		// Luật tức thời không chạy theo lịch nên không trễ và không bị bộ lịch ngắt; chỉ matcher ngắt được nó.
		if r.Realtime && r.Broken == nil {
			if matcherError(s.LastError) {
				broken = append(broken, lease.Problem{Key: "rule-matcher:" + s.ID, Urgent: true, Text: fmt.Sprintf(
					"luật %s đang bị matcher ngắt (%s) nên sự kiện không được xét; matcher tự thử lại, sửa luật thì chạy lại ngay", s.ID, s.LastError)})
			}
			continue
		}
		if !s.Disabled.IsZero() {
			disabled = append(disabled, lease.Problem{Key: "rule-disabled:" + s.ID, Urgent: true, Text: fmt.Sprintf(
				"luật %s đã bị ngắt từ %s (%s) và không tự chạy lại; sửa nó rồi tăng version", s.ID, s.Disabled.UTC().Format(time.RFC3339), s.LastError)})
			continue
		}
		// Quãng tạm dừng được bỏ qua có chủ ý (INV-06), mà mốc chỉ dời khi lần chạy đầu sau đó ghi xong. Trước lúc đó,
		// trễ đếm từ lúc bật lại chứ không từ mốc cũ.
		mark, age := s.Mark, s.Age
		if r.ResumedAt.After(mark) {
			mark, age = r.ResumedAt, age-r.ResumedAt.Sub(mark)
		}
		if age <= r.Every+lateAfter {
			continue
		}
		// Chỉ tính lúc siem-go chạy: bật máy buổi sáng thì mốc cũ tám giờ, và luật đang chạy bù.
		awake, err := lease.Uptime(ctx, db, age)
		if err != nil {
			return nil, err
		}
		if behind := awake - r.Every; behind > lateAfter {
			why := "" // loại lỗi, chữ trong danh sách đóng; rỗng khi luật chỉ chậm
			if s.LastError != "" {
				why = "; lỗi gần nhất: " + s.LastError
			}
			late = append(late, lease.Problem{Key: "rule-late:" + s.ID, Urgent: behind >= lateUrgent, Text: fmt.Sprintf(
				"luật %s mới xét tới %s, chậm %s; chuyện xảy ra từ đó chưa thành cảnh báo%s",
				s.ID, mark.UTC().Format(time.RFC3339), age.Truncate(time.Minute), why)})
		}
	}
	rows, err := db.Query(ctx, recentGaps)
	if err != nil {
		return nil, fmt.Errorf("read recent rule gaps: %w", err)
	}
	var (
		id, reasons string
		n           int
		from, to    time.Time
	)
	if _, err := pgx.ForEachRow(rows, []any{&id, &n, &from, &to, &reasons}, func() error {
		if _, ok := active[id]; !ok {
			return nil
		}
		gaps = append(gaps, lease.Problem{Key: "rule-gap:" + id, Text: fmt.Sprintf(
			"luật %s bỏ %d quãng trong khoảng %s tới %s (%s); xem siemctl rule status", id, n, from.UTC().Format(time.RFC3339), to.UTC().Format(time.RFC3339), reasons)})
		// Trần cắt mất hẳn một số thực thể, hay có thể đã cắt: chúng không có cảnh báo lẫn tín hiệu (ADR-0034).
		list := strings.Split(reasons, ", ")
		why := ""
		switch {
		case slices.Contains(list, reasonTooManyEntities) || slices.Contains(list, reasonTooManyEvents):
			why = fmt.Sprintf("khớp nhiều hơn một lượt chạy đọc được (quá %d thực thể, hay quá nhiều sự kiện trong một cửa sổ)", maxAlertsPerRun)
		case slices.Contains(list, contract.ReasonRateLimit):
			why = "khớp quá trần tín hiệu mỗi phút của matcher"
		}
		if why != "" {
			uncovered = append(uncovered, lease.Problem{Key: "rule-uncovered:" + id, Urgent: true, Text: fmt.Sprintf(
				"luật %s không phủ hết: %s, phần dư không có cảnh báo; thu hẹp bộ lọc của luật", id, why)})
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read recent rule gaps: %w", err)
	}
	var out []lease.Problem
	out = append(out, group("rule-disabled:", "đã bị ngắt và không tự chạy lại", disabled)...)
	out = append(out, group("rule-matcher:", "đang bị matcher ngắt", broken)...)
	out = append(out, group("rule-late:", "chạy trễ quá 5 phút so với chu kỳ", late)...)
	out = append(out, group("rule-uncovered:", "không phủ hết thực thể khớp", uncovered)...)
	return append(out, group("rule-gap:", "có quãng không xét trong 24 giờ qua", gaps)...), nil
}

// group trả nguyên problems khi còn ít; từ groupFrom thì trả một sự cố prefix+"many", gấp khi có cái nào gấp.
func group(prefix, what string, problems []lease.Problem) []lease.Problem {
	if len(problems) < groupFrom {
		return problems
	}
	one, names := lease.Problem{Key: prefix + "many"}, make([]string, 0, groupFrom)
	for _, p := range problems {
		one.Urgent = one.Urgent || p.Urgent
		if len(names) < cap(names) {
			names = append(names, strings.TrimPrefix(p.Key, prefix))
		}
	}
	one.Text = fmt.Sprintf("%d luật %s, trong đó có %s; nguyên nhân thường là kho", len(problems), what, strings.Join(names, ", "))
	return []lease.Problem{one}
}
