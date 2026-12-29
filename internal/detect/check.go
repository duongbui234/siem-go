package detect

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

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

// recentGaps gom khoảng hở ghi trong 24 giờ qua theo luật. Sau đó sự cố tự đóng; khoảng hở vẫn còn trong `siemctl rule status`.
const recentGaps = `SELECT rule_id, count(*), min(from_time), max(to_time), string_agg(DISTINCT reason, ', ' ORDER BY reason)
FROM siem.rule_gaps WHERE created_at > now() - interval '24 hours' GROUP BY rule_id ORDER BY rule_id`

// CheckJob là việc nền canh các luật đang chạy trong bảng luật, mỗi phút một lần. db đăng nhập bằng siem_app.
func CheckJob(db DB, log *slog.Logger) lease.Job {
	loader := NewLoader(db) // chỉ việc này dùng, và lease không chạy chồng hai lượt của một việc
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
		problems, err := check(ctx, db, active)
		if err != nil {
			return lease.Outcome{}, err
		}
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
	var late, disabled, gaps, uncovered []lease.Problem
	for _, s := range status {
		r, ok := active[s.ID]
		if !ok {
			continue
		}
		// Luật tức thời không chạy theo lịch nên không trễ và không bị bộ lịch ngắt; mốc của nó là của lần còn chạy theo
		// lịch, nếu nó từng là luật như vậy.
		if r.Realtime && r.Broken == nil {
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
		if slices.Contains(list, reasonTooManyEntities) || slices.Contains(list, reasonTooManyEvents) {
			uncovered = append(uncovered, lease.Problem{Key: "rule-uncovered:" + id, Urgent: true, Text: fmt.Sprintf(
				"luật %s không phủ hết: khớp nhiều hơn một lượt chạy đọc được (quá %d thực thể, hay quá nhiều sự kiện trong một cửa sổ), phần dư không có cảnh báo; thu hẹp bộ lọc của luật", id, maxAlertsPerRun)})
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read recent rule gaps: %w", err)
	}
	var out []lease.Problem
	out = append(out, group("rule-disabled:", "đã bị ngắt và không tự chạy lại", disabled)...)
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
