package detect

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Tệp này ghi sức khoẻ của luật tức thời (LLD 12 mục 3.6, 3.7, 3.9, ADR-0034). matcher ngắt một luật, bỏ bớt tín hiệu vì
// trần hay thấy Kafka đã xoá phần chưa đọc thì gửi một bản tin; ở đây bản tin thành dòng trong siem.rule_gaps và trạng
// thái trong siem.rule_state, chỗ mà trang sức khoẻ và việc rule-check đã đọc cho luật theo lịch. Ghi lại cùng một bản
// tin không đổi gì: khoá của khoảng hở giữ nguyên, to_time và dropped chỉ lớn lên, quãng giờ sự kiện chỉ rộng ra. Bản tin
// "bị cắt" còn đánh dấu "đếm thiếu" lên cảnh báo đã có (ADR-0055); cảnh báo ghi sau đó được record đánh dấu.

// ReportState là loại của một bản tin sức khoẻ.
type ReportState int

// Các loại, theo enum siem.alert.v1.RuleState.
const (
	RuleDisabled  ReportState = iota + 1 // luật đang bị ngắt; gửi lại mỗi phút, To là giờ hiện tại
	RuleResumed                          // luật được thử lại, hay bị thay, gỡ lúc đang ngắt
	RuleTruncated                        // bỏ tín hiệu vì trần của một phút log; Dropped cộng dồn
	RuleLost                             // Kafka xoá một đoạn events.norm trước khi matcher đọc
)

// Report là một bản tin sức khoẻ mà người gọi đã kiểm dạng: State và Reason khớp nhau, From và To là giờ hợp lệ.
type Report struct {
	RuleID   string
	Version  int32
	State    ReportState
	Reason   string    // contract.Reason*
	From, To time.Time // giờ kho nhận (received_at)
	Dropped  uint64    // chỉ của RuleTruncated
	// EventFrom, EventTo là giờ sự kiện sớm nhất và muộn nhất của những sự kiện đã bỏ (ADR-0055), kín hai đầu; chỉ của
	// RuleTruncated. Cả hai zero là không biết (bản matcher cũ): vẫn ghi khoảng hở, không đánh dấu cảnh báo nào.
	EventFrom, EventTo time.Time
}

// mergedReport là một bản tin sẽ ghi cùng số bản tin của lô mà nó đại diện (ít nhất 1), để Applied vẫn đếm theo bản tin.
// Số đó không nằm trong Report: Report là dữ liệu mà người gọi dựng và so sánh.
type mergedReport struct {
	Report
	count int
}

// mergeTruncated gộp những bản tin "bị cắt" cùng khoá khoảng hở (luật, lý do, mốc đầu) thành một, ở vị trí của bản đầu;
// bản tin khác giữ nguyên thứ tự. Kết quả ghi xuống giống như ghi lần lượt từng bản, vì khoảng hở chỉ lấy giá trị lớn và
// rộng nhất.
//
// Cần vì lúc ngập matcher gửi một bản cho mỗi lô 500 sự kiện, mà mỗi bản làm quãng rộng ra lại xét mọi cảnh báo của luật
// (khoảng 3 micro giây mỗi cảnh báo). jobs chậm thì lô đọc to ra, gộp được nhiều hơn, nên nó tự đuổi kịp. Không hãm ở
// matcher: nó chết sau khi commit offset thì bản tin chưa gửi mất luôn, cùng khoảng hở của nó.
func mergeTruncated(reports []Report) []mergedReport {
	type gap struct {
		rule, reason string
		from         int64
	}
	at := make(map[gap]int, len(reports))
	out := make([]mergedReport, 0, len(reports))
	for _, r := range reports {
		if r.State != RuleTruncated {
			out = append(out, mergedReport{r, 1})
			continue
		}
		key := gap{r.RuleID, r.Reason, r.From.UnixMicro()}
		i, seen := at[key]
		if !seen {
			at[key] = len(out)
			out = append(out, mergedReport{r, 1})
			continue
		}
		m := &out[i]
		m.count++
		m.Dropped = max(m.Dropped, r.Dropped)
		if r.To.After(m.To) {
			m.To = r.To
		}
		if r.EventFrom.IsZero() {
			continue
		}
		if m.EventFrom.IsZero() || r.EventFrom.Before(m.EventFrom) {
			m.EventFrom = r.EventFrom
		}
		if r.EventTo.After(m.EventTo) {
			m.EventTo = r.EventTo
		}
	}
	return out
}

// matcherError là loại lỗi mà matcher ghi vào rule_state.last_error.
func matcherError(kind string) bool { return slices.Contains(matcherErrors, kind) }

const (
	reportRule = `SELECT version, removed_at IS NOT NULL FROM siem.rules WHERE rule_id = $1`
	// least và greatest bỏ qua NULL nên bản tin không mang quãng giờ sự kiện không xoá quãng đã cất. Cột cuối báo quãng đó
	// vừa có hay vừa rộng ra: chỉ khi đó mới có cảnh báo cần đánh dấu thêm (old là dòng trước câu này, NULL khi chèn mới).
	insertMatcherGap = `INSERT INTO siem.rule_gaps AS g (rule_id, kind, from_time, to_time, reason, dropped, event_from, event_to)
VALUES ($1, 'ingest_range', $2, $3, $4, $5, $6, $7)
ON CONFLICT (rule_id, kind, from_time, reason) DO UPDATE SET to_time = greatest(g.to_time, excluded.to_time), dropped = greatest(g.dropped, excluded.dropped),
    event_from = least(g.event_from, excluded.event_from), event_to = greatest(g.event_to, excluded.event_to)
RETURNING new.event_from, new.event_to, old.event_from IS DISTINCT FROM new.event_from OR old.event_to IS DISTINCT FROM new.event_to`
	// last_run_at là nhịp của một lần ngắt đang còn: rule-check xoá last_error khi nhịp im, vì matcher giữ nó đã chết.
	markDisabled = `UPDATE siem.rule_state SET last_error = $2, error_since = coalesce(error_since, now()), last_run_at = now() WHERE rule_id = $1`
	// Chỉ xoá đúng lỗi của lần ngắt vừa hết: một lỗi khác ghi sau đó ở lại.
	markResumed = `UPDATE siem.rule_state SET last_error = NULL, error_since = NULL WHERE rule_id = $1 AND last_error = $2`
	markPartial = `UPDATE siem.rule_state SET partial_at = now() WHERE rule_id = $1`
	// Tín hiệu đã gửi vào alert mà bị xoá trước khi đọc: không biết của luật nào, nên mọi luật tức thời đang bật đều hở.
	insertLost = `INSERT INTO siem.rule_gaps AS g (rule_id, kind, from_time, to_time, reason)
SELECT rule_id, 'ingest_range', $1, $2, $3 FROM siem.rules WHERE realtime AND removed_at IS NULL AND mode IN ('record', 'alert')
ON CONFLICT (rule_id, kind, from_time, reason) DO UPDATE SET to_time = greatest(g.to_time, excluded.to_time)`
	markAllPartial = `UPDATE siem.rule_state SET partial_at = now() WHERE rule_id IN
    (SELECT rule_id FROM siem.rules WHERE realtime AND removed_at IS NULL AND mode IN ('record', 'alert'))`
)

// Report ghi một lô bản tin, mỗi bản trong một giao dịch. Trả nil chỉ khi mọi bản đã vào PostgreSQL hay bị bỏ có chủ ý
// (luật không có trong bảng, đã gỡ: đếm vào kết quả); người gọi chỉ được commit offset khi đó. Lỗi của một luật không
// chặn luật khác, lỗi hạ tầng thì dừng ngay, như Apply. Chặn tới khi xong hay ctx huỷ. Chỉ goroutine đọc alert gọi.
func (h *Realtime) Report(ctx context.Context, reports []Report) (Applied, error) {
	var out Applied
	if len(reports) == 0 {
		return out, nil
	}
	if _, err := h.ready(ctx); err != nil {
		return out, err
	}
	var errs []error
	for _, r := range mergeTruncated(reports) {
		if err := h.report(ctx, r.Report, r.count, &out); err != nil {
			errs = append(errs, fmt.Errorf("record health of rule %s: %w", r.RuleID, err))
			if ctx.Err() != nil || errclass.Of(err) == errclass.Transient {
				break
			}
		}
	}
	return out, errors.Join(errs...)
}

// report ghi một bản tin. Khoảng hở ghi bất kể phiên bản, vì đó là chuyện đã xảy ra; trạng thái ngắt chỉ đổi khi bản tin
// nói về phiên bản đang chạy, để bản tin cũ còn trong hàng không đánh dấu hỏng một luật đã được sửa. count là số bản tin
// mà r đại diện, chỉ dùng để đếm vào out.
//
// Khoá dòng rule_state trước khi cất khoảng hở, như CommitMatched khoá nó trước khi ghi cảnh báo. Hai bản jobs cầm hai
// partition của alert vì vậy không chen được vào nhau: bên ghi cảnh báo thấy khoảng hở đã cất, hoặc bên này thấy cảnh
// báo đã ghi. Chen được thì cả hai cùng không thấy bên kia và cảnh báo mất dấu "đếm thiếu" vĩnh viễn. Hôm nay câu
// createRealtimeState cũng phải chờ, vì CommitMatched đã UPDATE dòng này (đếm số khớp) trước khi ghi cảnh báo và ON
// CONFLICT đợi giao dịch đang sửa dòng. Đó là hành vi phụ: khoá tường minh để đổi thứ tự câu ở CommitMatched không âm
// thầm mở lại cuộc đua.
func (h *Realtime) report(ctx context.Context, r Report, count int, out *Applied) error {
	ctx, cancel := context.WithTimeout(ctx, commitTimeout)
	defer cancel()
	from, to := gapSpan(r.From, r.To)
	var dropped *int64
	if r.State == RuleTruncated {
		n := int64(min(r.Dropped, math.MaxInt64)) //nolint:gosec // G115: đã chặn ở MaxInt64
		dropped = &n
	}
	return pgx.BeginFunc(ctx, h.db, func(tx pgx.Tx) error {
		var current int32
		var removed bool
		switch err := tx.QueryRow(ctx, reportRule, r.RuleID).Scan(&current, &removed); {
		case errors.Is(err, pgx.ErrNoRows):
			out.Unknown += count
			return nil
		case err != nil:
			return fmt.Errorf("read rule: %w", err)
		case removed:
			out.Removed += count
			return nil
		}
		if _, err := tx.Exec(ctx, createRealtimeState, r.RuleID, current); err != nil {
			return fmt.Errorf("create rule state: %w", err)
		}
		if _, err := tx.Exec(ctx, lockState, r.RuleID); err != nil {
			return fmt.Errorf("lock rule state: %w", err)
		}
		var eventFrom, eventTo *time.Time
		if r.State == RuleTruncated && !r.EventFrom.IsZero() {
			eventFrom, eventTo = &r.EventFrom, &r.EventTo
		}
		var (
			storedFrom, storedTo *time.Time
			widened              bool
		)
		err := tx.QueryRow(ctx, insertMatcherGap, r.RuleID, from, to, r.Reason, dropped, eventFrom, eventTo).
			Scan(&storedFrom, &storedTo, &widened)
		if err != nil {
			return fmt.Errorf("record rule gap: %w", err)
		}
		if widened {
			marked, err := alert.NewStore(tx).MarkIncomplete(ctx, r.RuleID, *storedFrom, *storedTo)
			if err != nil {
				return err
			}
			if len(marked) > 0 {
				h.log.InfoContext(ctx, "alerts marked: their event count may be short, the rule hit its signal ceiling",
					logging.KeyRule, r.RuleID, logging.KeyCount, len(marked))
			}
		}
		mark, args := "", []any{r.RuleID}
		switch r.State {
		case RuleDisabled:
			mark, args = markDisabled, []any{r.RuleID, r.Reason}
		case RuleResumed:
			mark, args = markResumed, []any{r.RuleID, r.Reason}
		case RuleTruncated, RuleLost: // bỏ bớt hay mất: luật "chạy thiếu" trong 24 giờ
			mark = markPartial
		}
		if current != r.Version && (r.State == RuleDisabled || r.State == RuleResumed) {
			return nil
		}
		if _, err := tx.Exec(ctx, mark, args...); err != nil {
			return fmt.Errorf("mark rule health: %w", err)
		}
		return nil
	})
}

// Lost ghi khoảng hở "alert_lost" cho mọi luật tức thời đang bật: Kafka đã xoá bản ghi của alert trong [from, to] trước
// khi jobs đọc. Gọi lại với cùng khoảng không đổi gì. Chặn tới khi xong hay ctx huỷ.
func (h *Realtime) Lost(ctx context.Context, from, to time.Time) error {
	if _, err := h.ready(ctx); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, commitTimeout)
	defer cancel()
	from, to = gapSpan(from, to)
	err := pgx.BeginFunc(ctx, h.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, insertLost, from, to, contract.ReasonAlertLost); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, markAllPartial)
		return err
	})
	if err != nil {
		return fmt.Errorf("record lost alert records: %w", err)
	}
	return nil
}

// gapSpan đổi một khoảng của bản tin thành khoảng mà bảng nhận được: from < to sau khi PostgreSQL cắt tới micro giây, nếu
// không thì ràng buộc to_time > from_time làm bản tin hỏng mãi và giữ cả lô. from không đổi khi đã biết, vì nó là khoá;
// from zero (không biết đầu) thành một mili giây trước to.
func gapSpan(from, to time.Time) (time.Time, time.Time) {
	from, to = from.UTC().Truncate(time.Microsecond), to.UTC().Truncate(time.Microsecond)
	if from.IsZero() {
		from = to.Add(-time.Millisecond)
	}
	if to.Sub(from) < time.Millisecond {
		to = from.Add(time.Millisecond)
	}
	return from, to
}

// matcherErrors là cùng hai giá trị đó cho điều kiện ANY của SQL.
var matcherErrors = []string{contract.ReasonMatcherPanic, contract.ReasonMatcherCPU}
