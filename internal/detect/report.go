package detect

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
)

// Tệp này ghi sức khoẻ của luật tức thời (LLD 12 mục 3.6, 3.7, 3.9, ADR-0034). matcher ngắt một luật, bỏ bớt tín hiệu vì
// trần hay thấy Kafka đã xoá phần chưa đọc thì gửi một bản tin; ở đây bản tin thành dòng trong siem.rule_gaps và trạng
// thái trong siem.rule_state, chỗ mà trang sức khoẻ và việc rule-check đã đọc cho luật theo lịch. Ghi lại cùng một bản
// tin không đổi gì: khoá của khoảng hở giữ nguyên, to_time và dropped chỉ lớn lên.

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
}

// matcherError là loại lỗi mà matcher ghi vào rule_state.last_error.
func matcherError(kind string) bool { return slices.Contains(matcherErrors, kind) }

const (
	reportRule       = `SELECT version, removed_at IS NOT NULL FROM siem.rules WHERE rule_id = $1`
	insertMatcherGap = `INSERT INTO siem.rule_gaps AS g (rule_id, kind, from_time, to_time, reason, dropped) VALUES ($1, 'ingest_range', $2, $3, $4, $5)
ON CONFLICT (rule_id, kind, from_time, reason) DO UPDATE SET to_time = greatest(g.to_time, excluded.to_time), dropped = greatest(g.dropped, excluded.dropped)`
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
	for _, r := range reports {
		if err := h.report(ctx, r, &out); err != nil {
			errs = append(errs, fmt.Errorf("record health of rule %s: %w", r.RuleID, err))
			if ctx.Err() != nil || errclass.Of(err) == errclass.Transient {
				break
			}
		}
	}
	return out, errors.Join(errs...)
}

// report ghi một bản tin. Khoảng hở ghi bất kể phiên bản, vì đó là chuyện đã xảy ra; trạng thái ngắt chỉ đổi khi bản tin
// nói về phiên bản đang chạy, để bản tin cũ còn trong hàng không đánh dấu hỏng một luật đã được sửa.
func (h *Realtime) report(ctx context.Context, r Report, out *Applied) error {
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
			out.Unknown++
			return nil
		case err != nil:
			return fmt.Errorf("read rule: %w", err)
		case removed:
			out.Removed++
			return nil
		}
		if _, err := tx.Exec(ctx, createRealtimeState, r.RuleID, current); err != nil {
			return fmt.Errorf("create rule state: %w", err)
		}
		if _, err := tx.Exec(ctx, insertMatcherGap, r.RuleID, from, to, r.Reason, dropped); err != nil {
			return fmt.Errorf("record rule gap: %w", err)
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
