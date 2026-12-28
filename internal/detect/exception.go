package detect

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/query"
)

// Ngoại lệ (ADR-0034, LLD 09 mục 3.5): một điều kiện trên cột mà luật trả ra, có lý do và hạn. Lần khớp qua được điều
// kiện vẫn thành tín hiệu, mang cờ "bị chặn", nhưng không thành cảnh báo. Ngoại lệ viết quá rộng nhờ vậy vẫn lộ ra.

// Các trần của ngoại lệ (LLD 09 mục 5).
const (
	maxExceptions    = 1000 // đang bật cùng lúc
	maxCondition     = 4 << 10
	minReason        = 3
	maxReason        = 500 // ký tự
	maxExceptionLife = 366 * 24 * time.Hour
	listExceptions   = 2000 // số dòng ListExceptions trả: mọi cái đang bật cùng những cái đã hết gần nhất
)

// Exception là một ngoại lệ đã lưu. RuleID rỗng là áp cho mọi luật.
type Exception struct {
	ID        uuid.UUID
	RuleID    string
	Condition string
	Reason    string
	Author    string
	CreatedAt time.Time
	ExpiresAt time.Time
	// DisabledAt, DisabledBy chỉ có khi bị tắt sớm.
	DisabledAt *time.Time
	DisabledBy string
	Hits       int64 // số tín hiệu đã chặn
	LastHitAt  *time.Time
}

// Active báo ngoại lệ còn chặn lúc now: chưa bị tắt và chưa hết hạn.
func (e Exception) Active(now time.Time) bool { return e.DisabledAt == nil && now.Before(e.ExpiresAt) }

// NewException là thứ người tạo đưa vào.
type NewException struct {
	RuleID    string // rỗng: mọi luật
	Condition string
	Reason    string
	ExpiresAt time.Time
}

// ErrNoException là không có ngoại lệ mang mã đó.
var ErrNoException = errors.New("no such exception")

// ErrTooManyExceptions là đã đủ số ngoại lệ đang bật.
var ErrTooManyExceptions = fmt.Errorf("there are already %d active exceptions: disable some first", maxExceptions)

// ExceptionError là một trường của ngoại lệ mới bị từ chối. Field là tên trường trong thân yêu cầu; Msg không chép giá
// trị người gõ.
type ExceptionError struct {
	Field, Msg string
}

// Error ghép tên trường và lý do.
func (e *ExceptionError) Error() string { return e.Field + ": " + e.Msg }

const (
	selectExceptions = `SELECT exception_id, coalesce(rule_id, ''), condition, reason, author, created_at, expires_at,
    disabled_at, coalesce(disabled_by, ''), hits, last_hit_at FROM siem.exceptions`
	insertException = `INSERT INTO siem.exceptions (exception_id, rule_id, condition, reason, author, expires_at)
VALUES ($1, nullif($2, ''), $3, $4, $5, $6)`
	countActive      = `SELECT count(*) FROM siem.exceptions WHERE disabled_at IS NULL AND expires_at > now()`
	disableException = `UPDATE siem.exceptions SET disabled_at = now(), disabled_by = $2 WHERE exception_id = $1 AND disabled_at IS NULL`
	exceptionExists  = `SELECT EXISTS (SELECT 1 FROM siem.exceptions WHERE exception_id = $1)`
	// Hạn xét bằng giờ PostgreSQL lúc lần chạy bắt đầu ($2), không bằng giờ của sự kiện. Cái tạo sớm nhất đứng trước.
	activeExceptions = selectExceptions + ` WHERE disabled_at IS NULL AND expires_at > $2 AND (rule_id IS NULL OR rule_id = $1)
ORDER BY created_at, exception_id`
)

// CreateException lưu một ngoại lệ mới của author trong giao dịch tx, và trả mã của nó. Điều kiện được biên dịch trên
// đúng cột mà luật trả ra, nên một điều kiện không bao giờ khớp bị từ chối ngay chứ không nằm im. Người gọi đã kiểm
// quyền và ghi kiểm toán trong cùng tx.
//
// Lỗi: *ExceptionError, ErrNoRule, ErrTooManyExceptions, hay lỗi của PostgreSQL. Có lỗi thì người gọi huỷ tx.
func CreateException(ctx context.Context, tx pgx.Tx, in NewException, author string) (uuid.UUID, error) {
	var now time.Time
	if err := tx.QueryRow(ctx, "SELECT now()").Scan(&now); err != nil {
		return uuid.Nil, fmt.Errorf("read the time: %w", err)
	}
	if n := utf8.RuneCountInString(in.Reason); n < minReason || n > maxReason || !utf8.ValidString(in.Reason) {
		return uuid.Nil, &ExceptionError{"reason", fmt.Sprintf("must be %d to %d characters", minReason, maxReason)}
	}
	if len(in.Condition) == 0 || len(in.Condition) > maxCondition {
		return uuid.Nil, &ExceptionError{"condition", fmt.Sprintf("must be 1 to %d bytes", maxCondition)}
	}
	if !in.ExpiresAt.After(now) || in.ExpiresAt.After(now.Add(maxExceptionLife)) {
		return uuid.Nil, &ExceptionError{"expires_at", "must be in the future, at most 366 days from now"}
	}
	var rule Rule // zero: ngoại lệ cho mọi luật
	if in.RuleID != "" {
		stored, err := Get(ctx, tx, in.RuleID)
		if err != nil {
			return uuid.Nil, err
		}
		if rule = compile(stored); rule.Broken != nil {
			return uuid.Nil, &ExceptionError{"rule_id", "the rule does not compile, fix it first"}
		}
	}
	if _, err := ruleFilter(rule, in.Condition); err != nil {
		return uuid.Nil, &ExceptionError{"condition", err.Error()}
	}
	id, err := uuid.NewV7()
	if err != nil {
		return uuid.Nil, fmt.Errorf("new exception id: %w", err)
	}
	if _, err := tx.Exec(ctx, insertException, id, in.RuleID, in.Condition, in.Reason, author, in.ExpiresAt); err != nil {
		return uuid.Nil, fmt.Errorf("create exception: %w", err)
	}
	// Đếm sau khi chèn, như trần số luật: lố một khi hai người tạo đúng lúc thì không hại gì.
	var n int
	if err := tx.QueryRow(ctx, countActive).Scan(&n); err != nil {
		return uuid.Nil, fmt.Errorf("count exceptions: %w", err)
	}
	if n > maxExceptions {
		return uuid.Nil, ErrTooManyExceptions
	}
	return id, nil
}

// DisableException tắt sớm ngoại lệ id trong giao dịch tx. Dòng được giữ lại với ai tắt và lúc nào. Trả false khi nó đã
// tắt từ trước, ErrNoException khi không có.
func DisableException(ctx context.Context, tx pgx.Tx, id uuid.UUID, by string) (bool, error) {
	tag, err := tx.Exec(ctx, disableException, id, by)
	if err != nil {
		return false, fmt.Errorf("disable exception: %w", err)
	}
	if tag.RowsAffected() == 1 {
		return true, nil
	}
	var known bool
	if err := tx.QueryRow(ctx, exceptionExists, id).Scan(&known); err != nil {
		return false, fmt.Errorf("read exception: %w", err)
	}
	if !known {
		return false, ErrNoException
	}
	return false, nil
}

// ListExceptions trả ngoại lệ đang bật trước, mới nhất trước, rồi tới những cái đã tắt hay hết hạn; tối đa 2.000 dòng.
func ListExceptions(ctx context.Context, db DB) ([]Exception, error) {
	return readExceptions(ctx, db, selectExceptions+
		` ORDER BY (disabled_at IS NULL AND expires_at > now()) DESC, created_at DESC, exception_id LIMIT $1`, listExceptions)
}

// readExceptions chạy một câu trả dòng của selectExceptions.
func readExceptions(ctx context.Context, db DB, sql string, args ...any) ([]Exception, error) {
	rows, err := db.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("read exceptions: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Exception, error) {
		var e Exception
		err := row.Scan(&e.ID, &e.RuleID, &e.Condition, &e.Reason, &e.Author, &e.CreatedAt, &e.ExpiresAt,
			&e.DisabledAt, &e.DisabledBy, &e.Hits, &e.LastHitAt)
		return e, err
	})
	if err != nil {
		return nil, fmt.Errorf("read exceptions: %w", err)
	}
	return out, nil
}

// compiledException là một ngoại lệ đang bật đã biên dịch cho một bản luật. anyRule là ngoại lệ cho mọi luật: nó chỉ
// xét trên thực thể của lần khớp, kể cả ở luật khớp từng sự kiện (blockedBy).
type compiledException struct {
	id      uuid.UUID
	anyRule bool
	filter  *query.RowFilter
}

// ruleFilter biên dịch condition của một ngoại lệ đặt cho luật r; r zero là ngoại lệ cho mọi luật. Lần khớp của luật có
// stats chỉ mang các trường sau "by" và số của count(), nên điều kiện nhắc cột khác (dc, avg, count thứ hai) bị từ chối:
// nhận thì ngoại lệ nằm đó, trông như đang chặn mà không chặn gì. Dùng chung cho lúc lưu, lúc chạy và lúc xem trước, để
// ba chỗ không nói khác nhau.
func ruleFilter(r Rule, condition string) (*query.RowFilter, error) {
	filter, err := query.CompileRowFilter(r.Plan, condition)
	if err != nil || r.Plan == nil || r.Plan.Stats == nil {
		return filter, err
	}
	countName, kept := r.Plan.CountName(), r.EntityNames()
	for _, name := range filter.Fields() {
		if name != countName && !slices.Contains(kept, name) {
			return nil, errors.New(`an exception of this rule can name only its "by" fields and its count() column`)
		}
	}
	return filter, nil
}

// compileExceptions biên dịch exceptions cho luật r, giữ thứ tự. Ngoại lệ của riêng luật được nhắc cột mà luật trả ra;
// ngoại lệ cho mọi luật nhắc trường sự kiện. stale là mã của những cái không còn biên dịch được với bản luật đang chạy
// (đổi "by" hay tên cột đếm): chúng không chặn gì, tức hỏng theo hướng kêu.
func compileExceptions(r Rule, exceptions []Exception) (filters []compiledException, stale []uuid.UUID) {
	for _, e := range exceptions {
		var of Rule // zero: ngoại lệ cho mọi luật
		if e.RuleID != "" {
			of = r
		}
		f, err := ruleFilter(of, e.Condition)
		if err != nil {
			stale = append(stale, e.ID)
			continue
		}
		filters = append(filters, compiledException{id: e.ID, anyRule: e.RuleID == "", filter: f})
	}
	return filters, stale
}

// Usable báo ngoại lệ e còn biên dịch được với bản luật r, tức còn chặn được gì đó (LLD 09 mục 3.5). r của ngoại lệ cho
// mọi luật là luật nào cũng được: điều kiện của nó chỉ nhắc trường sự kiện.
func Usable(r Rule, e Exception) bool {
	_, stale := compileExceptions(r, []Exception{e})
	return len(stale) == 0
}

// Blocked chạy condition, một ngoại lệ định đặt cho luật r, trên các cảnh báo alerts và trả những cái nó sẽ chặn, giữ
// thứ tự. Dùng cho bảng xem trước khi tạo (LLD 09 mục 3.10): cùng cách tìm cột với suppress, nên trang không nói một
// đằng mà jobs làm một nẻo.
//
// unseen khác rỗng là điều kiện nhắc trường mà thực thể của luật không có (luật khớp từng sự kiện được nhắc mọi trường),
// nên cảnh báo không trả lời được và blocked rỗng. Số đếm xét ở đây là số trên cảnh báo, còn lúc chạy là số của từng cửa
// sổ. Lỗi là *ExceptionError: luật không biên dịch được, hay điều kiện sai.
func Blocked(r Rule, condition string, alerts []alert.Alert) (blocked []alert.Alert, unseen []string, err error) {
	if r.Broken != nil {
		return nil, nil, &ExceptionError{"rule_id", "the rule does not compile, fix it first"}
	}
	filter, err := ruleFilter(r, condition)
	if err != nil {
		return nil, nil, &ExceptionError{"condition", err.Error()}
	}
	countName, kept := r.Plan.CountName(), r.EntityNames()
	for _, name := range filter.Fields() {
		if name != countName && !slices.Contains(kept, name) {
			unseen = append(unseen, name)
		}
	}
	if len(unseen) > 0 {
		return nil, unseen, nil
	}
	for _, a := range alerts {
		if filter.Match(columns(countName, a.Entity, a.EventCount)) {
			blocked = append(blocked, a)
		}
	}
	return blocked, nil, nil
}

// columns đọc một lần khớp như một dòng kết quả: các trường thực thể cùng cột đếm mang tên countName (rỗng: luật không
// đếm). Cột không có thì trả false.
func columns(countName string, entity []ids.EntityField, count int64) func(name string) (string, bool) {
	return func(name string) (string, bool) {
		if countName != "" && name == countName {
			return strconv.FormatInt(count, 10), true
		}
		i := slices.IndexFunc(entity, func(field ids.EntityField) bool { return field.Name == name })
		if i < 0 {
			return "", false
		}
		return entity[i].Value, true
	}
}

// suppress đánh dấu trên firings của luật có stats những lần khớp bị chặn: Firing.Exception là mã của cái đầu tiên khớp
// trong filters, mà người gọi đã xếp theo lúc tạo. Điều kiện xét trên cột mà câu trả ra: trường sau "by" và cột đếm. Luật
// khớp từng sự kiện xét trên từng sự kiện, lúc đọc kho (blockedBy).
func suppress(r Rule, filters []compiledException, firings []alert.Firing) {
	if len(filters) == 0 {
		return
	}
	countName := r.Plan.CountName()
	for i := range firings {
		f := &firings[i]
		column := columns(countName, f.Entity, f.EventCount)
		if j := slices.IndexFunc(filters, func(c compiledException) bool { return c.filter.Match(column) }); j >= 0 {
			f.Exception = filters[j].id
		}
	}
}
