package detect

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/contract"
)

// Sức khoẻ của một luật (LLD 09 mục 3.8, ADR-0034): jobs ghi vào siem.rule_state sau mỗi lần chạy, ai đọc luật thì thấy
// nó có đang canh được không. Tệp này chỉ đọc; phần ghi nằm ở state.go, cùng giao dịch với việc dời mốc hay trả quyền.

// HealthState là một câu trả lời cho "luật này đang ra sao".
type HealthState string

// Các trạng thái, theo thứ tự được xét: cái đầu tiên đúng thắng.
const (
	HealthDraft    HealthState = "draft"    // luật nháp, không chạy
	HealthPaused   HealthState = "paused"   // người vận hành tạm dừng
	HealthDisabled HealthState = "disabled" // bị ngắt sau ba lần quá nặng; không tự chạy lại
	HealthBroken   HealthState = "broken"   // lần chạy gần nhất hỏng, mốc đang đứng
	HealthNeverRan HealthState = "never_ran"
	HealthPartial  HealthState = "partial" // trong 24 giờ qua có lần chạy phải bỏ bớt
	HealthSilent   HealthState = "silent_30d"
	HealthOK       HealthState = "ok"
)

// NeedsAttention báo trạng thái này có gì để người vận hành xem không: luật đang canh tốt hay còn là nháp thì không.
// Trang sức khoẻ dùng nó để lọc luật cần kể, nên không phải so chữ với tên trạng thái.
func (s HealthState) NeedsAttention() bool { return s != HealthOK && s != HealthDraft }

// Các nhóm khoảng hở, theo điều người đọc phải làm.
const (
	causePaused = "paused" // luật tạm dừng hay về nháp
	causeBroken = "broken" // luật đang hỏng hay bị ngắt: phần từ mốc tới giờ chưa được xét
	causeLate   = "late"   // trễ quá mức được chạy bù, hay log tới quá cũ
	causeCut    = "cut"    // chạm một trần: có cái khớp bị bỏ
)

const (
	partialFor = 24 * time.Hour      // một lần chạy "một phần" còn được nhắc trong bao lâu
	silentFor  = 30 * 24 * time.Hour // không khớp lâu chừng này thì đáng ngờ
	gapsPer    = 20                  // số khoảng hở mới nhất kể cho mỗi luật
	gapsSince  = 30 * 24 * time.Hour // và không cũ hơn chừng này
)

// Health là sức khoẻ của một luật lúc được đọc.
type Health struct {
	State HealthState
	// Realtime là luật tức thời: matcher xét từng sự kiện, không có lần chạy, nên LastRun, LastOK và DisabledAt luôn zero
	// và không bao giờ là "chưa chạy lần nào".
	Realtime  bool
	LastRun   time.Time // zero: chưa chạy lần nào
	LastOK    time.Time // lần gần nhất chạy trọn vẹn
	LastMatch time.Time // lần gần nhất ra tín hiệu mới
	// Error là loại lỗi của lần chạy gần nhất, chữ trong danh sách đóng của scheduler.go; rỗng khi lần đó trọn vẹn. Không
	// bao giờ mang thông điệp, nên không mang nội dung log (T-17).
	Error      string
	ErrorSince time.Time // zero: lần chạy gần nhất không hỏng
	DisabledAt time.Time
	PartialAt  time.Time
	// Matches là số tín hiệu mới của phiên bản đang chạy, EmptyEntities là số trong đó không có giá trị thực thể nào.
	// Hai số đi cùng nhau: tỉ lệ không có cỡ mẫu thì "100%" của một tín hiệu trông như một sự cố.
	Matches, EmptyEntities int64
	Gaps                   []HealthGap // mới nhất trước
	// EmptyTables là những bảng tra mà một luật đang bật đọc nhưng chưa có dòng nào, xếp theo tên: luật không hỏng, nó chỉ
	// chưa có gì để so (danh sách tải chưa bật, bảng chưa nạp). Không phải một State, vì "không có ngoại lệ nào" cũng là
	// một bảng trống hợp lệ; người đọc quyết.
	EmptyTables []string
}

// HealthGap là một quãng luật đã không xét, hay đang không xét.
type HealthGap struct {
	Cause    string // paused, broken, late hay cut
	Reason   string // lý do ghi trong siem.rule_gaps; rỗng với "broken" vì quãng đó còn mở
	From, To time.Time
}

// healthState xét trạng thái theo thứ tự của LLD 09 mục 3.8. firstSaved là lúc bản đầu tiên của luật được lưu: luật vừa
// viết chưa khớp gì thì chưa đáng nói là im.
func healthState(mode Mode, h Health, firstSaved, now time.Time) HealthState {
	switch {
	case mode == ModeDraft:
		return HealthDraft
	case mode == ModePaused:
		return HealthPaused
	case !h.DisabledAt.IsZero():
		return HealthDisabled
	case !h.ErrorSince.IsZero():
		return HealthBroken
	case h.LastRun.IsZero() && !h.Realtime:
		return HealthNeverRan
	case !h.PartialAt.IsZero() && now.Sub(h.PartialAt) < partialFor:
		return HealthPartial
	case now.Sub(firstSaved) >= silentFor && now.Sub(h.LastMatch) >= silentFor:
		return HealthSilent
	}
	return HealthOK
}

// forRealtime bỏ khỏi h những gì chỉ bộ lập lịch mới nói: dòng trạng thái của một luật tức thời có thể còn mang lỗi hay
// lần ngắt của lúc nó chạy theo lịch, và giờ chạy cuối của nó là nhịp của một lần ngắt chứ không phải một lần chạy.
func (h *Health) forRealtime() {
	h.LastRun, h.LastOK, h.DisabledAt = time.Time{}, time.Time{}, time.Time{}
	// kindQuery là luật matcher không chạy được (bảng tra thiếu, câu không đọc được); jobs xoá nó khi luật chạy lại.
	if !matcherError(h.Error) && h.Error != kindQuery {
		h.Error, h.ErrorSince = "", time.Time{}
	}
}

// gapCause xếp một lý do khoảng hở vào nhóm. Lý do chưa biết tính là "bị cắt": thà nói thừa còn hơn giấu một chỗ mù.
func gapCause(reason string) string {
	switch reason {
	case reasonPaused:
		return causePaused
	case reasonCatchUp, reasonTooOld, contract.ReasonEventsLost, contract.ReasonAlertLost:
		return causeLate
	case contract.ReasonMatcherPanic, contract.ReasonMatcherCPU, reasonBroken:
		return causeBroken
	}
	return causeCut
}

// cuts cho biết gaps có chỗ nào do chạm trần không, tức lần chạy đó "một phần".
func cuts(gaps []Gap) bool {
	return slices.ContainsFunc(gaps, func(g Gap) bool { return gapCause(g.Reason) == causeCut })
}

const (
	// coalesce với last_ok_at: dòng của bản trước chưa có last_run_at, luật đã chạy thì không được thành "chưa từng".
	allHealth = `SELECT r.rule_id, r.mode, v.first_saved, coalesce(s.last_run_at, s.last_ok_at), s.last_ok_at, s.last_match_at,
    coalesce(s.last_error, ''), s.error_since, s.disabled_at, s.partial_at, coalesce(s.matches, 0), coalesce(s.empty_entities, 0),
    s.covered_until, now(), r.realtime
FROM siem.rules r
JOIN (SELECT rule_id, min(created_at) AS first_saved FROM siem.rule_versions GROUP BY rule_id) v USING (rule_id)
LEFT JOIN siem.rule_state s USING (rule_id)
WHERE r.removed_at IS NULL`
	healthGaps = `SELECT rule_id, reason, from_time, to_time FROM (
    SELECT rule_id, reason, from_time, to_time, created_at,
        row_number() OVER (PARTITION BY rule_id ORDER BY created_at DESC, from_time DESC) AS n
    FROM siem.rule_gaps WHERE created_at > now() - $2::interval) g
WHERE n <= $1 ORDER BY rule_id, n`
)

// CountRules trả hai số của bảng luật cho trang việc cần làm: idle là số luật không sinh cảnh báo (chỉ ghi nhận, nháp
// hay tạm dừng), vì phần lớn luật đi kèm cài ở chế độ chỉ ghi nhận; prefixed là số luật có mã mở đầu bằng prefix, người
// gọi truyền tiền tố của kho luật đi kèm để biết kho đã được dùng chưa. Một câu đọc, nên hai số cùng một thời điểm.
// Dùng starts_with chứ không dùng LIKE: trong LIKE thì "_" và "%" của prefix là ký tự đại diện. db đăng nhập bằng
// siem_api hay siem_app.
func CountRules(ctx context.Context, db DB, prefix string) (idle, prefixed int, err error) {
	const q = `SELECT count(*) FILTER (WHERE mode <> $1), count(*) FILTER (WHERE starts_with(rule_id, $2)) FROM siem.rules`
	if err := db.QueryRow(ctx, q, string(ModeAlert), prefix).Scan(&idle, &prefixed); err != nil {
		return 0, 0, fmt.Errorf("count the rules: %w", err)
	}
	return idle, prefixed, nil
}

// ReadHealth trả sức khoẻ của mọi luật trong bảng luật, theo mã. db đăng nhập bằng siem_api hay siem_app. Giờ dùng để
// xét là now() của PostgreSQL, cùng đồng hồ với lúc ghi. Đọc hai câu, không khoá gì: một luật đang chạy dở cho số của
// lần trước.
func ReadHealth(ctx context.Context, db DB) (map[string]Health, error) {
	rows, err := db.Query(ctx, allHealth)
	if err != nil {
		return nil, fmt.Errorf("read rule health: %w", err)
	}
	var (
		id                                                         string
		mode                                                       Mode
		h                                                          Health
		first, now                                                 time.Time
		lastRun, lastOK, lastMatch, since, disabled, partial, mark *time.Time
	)
	out := map[string]Health{}
	if _, err := pgx.ForEachRow(rows, []any{
		&id, &mode, &first, &lastRun, &lastOK, &lastMatch, &h.Error, &since, &disabled, &partial, &h.Matches, &h.EmptyEntities, &mark, &now, &h.Realtime,
	}, func() error {
		h.LastRun, h.LastOK, h.LastMatch = orZero(lastRun), orZero(lastOK), orZero(lastMatch)
		h.ErrorSince, h.DisabledAt, h.PartialAt = orZero(since), orZero(disabled), orZero(partial)
		if h.Realtime {
			h.forRealtime()
		}
		h.State = healthState(mode, h, first, now)
		h.Gaps = nil
		// Luật đang mù thì phần từ mốc tới giờ là một chỗ hở còn mở, chưa dòng nào trong rule_gaps. Luật tức thời thì có
		// rồi: matcher báo lại quãng bị ngắt mỗi phút, còn mốc của nó không nói gì về chỗ đã xét.
		if (h.State == HealthBroken || h.State == HealthDisabled) && !h.Realtime && mark != nil {
			h.Gaps = []HealthGap{{Cause: causeBroken, From: *mark, To: now}}
		}
		out[id] = h
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read rule health: %w", err)
	}

	rows, err = db.Query(ctx, healthGaps, gapsPer, gapsSince)
	if err != nil {
		return nil, fmt.Errorf("read rule gaps: %w", err)
	}
	var g HealthGap
	if _, err := pgx.ForEachRow(rows, []any{&id, &g.Reason, &g.From, &g.To}, func() error {
		// Khoảng hở của luật đã gỡ khỏi bảng thì không có chỗ để gắn.
		if h, ok := out[id]; ok {
			g.Cause = gapCause(g.Reason)
			h.Gaps = append(h.Gaps, g)
			out[id] = h
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read rule gaps: %w", err)
	}
	if err := markEmptyTables(ctx, db, out); err != nil {
		return nil, fmt.Errorf("read the lookup tables of the rules: %w", err)
	}
	return out, nil
}

const (
	// lookupRules đọc bản đang chạy của những luật đang bật mà chữ của nó có "lookup". Lọc ở đây để không phải biên dịch cả
	// kho luật mỗi lần mở trang: luật không có chữ đó thì không tra bảng nào.
	lookupRules = `SELECT r.rule_id, v.source FROM siem.rules r
JOIN siem.rule_versions v ON v.rule_id = r.rule_id AND v.version = r.version
WHERE r.removed_at IS NULL AND r.mode IN ('record', 'alert') AND v.source ILIKE '%lookup%'`
	// filledTables là những bảng có ít nhất một dòng ở bản đang chạy.
	filledTables = `SELECT l.name FROM siem.lookups l
JOIN siem.lookup_versions v ON v.name = l.name AND v.version = l.version WHERE v.rows > 0`
)

// markEmptyTables ghi Health.EmptyTables cho các luật đang bật trong out (LLD 12 mục 3.11.2), bước cuối của ReadHealth.
// Đọc bằng SQL thẳng chứ không qua gói lookup, vì detect không được import nó và chỉ cần tên bảng cùng số dòng. Bản
// không biên dịch được thì bỏ qua: trạng thái của nó đã nói nó hỏng. Lỗi là của PostgreSQL. Chặn tới khi đọc xong.
func markEmptyTables(ctx context.Context, db DB, out map[string]Health) error {
	rows, err := db.Query(ctx, lookupRules)
	if err != nil {
		return err
	}
	var id, source string
	reads := map[string][]string{}
	if _, err := pgx.ForEachRow(rows, []any{&id, &source}, func() error {
		if r, err := parse(id+".yaml", []byte(source), false); err == nil && r.Plan != nil {
			if names := r.Plan.TableNames(); len(names) > 0 {
				reads[id] = names
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if len(reads) == 0 {
		return nil // không luật nào tra bảng: không cần hỏi về bảng
	}
	rows, err = db.Query(ctx, filledTables)
	if err != nil {
		return err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for id, tables := range reads {
		h, ok := out[id]
		if !ok {
			continue // luật vừa được thêm giữa hai câu đọc
		}
		h.EmptyTables = slices.DeleteFunc(slices.Clone(tables), func(t string) bool { return slices.Contains(names, t) })
		out[id] = h
	}
	return nil
}

// orZero đổi cột giờ có thể NULL thành time.Time, zero khi NULL.
func orZero(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}
