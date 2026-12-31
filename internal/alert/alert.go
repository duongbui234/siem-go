// Package alert là nơi duy nhất ghi và đọc bảng siem.alerts của PostgreSQL (LLD 04 mục 3.4). Bộ
// chạy luật ghi cảnh báo qua Record, API đọc qua List. Cả database là của một bản cài (ADR-0036)
// nên không câu lệnh nào lọc theo tổ chức.
package alert

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/ids"
)

// maxValueLen là số byte tối đa của một giá trị thực thể được lưu (LLD 04 mục 5). Giá trị dài hơn
// thì cắt: nó do người gửi log đặt, không trần thì một dòng log làm một cảnh báo nặng nhiều MiB.
const maxValueLen = 1024

// Severity là mức độ cảnh báo, cùng số với cột severity.
type Severity int16

// Các mức độ, thấp tới cao; 0 là chưa đặt.
const (
	SeverityInfo Severity = iota + 1
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

// String trả tên của mức độ như JSON của API và tệp luật viết; số ngoài bảng ra "unknown".
func (s Severity) String() string {
	switch s {
	case SeverityInfo:
		return "info"
	case SeverityLow:
		return "low"
	case SeverityMedium:
		return "medium"
	case SeverityHigh:
		return "high"
	case SeverityCritical:
		return "critical"
	default:
		return "unknown"
	}
}

// Status là trạng thái xử lý của một cảnh báo, cùng chữ với cột status.
type Status string

// Ba trạng thái: new → acknowledged → closed, hay new → closed.
const (
	StatusNew          Status = "new"
	StatusAcknowledged Status = "acknowledged"
	StatusClosed       Status = "closed"
)

// Valid báo s là một trong ba trạng thái.
func (s Status) Valid() bool {
	return s == StatusNew || s == StatusAcknowledged || s == StatusClosed
}

// Verdict là kết luận khi đóng cảnh báo, cùng chữ với cột verdict.
type Verdict string

// Ba kết luận. Benign: đúng là việc đã xảy ra nhưng vô hại.
const (
	TruePositive  Verdict = "true_positive"
	FalsePositive Verdict = "false_positive"
	Benign        Verdict = "benign"
)

// Valid báo v là một trong ba kết luận.
func (v Verdict) Valid() bool {
	return v == TruePositive || v == FalsePositive || v == Benign
}

// ErrNotFound là lỗi khi không có cảnh báo mang mã đó.
var ErrNotFound = errors.New("alert not found")

// ErrClosed là lỗi khi một thao tác trái với việc cảnh báo đã đóng: đóng nó với kết luận hay ghi
// chú khác, hay nhận nó. Đóng rồi không mở lại.
var ErrClosed = errors.New("alert is already closed")

// ErrNewSources là lỗi khi đóng một cảnh báo đã có thêm nguồn mà người đóng chưa thấy (ADR-0047). Họ phải đọc lại rồi
// đóng: kết luận chỉ được làm im những nguồn người kết luận đã xem.
var ErrNewSources = errors.New("alert gained sources since it was read")

// RunKind nói cảnh báo đến từ đường nào, cùng chữ với cột run_kind.
type RunKind string

// Hai đường. RunBackmatch là "phát hiện muộn" (ADR-0062): dò lùi tìm thấy trên log đã lưu sau khi danh sách xấu có mục
// mới. Cảnh báo như vậy không nhập vào cảnh báo nào và không cảnh báo nào nhập vào nó.
const (
	RunLive      RunKind = "live"
	RunBackmatch RunKind = "backmatch"
)

// Firing là kết quả của một cửa sổ cho một thực thể: đầu vào của Record. Mọi giá trị là giá trị
// gốc; Record tự làm sạch bản lưu.
type Firing struct {
	RuleID      string
	RuleVersion int32
	RuleName    string
	Severity    Severity
	RuleQuery   string
	// RuleAuthor, RuleReference là khoá author và reference của tệp luật, rỗng khi luật không khai. Chỉ được ghi lúc tạo
	// cảnh báo (ADR-0058): luật đổi về sau không đổi ghi công của cảnh báo đã có.
	RuleAuthor, RuleReference string
	// Entity là một hay hai trường thực thể theo thứ tự luật khai.
	Entity      []ids.EntityField
	WindowStart time.Time
	WindowEnd   time.Time
	// EventCount, FirstEventTime, LastEventTime, SourceIDs là của cả cửa sổ lúc tính, không phải
	// của riêng phần mới.
	EventCount     int64
	FirstEventTime time.Time
	LastEventTime  time.Time
	SourceIDs      []string
	// Exception là ngoại lệ chặn lần khớp này; uuid.Nil là không bị chặn. Bị chặn thì vẫn thành tín hiệu nhưng không
	// được đưa tới Record.
	Exception uuid.UUID
	// Cooldown là thời gian nguội của luật lúc này; 0 là tắt. Nó chốt quiet_until của cảnh báo mà lần khớp này tạo.
	Cooldown time.Duration
	// Recount là số đếm lại của cảnh báo sẽ nhận lần khớp này, khi nó phủ hơn một cửa sổ; nil là không đếm lại.
	Recount *Recount
	// Fresh: tín hiệu của lần khớp này vừa được ghi lần đầu. Chỉ cửa sổ khác mang tín hiệu mới mới làm merged_windows
	// tăng, nên tính lại không đếm thêm.
	Fresh bool
	// Additive: EventCount là số sự kiện của riêng phần mới, được cộng vào cảnh báo thay vì so với số đang có. Đường của
	// luật tức thời dùng nó, vì lúc cảnh báo được ghi kho có thể chưa nhận sự kiện nên không đếm lại được (LLD 12 mục
	// 3.7). Người gọi phải chắc mỗi sự kiện chỉ được đưa vào một lần, trong cùng giao dịch ghi dấu đã xử lý của nó:
	// Record không tự biết, và đưa lại là đếm hai lần. Fresh không có nghĩa khi Additive.
	Additive bool
	// RunKind rỗng nghĩa là RunLive. Với RunBackmatch, Record không tìm cảnh báo để nhập vào: đích luôn là đúng mã của
	// (luật, thực thể, WindowStart). Chỉ ghi lúc tạo cảnh báo.
	RunKind RunKind
}

// Recount là số đếm trên cả quãng của một cảnh báo, đo ở kho sự kiện trước khi vào giao dịch ghi.
type Recount struct {
	AlertID string // cảnh báo lúc đo; Record bỏ số này nếu lần khớp rốt cuộc vào cảnh báo khác
	Events  int64  // số event_id khác nhau
	Sources []string
	// Closed: cảnh báo đã đóng lúc đo nên chỉ đếm trên nguồn của nó (Span.Only). Nó bị đóng hay không còn đúng thế lúc
	// ghi thì Record bỏ số này.
	Closed bool
}

// Outcome là kết quả của một lần Record.
type Outcome int

const (
	// Created là cảnh báo mới.
	Created Outcome = iota + 1
	// Updated là cảnh báo đã có nhận số đếm lớn hơn hay nguồn mới.
	Updated
	// Unchanged là không có gì mới: cùng cửa sổ chạy lại.
	Unchanged
	// Returned là cảnh báo đã nhận vừa thêm nguồn nên quay về "mới" (ADR-0047 quy tắc 2); người gọi báo tin về nó.
	Returned
)

// Alert là một dòng siem.alerts.
type Alert struct {
	ID          string // hex 64 ký tự (ids.AlertID)
	RuleID      string
	RuleVersion int32
	RuleName    string
	Severity    Severity
	RuleQuery   string
	// RuleAuthor, RuleReference là tác giả và liên kết của luật lúc cảnh báo được tạo (ADR-0058, DRL 1.1); rỗng ở luật
	// không khai và ở cảnh báo có từ trước.
	RuleAuthor, RuleReference string
	// Entity là giá trị đã làm sạch và có thể đã cắt; khi đó EntityTruncated bật.
	Entity          []ids.EntityField
	EntityTruncated bool
	WindowStart     time.Time
	WindowEnd       time.Time
	EventCount      int64
	FirstEventTime  time.Time
	LastEventTime   time.Time
	SourceIDs       []string
	Status          Status
	Verdict         Verdict // rỗng khi chưa đóng
	Note            string
	AcknowledgedAt  time.Time // zero khi chưa nhận, hay đã bị đưa về "mới"
	ClosedAt        time.Time // zero khi chưa đóng
	// AcknowledgedBy là người nhận gần nhất, còn lại cả khi cảnh báo quay về "mới"; rỗng khi chưa ai nhận.
	AcknowledgedBy string
	// ReturnedSources là các nguồn làm cảnh báo đã nhận quay về "mới" lần gần nhất; rỗng khi chưa từng (ADR-0047).
	ReturnedSources []string
	// MergedWindows là số cửa sổ khác, ngoài cửa sổ tạo cảnh báo, đã khớp và nhập vào nó.
	MergedWindows int
	// Recount khác 0 là log tới muộn làm cửa sổ của cảnh báo tính lại ra từng ấy sự kiện và không còn khớp (luật "ít
	// hơn N"). Cảnh báo giữ nguyên, số này chỉ ghi thêm.
	Recount int64
	// CountIncomplete: luật chạm trần tín hiệu trong quãng mà cảnh báo phủ, nên EventCount có thể thiếu (ADR-0055). Chỉ
	// bật, không tắt.
	CountIncomplete bool
	CreatedAt       time.Time
	UpdatedAt       time.Time
	// RunKind là đường đã tạo cảnh báo; không đổi sau đó.
	RunKind RunKind
}

// DB là phần của pgx mà Store cần; *pgxpool.Pool và pgx.Tx đều thoả. Nhận giao dịch để bộ chạy
// luật ghi cảnh báo cùng giao dịch với mốc của luật.
type DB interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Store đọc ghi cảnh báo. Dùng đồng thời được khi DB dùng đồng thời được (pool thì được, giao dịch
// thì không).
type Store struct{ db DB }

// NewStore tạo Store trên db đã mở bằng role siem_app. Người gọi đóng db.
func NewStore(db DB) *Store { return &Store{db: db} }

// Số đếm chỉ tăng và khoảng thời gian chỉ rộng ra, nên lần chạy cũ hơn hay chạy bù không kéo cảnh
// báo lùi lại (INV-05). $19 là đường cộng dồn (Firing.Additive): số đưa vào là của phần mới nên được cộng, và lần ghi
// nào cũng có điều mới. INV-05 ở đường đó do người gọi giữ. WHERE bỏ qua lần ghi không có gì mới để updated_at không đổi vô cớ; dòng
// bị bỏ qua thì câu không trả dòng nào. RETURNING old.* (PostgreSQL 18) phân biệt chèn mới với
// cập nhật mà không cần câu đọc trước. Gộp một cửa sổ khác cũng đi qua đây, với mã của cảnh báo
// đích: cửa sổ, hash và quiet_until của nó chỉ được đặt lúc chèn.
//
// Cảnh báo "đã nhận" mà danh sách nguồn thật sự dài ra thì quay về "mới" trong chính câu này (ADR-0047 quy tắc 2): người
// nhận có thể không còn thấy nó, nên nó phải lại nằm trong hàng chờ của người khác. Vế bên phải của SET đọc dòng cũ, nên
// bốn cột cùng xét một điều kiện; chạy lại cửa sổ đó thì nguồn đã nằm trong danh sách và không gì đổi (INV-05).
const upsert = `
INSERT INTO siem.alerts AS a (alert_id, rule_id, rule_version, rule_name, severity, rule_query,
    entity_fields, entity_values, entity_truncated, window_start, window_end,
    event_count, first_event_time, last_event_time, source_ids, entity_hash, quiet_until, rule_author, rule_reference,
    run_kind)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $20, $21, $22)
ON CONFLICT (alert_id) DO UPDATE SET
    event_count      = CASE WHEN $19::boolean THEN a.event_count + excluded.event_count
                            ELSE greatest(a.event_count, excluded.event_count) END,
    first_event_time = least(a.first_event_time, excluded.first_event_time),
    last_event_time  = greatest(a.last_event_time, excluded.last_event_time),
    source_ids       = (SELECT array_agg(DISTINCT s ORDER BY s) FROM unnest(a.source_ids || excluded.source_ids) AS s),
    merged_windows   = a.merged_windows + $18,
    status           = CASE WHEN a.status = 'acknowledged' AND NOT excluded.source_ids <@ a.source_ids
                            THEN 'new' ELSE a.status END,
    acknowledged_at  = CASE WHEN a.status = 'acknowledged' AND NOT excluded.source_ids <@ a.source_ids
                            THEN NULL ELSE a.acknowledged_at END,
    returned_at      = CASE WHEN a.status = 'acknowledged' AND NOT excluded.source_ids <@ a.source_ids
                            THEN now() ELSE a.returned_at END,
    returned_sources = CASE WHEN a.status = 'acknowledged' AND NOT excluded.source_ids <@ a.source_ids
                            THEN ARRAY(SELECT s FROM unnest(excluded.source_ids) AS s WHERE s <> ALL (a.source_ids) ORDER BY s)
                            ELSE a.returned_sources END,
    updated_at       = now()
WHERE $19::boolean OR excluded.event_count > a.event_count OR NOT excluded.source_ids <@ a.source_ids
    OR excluded.first_event_time < a.first_event_time OR excluded.last_event_time > a.last_event_time OR $18 > 0
RETURNING old.alert_id IS NULL AS created, coalesce(old.status = 'acknowledged' AND new.status = 'new', false) AS returned`

// Cảnh báo của một luật mà vài lần khớp có thể nhập vào: cái mang đúng mã của một cửa sổ, hay cùng thực thể và còn
// trong quãng thời gian của chúng. Dòng tạo trước khi có entity_hash không có quiet_until, nên chỉ cửa sổ giao nhau.
// Cảnh báo phát hiện muộn không lọt vào theo thực thể: cửa sổ của nó phủ hàng chục ngày mới tạo, nhập vào đó thì một
// cuộc tấn công đang diễn ra bị giấu sau một chữ "muộn" (ADR-0062).
const candidates = `
SELECT alert_id, coalesce(entity_hash, ''), entity_fields, entity_values, window_start, window_end,
    coalesce(quiet_until, window_end), first_event_time, last_event_time, closed_at, coalesce(verdict, ''),
    coalesce(closed_sources, source_ids), source_ids
FROM siem.alerts
WHERE rule_id = $1 AND (alert_id = ANY ($2)
    OR (run_kind = 'live' AND (entity_hash = ANY ($3) OR entity_hash IS NULL)
        AND window_start < $4 AND coalesce(quiet_until, window_end) > $5))
ORDER BY window_start, alert_id`

// Candidates đọc những cảnh báo mà firings, cùng một luật, có thể nhập vào; xếp theo (đầu cửa sổ, mã). lock khoá các
// dòng đó tới hết giao dịch, để api không đóng một cái giữa lúc quyết và lúc ghi.
func (s *Store) Candidates(ctx context.Context, install uuid.UUID, firings []Firing, lock bool) ([]Candidate, error) {
	if len(firings) == 0 {
		return nil, nil
	}
	own := make([]string, len(firings))
	hashes := make([][]byte, len(firings))
	first, last := firings[0].WindowStart, time.Time{}
	for i, f := range firings {
		own[i] = ids.NewAlertID(install, f.RuleID, f.Entity, f.WindowStart).String()
		hash := ids.EntityHash(f.Entity)
		hashes[i] = hash[:]
		if f.WindowStart.Before(first) {
			first = f.WindowStart
		}
		if until := f.WindowEnd.Add(f.cooldown()); until.After(last) {
			last = until
		}
	}
	query := candidates
	if lock {
		query += " FOR UPDATE"
	}
	rows, err := s.db.Query(ctx, query, firings[0].RuleID, own, hashes, last, first)
	if err != nil {
		return nil, fmt.Errorf("read alerts to merge into: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Candidate, error) {
		var (
			c      Candidate
			hash   []byte
			closed *time.Time
		)
		err := row.Scan(&c.ID, &hash, &c.Fields, &c.Values, &c.WindowStart, &c.WindowEnd, &c.QuietUntil, &c.FirstEventTime,
			&c.LastEventTime, &closed, &c.Verdict, &c.ClosedSources, &c.Sources)
		copy(c.Hash[:], hash)
		if closed != nil {
			c.ClosedAt = *closed
		}
		return c, err
	})
	if err != nil {
		return nil, fmt.Errorf("read alerts to merge into: %w", err)
	}
	return out, nil
}

// Record ghi kết quả f của một cửa sổ: tạo cảnh báo, hay nhập vào cảnh báo mà Decide chọn (thời gian nguội). Lần khớp
// phát hiện muộn (RunBackmatch) bỏ qua phép chọn đó. Trả mã của cảnh báo đã nhận lần khớp. Gọi lại với cùng đối số, kể
// cả sau lỗi hay sau khi sập, cho cùng kết quả cuối, nên người gọi được thử lại thoải mái; lần khớp Additive là ngoại lệ,
// xem trường đó.
//
// Người gọi phải xếp hàng các lần ghi của cùng một luật và đưa các cửa sổ theo thứ tự SortByWindow; jobs làm việc đó
// bằng khoá trên dòng rule_state trong một giao dịch. Ngoài giao dịch, hai cửa sổ ghi cùng lúc có thể ra hai cảnh báo.
//
// Mã tính trên giá trị thực thể gốc: hai giá trị chỉ khác ở phần bị làm sạch hay cắt đi vẫn là hai
// cảnh báo. Giá trị sai ràng buộc của bảng (không nguồn nào, số đếm 0…) là lỗi của người gọi và
// PostgreSQL từ chối.
func (s *Store) Record(ctx context.Context, install uuid.UUID, f Firing) (ids.AlertID, Outcome, error) {
	id := ids.NewAlertID(install, f.RuleID, f.Entity, f.WindowStart)
	var open []Candidate
	if f.RunKind != RunBackmatch {
		var err error
		if open, err = s.Candidates(ctx, install, []Firing{f}, true); err != nil {
			return id, 0, err
		}
	}
	target, merged, closed := id.String(), 0, false
	if i := Decide(f, target, open); i >= 0 {
		target, closed = open[i].ID, !open[i].ClosedAt.IsZero()
		// merged_windows đếm khoảng khác được nhập lần đầu. Đường theo lịch biết "lần đầu" nhờ tín hiệu mới. Đường cộng
		// dồn nhận nhiều lần cho cùng một khoảng, và cảnh báo chỉ nhớ sự kiện cuối: khoảng bắt đầu sau nó thì chắc là
		// mới. Sự kiện tới muộn rơi vào khoảng cũ hơn không được đếm, tức đếm thiếu chứ không đếm thừa (TD-88).
		first := f.Fresh
		if f.Additive {
			first = f.WindowStart.After(open[i].LastEventTime)
		}
		if first && !open[i].WindowStart.Equal(f.WindowStart) {
			merged = 1
		}
		if _, err := hex.Decode(id[:], []byte(target)); err != nil {
			return id, 0, fmt.Errorf("decode alert id: %w", err)
		}
	}
	count, sources := f.EventCount, f.SourceIDs
	if r := f.Recount; r != nil && r.AlertID == target && r.Closed == closed {
		count, sources = max(count, r.Events), slices.Concat(sources, r.Sources)
	}
	fields, values, truncated := storedEntity(f.Entity)
	hash := ids.EntityHash(f.Entity)

	var created, returned bool
	err := s.db.QueryRow(ctx, upsert,
		target, f.RuleID, f.RuleVersion, f.RuleName, f.Severity, f.RuleQuery,
		fields, values, truncated, f.WindowStart, f.WindowEnd,
		count, f.FirstEventTime, f.LastEventTime, slices.Compact(slices.Sorted(slices.Values(sources))),
		hash[:], f.WindowEnd.Add(f.cooldown()), merged, f.Additive, f.RuleAuthor, f.RuleReference,
		cmp.Or(f.RunKind, RunLive),
	).Scan(&created, &returned)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return id, Unchanged, nil
	case err != nil:
		return id, 0, fmt.Errorf("upsert alert: %w", err)
	case created:
		return id, Created, nil
	case returned:
		return id, Returned, nil
	default:
		return id, Updated, nil
	}
}

// storedEntity đổi thực thể thành hai mảng mà bảng giữ: tên, và giá trị đã qua storable.
func storedEntity(entity []ids.EntityField) (fields, values []string, truncated bool) {
	fields = make([]string, len(entity))
	values = make([]string, len(entity))
	for i, e := range entity {
		v, cut := storable(e.Value)
		fields[i], values[i] = e.Name, v
		truncated = truncated || cut
	}
	return fields, values, truncated
}

// ByEntity trả mã cảnh báo cũ nhất của luật ruleID cho đúng thực thể entity, hay ErrNotFound. Dành cho người gọi đã
// biết thực thể mà không biết cửa sổ nào sẽ tạo cảnh báo: với cửa sổ gối nhau, mã không tính trước được.
func (s *Store) ByEntity(ctx context.Context, ruleID string, entity []ids.EntityField) (string, error) {
	hash := ids.EntityHash(entity)
	var id string
	err := s.db.QueryRow(ctx, `SELECT alert_id FROM siem.alerts WHERE rule_id = $1 AND entity_hash = $2
ORDER BY window_start, alert_id LIMIT 1`, ruleID, hash[:]).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("find the alert of an entity: %w", err)
	}
	return id, nil
}

// MayBeCut báo v, một giá trị thực thể đọc từ cảnh báo có EntityTruncated, có thể đã bị storable cắt đuôi: cắt ở
// ranh giới ký tự nên giá trị bị cắt dài từ maxValueLen-3 tới maxValueLen byte. Người dựng câu tìm khi đó chỉ so phần
// đầu; đoán nhầm một giá trị dài đúng cỡ đó chỉ làm câu rộng ra không đáng kể.
func MayBeCut(v string) bool { return len(v) > maxValueLen-utf8.UTFMax }

// storable đổi một giá trị thực thể thành thứ cột text của PostgreSQL nhận được: byte UTF-8 hỏng
// và NUL thành U+FFFD (T-26), rồi cắt ở maxValueLen byte đúng ranh giới ký tự. truncated báo đã
// cắt. Không làm thế thì kẻ tấn công đặt một NUL vào tên đăng nhập là cảnh báo về chính họ không
// lưu được.
func storable(v string) (stored string, truncated bool) {
	v = strings.ReplaceAll(strings.ToValidUTF8(v, "\uFFFD"), "\x00", "\uFFFD")
	if len(v) <= maxValueLen {
		return v, false
	}
	cut := maxValueLen
	for !utf8.RuneStart(v[cut]) {
		cut--
	}
	return v[:cut], true
}

// Position là vị trí của một cảnh báo trong danh sách mới tạo trước. Giá trị zero là đầu danh sách.
type Position struct {
	CreatedAt time.Time
	AlertID   string
}

// columns là các cột của một Alert, đúng thứ tự scanAlert đọc.
const columns = `alert_id, rule_id, rule_version, rule_name, severity, rule_query,
    entity_fields, entity_values, entity_truncated, window_start, window_end,
    event_count, first_event_time, last_event_time, source_ids,
    status, verdict, note, acknowledged_at, closed_at, merged_windows, coalesce(recount, 0), created_at, updated_at,
    coalesce(acknowledged_by, ''), returned_sources, count_incomplete, rule_author, rule_reference, run_kind`

// inScope là điều kiện phạm vi nguồn (LLD 07 mục 3.3), đi cùng mọi câu đọc và đổi cảnh báo. Ba tham số của nó luôn là
// $1, $2, $3 của câu và do scoped điền: được xem mọi nguồn, các nguồn bị loại khỏi "mọi nguồn", và danh sách nguồn. Đứng
// đầu ở mọi câu để điều kiện chỉ viết một lần: mười bản chép với số tham số khác nhau thì sớm muộn có bản thiếu một vế.
//
// Phải được xem TẤT CẢ nguồn góp vào cảnh báo (ca nano số 16). source_ids <> '{}' là bắt buộc: tập rỗng nằm trong mọi
// tập. contract.Scope.Covers nói cùng điều này bằng Go.
const inScope = `($1::boolean AND NOT (source_ids && $2::text[])
    OR NOT $1::boolean AND source_ids <> '{}' AND source_ids <@ $3::text[])`

// scoped trả tham số của một câu có inScope: ba tham số của scope, rồi rest từ $4 trở đi.
func scoped(scope contract.Scope, rest ...any) []any {
	return append([]any{scope.All(), scope.Except(), scope.Sources()}, rest...)
}

// Hai câu chứ không một câu tự bỏ qua bộ lọc khi không có status (kiểu OR): mỗi câu đi đúng chỉ
// mục của nó.
const (
	listAll = `SELECT ` + columns + ` FROM siem.alerts
WHERE (created_at, alert_id) < ($4, $5) AND ` + inScope + `
ORDER BY created_at DESC, alert_id DESC
LIMIT $6`
	listByStatus = `SELECT ` + columns + ` FROM siem.alerts
WHERE status = $7 AND (created_at, alert_id) < ($4, $5) AND ` + inScope + `
ORDER BY created_at DESC, alert_id DESC
LIMIT $6`
)

// ByRule trả tối đa limit cảnh báo của luật ruleID mà scope được xem, tạo từ since trở đi, mới nhất trước, cho bảng xem
// trước của một ngoại lệ.
func (s *Store) ByRule(ctx context.Context, scope contract.Scope, ruleID string, since time.Time, limit int) ([]Alert, error) {
	rows, err := s.db.Query(ctx, `SELECT `+columns+` FROM siem.alerts
WHERE rule_id = $4 AND created_at >= $5 AND `+inScope+`
ORDER BY created_at DESC, alert_id DESC LIMIT $6`, scoped(scope, ruleID, since, limit)...)
	if err != nil {
		return nil, fmt.Errorf("list the alerts of a rule: %w", err)
	}
	alerts, err := pgx.CollectRows(rows, scanAlert)
	if err != nil {
		return nil, fmt.Errorf("list the alerts of a rule: %w", err)
	}
	return alerts, nil
}

// ByEntityValue trả tối đa limit cảnh báo mà scope được xem và có một trường thực thể trong fields mang giá trị value,
// mới tạo trước; trang hồ sơ máy, người, IP dùng nó. So như phép "=" của câu tìm: gập hoa thường A–Z (lower dưới bảng
// chữ "C"), không gập chữ ngoài ASCII. Giá trị bị cắt lúc lưu (quá maxValueLen) thì không khớp.
//
// Không có chỉ mục theo thực thể: câu đi theo chỉ mục thời gian tạo tới khi đủ limit, nên giá trị hiếm đọc cả bảng. Bảng
// cảnh báo nhỏ hơn kho sự kiện nhiều bậc và trang này có người bấm mới chạy.
func (s *Store) ByEntityValue(ctx context.Context, scope contract.Scope, fields []string, value string, limit int) ([]Alert, error) {
	rows, err := s.db.Query(ctx, `SELECT `+columns+` FROM siem.alerts
WHERE EXISTS (SELECT 1 FROM unnest(entity_fields, entity_values) AS e(field, value)
    WHERE e.field = ANY ($4::text[]) AND lower(e.value COLLATE "C") = lower($5::text COLLATE "C")) AND `+inScope+`
ORDER BY created_at DESC, alert_id DESC LIMIT $6`, scoped(scope, fields, value, limit)...)
	if err != nil {
		return nil, fmt.Errorf("list the alerts of an entity: %w", err)
	}
	alerts, err := pgx.CollectRows(rows, scanAlert)
	if err != nil {
		return nil, fmt.Errorf("list the alerts of an entity: %w", err)
	}
	return alerts, nil
}

// List trả tối đa limit cảnh báo mà scope được xem, đứng sau vị trí after, mới tạo trước. status rỗng là mọi trạng
// thái.
func (s *Store) List(ctx context.Context, scope contract.Scope, status Status, after Position, limit int) ([]Alert, error) {
	from := pgtype.Timestamptz{Time: after.CreatedAt, Valid: true}
	if after.CreatedAt.IsZero() {
		from = pgtype.Timestamptz{InfinityModifier: pgtype.Infinity, Valid: true}
	}
	query, args := listAll, scoped(scope, from, after.AlertID, limit)
	if status != "" {
		query, args = listByStatus, append(args, string(status))
	}
	rows, err := s.db.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list alerts: %w", err)
	}
	alerts, err := pgx.CollectRows(rows, scanAlert)
	if err != nil {
		return nil, fmt.Errorf("list alerts: %w", err)
	}
	return alerts, nil
}

// Counts là số cảnh báo mỗi trạng thái mà một người được xem. Mỗi số dừng ở trần người gọi đưa vào: bằng trần nghĩa
// là "ít nhất chừng đó".
type Counts struct{ New, Acknowledged, Closed int }

// countByStatus đếm ba trạng thái trong một lượt đi về. Mỗi câu con dừng ở $4 dòng khớp, nên tab "Đã đóng" không
// bao giờ phải đếm cả bảng. Ba câu chứ không một GROUP BY, vì GROUP BY phải đọc hết mọi dòng mới dừng được. Trạng
// thái viết thẳng trong câu để mỗi câu đi đúng chỉ mục (status, created_at).
const countByStatus = `SELECT
  (SELECT count(*) FROM (SELECT FROM siem.alerts WHERE status = 'new' AND ` + inScope + ` LIMIT $4) AS n),
  (SELECT count(*) FROM (SELECT FROM siem.alerts WHERE status = 'acknowledged' AND ` + inScope + ` LIMIT $4) AS a),
  (SELECT count(*) FROM (SELECT FROM siem.alerts WHERE status = 'closed' AND ` + inScope + ` LIMIT $4) AS c)`

// Counts trả số cảnh báo mỗi trạng thái mà scope được xem, mỗi số tối đa limit (LLD 07 mục 5). Cùng điều kiện phạm
// vi với List, nên số trên thẻ không bao giờ lộ cảnh báo mà danh sách giấu (ca nano số 16).
func (s *Store) Counts(ctx context.Context, scope contract.Scope, limit int) (Counts, error) {
	var c Counts
	err := s.db.QueryRow(ctx, countByStatus, scoped(scope, limit)...).Scan(&c.New, &c.Acknowledged, &c.Closed)
	if err != nil {
		return Counts{}, fmt.Errorf("count alerts: %w", err)
	}
	return c, nil
}

// scanAlert đọc một dòng có đúng các cột của columns.
func scanAlert(row pgx.CollectableRow) (Alert, error) {
	var (
		a                      Alert
		fields, values         []string
		verdict                *Verdict
		acknowledged, closedAt *time.Time
	)
	err := row.Scan(&a.ID, &a.RuleID, &a.RuleVersion, &a.RuleName, &a.Severity, &a.RuleQuery,
		&fields, &values, &a.EntityTruncated, &a.WindowStart, &a.WindowEnd,
		&a.EventCount, &a.FirstEventTime, &a.LastEventTime, &a.SourceIDs,
		&a.Status, &verdict, &a.Note, &acknowledged, &closedAt, &a.MergedWindows, &a.Recount, &a.CreatedAt, &a.UpdatedAt,
		&a.AcknowledgedBy, &a.ReturnedSources, &a.CountIncomplete, &a.RuleAuthor, &a.RuleReference, &a.RunKind)
	if err != nil {
		return Alert{}, err
	}
	// Ràng buộc của bảng giữ hai mảng bằng nhau về độ dài.
	a.Entity = make([]ids.EntityField, len(fields))
	for i := range fields {
		a.Entity[i] = ids.EntityField{Name: fields[i], Value: values[i]}
	}
	if verdict != nil {
		a.Verdict = *verdict
	}
	if acknowledged != nil {
		a.AcknowledgedAt = *acknowledged
	}
	if closedAt != nil {
		a.ClosedAt = *closedAt
	}
	return a, nil
}

const (
	getByID = `SELECT ` + columns + ` FROM siem.alerts
WHERE alert_id = $4 AND ` + inScope
	getMany = `SELECT ` + columns + ` FROM siem.alerts
WHERE alert_id = ANY ($4) AND ` + inScope + `
ORDER BY alert_id`
	// Điều kiện trên trạng thái nằm trong chính câu UPDATE, nên hai người làm cùng lúc thì người sau
	// chờ khoá dòng, xét lại điều kiện trên dòng mới và không chạm gì.
	acknowledge = `UPDATE siem.alerts SET status = 'acknowledged', acknowledged_at = now(), acknowledged_by = $5, updated_at = now()
WHERE alert_id = $4 AND status = 'new' AND ` + inScope + `
RETURNING ` + columns
	// closed_sources ghi ngay trong câu đóng, nên mọi đường đóng đều ghi. $7 NULL là người đóng không nói đã thấy gì; có
	// thì cảnh báo không được mang nguồn nào ngoài đó. Vì điều kiện nằm trong câu, jobs thêm nguồn đúng lúc đó thì câu
	// chờ khoá dòng rồi xét lại trên danh sách mới, chứ không đóng đè lên thứ chưa ai thấy.
	closeAlert = `UPDATE siem.alerts SET status = 'closed', verdict = $5, note = $6, closed_at = now(), closed_sources = source_ids,
    updated_at = now()
WHERE alert_id = $4 AND status <> 'closed' AND ` + inScope + `
  AND ($7::text[] IS NULL OR source_ids <@ $7::text[])
RETURNING ` + columns
)

// ByID trả các cảnh báo mang mã trong list mà scope được xem, theo thứ tự mã; mã không có hay ngoài phạm vi thì vắng
// trong kết quả.
func (s *Store) ByID(ctx context.Context, scope contract.Scope, list []string) ([]Alert, error) {
	rows, err := s.db.Query(ctx, getMany, scoped(scope, list)...)
	if err != nil {
		return nil, fmt.Errorf("read alerts: %w", err)
	}
	out, err := pgx.CollectRows(rows, scanAlert)
	if err != nil {
		return nil, fmt.Errorf("read alerts: %w", err)
	}
	return out, nil
}

// Get trả cảnh báo mã id, hay ErrNotFound khi không có hay scope không được xem nó: người gọi không phân biệt được,
// đúng như người dùng không được phân biệt.
func (s *Store) Get(ctx context.Context, scope contract.Scope, id string) (Alert, error) {
	a, err := s.one(ctx, getByID, scoped(scope, id)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return Alert{}, ErrNotFound
	}
	if err != nil {
		return Alert{}, fmt.Errorf("get alert: %w", err)
	}
	return a, nil
}

// OpenOf trả mã mọi cảnh báo chưa đóng của luật ruleID mà scope được xem, cũ trước. Dùng cho luật thử, vốn có vài
// cảnh báo.
func (s *Store) OpenOf(ctx context.Context, scope contract.Scope, ruleID string) ([]string, error) {
	rows, err := s.db.Query(ctx, `SELECT alert_id FROM siem.alerts
WHERE rule_id = $4 AND status <> 'closed' AND `+inScope+`
ORDER BY created_at, alert_id`, scoped(scope, ruleID)...)
	if err != nil {
		return nil, fmt.Errorf("list open alerts of rule %s: %w", ruleID, err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("list open alerts of rule %s: %w", ruleID, err)
	}
	return ids, nil
}

// Acknowledge đánh dấu by đã nhận cảnh báo mã id và trả nó. changed false nghĩa là nó đã được nhận rồi và không
// gì đổi. Đã đóng là ErrClosed; không có hay ngoài scope là ErrNotFound.
func (s *Store) Acknowledge(ctx context.Context, scope contract.Scope, id, by string) (a Alert, changed bool, err error) {
	// jobs có thể đưa cảnh báo về "mới" đúng giữa câu UPDATE không trúng và câu đọc lại; khi đó nhận lại, chứ trả "không gì
	// đổi" thì người bấm tưởng mình đã nhận một cảnh báo đang chờ. Mỗi lần quay về cần một nguồn chưa từng có, nên vài
	// vòng là dư.
	for range 3 {
		a, err = s.one(ctx, acknowledge, scoped(scope, id, by)...)
		if !errors.Is(err, pgx.ErrNoRows) {
			if err != nil {
				return Alert{}, false, fmt.Errorf("acknowledge alert: %w", err)
			}
			return a, true, nil
		}
		// Không dòng nào đổi và cảnh báo không bị xoá, nên đọc sau nói được vì sao.
		a, err = s.Get(ctx, scope, id)
		if err != nil {
			return Alert{}, false, err
		}
		switch a.Status {
		case StatusClosed:
			return Alert{}, false, ErrClosed
		case StatusAcknowledged:
			return a, false, nil
		case StatusNew: // vừa quay về: vòng sau nhận lại
		}
	}
	return Alert{}, false, errors.New("acknowledge alert: status keeps changing")
}

// CloseAlert đóng cảnh báo mã id với kết luận v (phải Valid) và ghi chú note (UTF-8, không NUL), rồi trả nó. seen là các
// nguồn người đóng đã thấy trên cảnh báo, nil khi họ không nói: cảnh báo đang mang nguồn ngoài seen là ErrNewSources và
// không gì đổi. Đã đóng đúng kết luận và ghi chú đó thì trả nó nguyên như cũ với changed false, nên gửi lại sau lỗi mạng
// an toàn; đã đóng khác đi là ErrClosed; không có hay ngoài scope là ErrNotFound.
func (s *Store) CloseAlert(ctx context.Context, scope contract.Scope, id string, v Verdict, note string, seen []string) (a Alert, changed bool, err error) {
	a, err = s.one(ctx, closeAlert, scoped(scope, id, v, note, seen)...)
	if !errors.Is(err, pgx.ErrNoRows) {
		if err != nil {
			return Alert{}, false, fmt.Errorf("close alert: %w", err)
		}
		return a, true, nil
	}
	a, err = s.Get(ctx, scope, id)
	if err != nil {
		return Alert{}, false, err
	}
	// Còn mở mà câu đóng không trúng thì chỉ còn điều kiện nguồn.
	if a.Status != StatusClosed {
		return Alert{}, false, ErrNewSources
	}
	if a.Verdict != v || a.Note != note {
		return Alert{}, false, ErrClosed
	}
	return a, false, nil
}

// one chạy một câu trả nhiều nhất một cảnh báo; không dòng nào là pgx.ErrNoRows.
func (s *Store) one(ctx context.Context, query string, args ...any) (Alert, error) {
	rows, err := s.db.Query(ctx, query, args...)
	if err != nil {
		return Alert{}, err
	}
	return pgx.CollectExactlyOneRow(rows, scanAlert)
}
