package detect

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/ids"
)

// RuleRef là một luật mà tiến trình này cầm: mã, số bản, và chu kỳ của nó.
type RuleRef struct {
	ID      string
	Version int32
	Every   time.Duration // để biết một giờ hẹn là quá xa, xem due
}

// Lease là quyền chạy một luật. Epoch tăng mỗi lần quyền được cấp, nên một chủ cũ tỉnh dậy muộn
// không ghi được gì (INV-14).
type Lease struct {
	RuleID  string
	Owner   string
	Epoch   int64
	Mark    time.Time // covered_until lúc nhận
	Crashes int       // số lần dừng giữa chừng liên tiếp, gồm cả lần trước
	Crashed bool      // lần chạy trước dừng giữa chừng
}

// RuleMark là thứ metric cần biết về một dòng trạng thái.
type RuleMark struct {
	Age      time.Duration // tuổi của mốc theo giờ của kho
	Disabled bool          // đã bị ngắt, không chạy tới khi tăng số bản
}

// Failure là một lần trả quyền mà không dời mốc: vì sao, và bao lâu nữa luật tới hạn lại.
type Failure struct {
	Next      time.Duration
	LastError string // loại lỗi, không bao giờ thông điệp (T-17); rỗng: giữ lỗi đang ghi
	// Timeout: hết giờ hay hết bộ nhớ. Được đếm, và lần thứ 3 liên tiếp thì ngắt luật; lỗi của hạ
	// tầng xen giữa không xoá số đếm, chỉ một lần chạy tốt mới xoá.
	Timeout bool
	// Crash: panic. Đếm như một lần dừng giữa chừng, nên từ đó luật chạy một mình và lùi dần.
	Crash bool
}

// StateStore là mọi việc của vòng lập lịch với bảng rule_state (LLD 04 mục 3.7, 3.8). Mọi phương
// thức gọi đồng thời được.
type StateStore interface {
	// Register ghi luật nếu chưa có (mốc bắt đầu từ bây giờ), hay nâng số bản. Trả số bản đang lưu.
	Register(ctx context.Context, r RuleRef) (stored int32, err error)
	// Expire bỏ hạn mọi quyền còn hạn mang tên owner và trả số quyền đã bỏ. Chỉ gọi khi chắc không
	// tiến trình nào khác đang dùng tên đó. Lỡ có thì thế hệ của quyền vẫn chặn ghi đè (INV-14).
	Expire(ctx context.Context, owner string) (int64, error)
	// Marks trả tuổi mốc và trạng thái ngắt của các luật có dòng.
	Marks(ctx context.Context, ids []string) (map[string]RuleMark, error)
	// SuspectDue báo có luật nghi tới hạn mà chưa ai giữ.
	SuspectDue(ctx context.Context, rules []RuleRef) (bool, error)
	// Acquire nhận tối đa limit luật lành tới hạn.
	Acquire(ctx context.Context, owner string, rules []RuleRef, limit int) ([]Lease, error)
	// AcquireSuspect nhận một luật nghi; ok = false khi không còn luật nào nhận được.
	AcquireSuspect(ctx context.Context, owner string, rules []RuleRef) (l Lease, ok bool, err error)
	// Start đặt dấu "đang chạy" và trả giờ của kho; held = false khi quyền đã sang tay khác.
	Start(ctx context.Context, l Lease) (now time.Time, held bool, err error)
	// Renew gia hạn quyền; held = false khi quyền đã sang tay khác.
	Renew(ctx context.Context, l Lease) (held bool, err error)
	// Commit ghi kết quả, dời mốc, hẹn lần sau sau next và nhả quyền, trong một giao dịch; held =
	// false khi quyền đã sang tay khác hay mốc đã đổi, và khi đó không gì được ghi. written nói lần
	// ghi này đã thêm hay đổi gì, cho log và metric.
	Commit(ctx context.Context, l Lease, res Result, next time.Duration) (written Written, held bool, err error)
	// Exceptions trả ngoại lệ đang bật lúc now của luật rule (cả loại cho mọi luật), cái tạo sớm nhất đứng trước.
	Exceptions(ctx context.Context, rule string, now time.Time) ([]Exception, error)
	// PendingSignals trả những tín hiệu cần ghi ra kho trước khi Commit: của firings (luật có stats), và matches (luật
	// khớp từng sự kiện).
	PendingSignals(ctx context.Context, firings []alert.Firing, matches []Signal) ([]Signal, error)
	// Spans trả những quãng phải đếm lại trước khi Commit ghi firings, đã xếp bằng alert.SortByWindow: cảnh báo nào sẽ
	// phủ hơn một cửa sổ. Chỉ đọc.
	Spans(ctx context.Context, firings []alert.Firing) ([]alert.Span, error)
	// Standing xét cảnh báo đang có của các cửa sổ closed mà luật "ít hơn N" vừa tính đủ. gone là quãng phải đếm lại của
	// những cảnh báo không còn lần khớp nào trong firings; back là mã của những cảnh báo đang mang số tính lại mà nay lại
	// khớp. firings là mọi lần khớp của lần chạy, kể cả cái bị ngoại lệ chặn. Chỉ đọc.
	Standing(ctx context.Context, r Rule, closed []time.Time, firings []alert.Firing) (gone []alert.Span, back []string, err error)
	// Release nhả quyền và xoá dấu mà không dời mốc. disabled = true khi chính lần này làm luật bị
	// ngắt. Quyền đã sang tay khác thì không làm gì.
	Release(ctx context.Context, l Lease, f Failure) (disabled bool, err error)
}

// Written là những gì một lần Commit đã đổi trong database.
type Written struct {
	Alerts  []Recorded // cảnh báo mới hay được cập nhật; lần chạy lại không đổi gì thì không có mặt
	Gaps    []Gap      // khoảng hở chưa từng được ghi
	Signals int        // tín hiệu mới; lần ghi lại của một tín hiệu cũ không tính
	// Suppressed là số tín hiệu mới bị ngoại lệ chặn ngay, nằm trong Signals.
	Suppressed int
}

// Recorded là một cảnh báo mà lần ghi đã tạo hay cập nhật.
type Recorded struct {
	ID      ids.AlertID
	Outcome alert.Outcome
}

// DB là phần của *pgxpool.Pool (hay *pgx.Conn) mà gói này dùng.
type DB interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// PostgresState là StateStore trên siem.rule_state, ghi kết quả của luật vào siem.alerts và
// siem.rule_gaps. Đồng hồ là của PostgreSQL (now()), nên hai bản jobs lệch giờ máy vẫn hiểu một
// quyền hết hạn như nhau.
type PostgresState struct {
	db      DB
	install uuid.UUID // đi vào mã cảnh báo (ADR-0036)
	tell    Tell
}

// Tell đưa tin về các cảnh báo vừa tạo hay vừa quay về "mới" vào hộp thư chờ, trong giao dịch tx đã ghi chúng: cảnh báo và tin của nó cùng có hoặc cùng không (INV-05). Cảnh báo quay về nhận ra bằng ReturnedSources. Lỗi thì cả lần ghi bị huỷ. Gói này không biết có những kênh nào; app nối notify vào.
type Tell func(ctx context.Context, tx pgx.Tx, changed []alert.Alert) error

// NewPostgresState dùng db, đăng nhập bằng siem_app, cho bản cài mã install. tell nil là không ai được báo; chỉ test làm vậy.
func NewPostgresState(db DB, install uuid.UUID, tell Tell) *PostgresState {
	return &PostgresState{db: db, install: install, tell: tell}
}

const (
	// config_version là bản của bảng luật; rule_version giữ nghĩa cũ (bản của tệp) cho đường quay lui, nên luật mới ghi 1
	// và không bao giờ sửa. Dòng chưa có config_version là dòng của bản đọc tệp: nhận số của bảng, và chỉ xoá bộ đếm ngắt
	// khi số đó khác bản đã chạy, để nâng cấp không bật lại một luật đang bị ngắt.
	registerRule = `INSERT INTO siem.rule_state AS s (rule_id, rule_version, config_version, covered_until) VALUES ($1, 1, $2, now())
ON CONFLICT (rule_id) DO UPDATE
SET config_version = excluded.config_version, next_run_at = now(),
    disabled_at = CASE WHEN coalesce(s.config_version, s.rule_version) = excluded.config_version THEN s.disabled_at END,
    crashes = CASE WHEN coalesce(s.config_version, s.rule_version) = excluded.config_version THEN s.crashes ELSE 0 END,
    timeouts = CASE WHEN coalesce(s.config_version, s.rule_version) = excluded.config_version THEN s.timeouts ELSE 0 END,
    last_error = CASE WHEN coalesce(s.config_version, s.rule_version) = excluded.config_version THEN s.last_error END,
    error_since = CASE WHEN coalesce(s.config_version, s.rule_version) = excluded.config_version THEN s.error_since END,
    partial_at = CASE WHEN coalesce(s.config_version, s.rule_version) = excluded.config_version THEN s.partial_at END,
    matches = CASE WHEN coalesce(s.config_version, s.rule_version) = excluded.config_version THEN s.matches ELSE 0 END,
    empty_entities = CASE WHEN coalesce(s.config_version, s.rule_version) = excluded.config_version THEN s.empty_entities ELSE 0 END
WHERE s.config_version IS NULL OR s.config_version < excluded.config_version`
	storedVersion = `SELECT coalesce(config_version, rule_version) FROM siem.rule_state WHERE rule_id = $1`
	// Chỉ bỏ hạn, giữ lease_owner và started_at: lần nhận sau thấy dấu "đang chạy" và đếm một lần
	// dừng giữa chừng, đúng như khi quyền tự hết hạn.
	expireOwned = `UPDATE siem.rule_state SET lease_until = now() WHERE lease_owner = $1 AND lease_until > now()`
	markAges    = `SELECT rule_id, extract(epoch FROM now() - covered_until)::float8, disabled_at IS NOT NULL
FROM siem.rule_state WHERE rule_id = ANY($1)`

	// due là phần chung của ba câu chọn luật tới hạn; $1, $2 và $3 là ba mảng song song mã, bản và chu kỳ.
	//
	// Giờ hẹn xa hơn mức có thể là đồng hồ máy vừa bị chỉnh lùi, nên coi là tới hạn; chờ nó thì mọi luật đứng im bằng đúng quãng lùi. Luật lành hẹn xa nhất là chu kỳ hay một phút, luật từng sập là quãng lùi dài nhất
	// của lease.Backoff, sáu giờ.
	due = `EXISTS (SELECT FROM unnest($1::text[], $2::int[], $3::interval[]) AS r(id, version, every) WHERE r.id = rule_id AND r.version = coalesce(config_version, rule_version)
      AND (next_run_at <= now() OR next_run_at > now() + r.every + CASE WHEN crashes = 0 THEN interval '2 minutes' ELSE interval '6 hours 1 minute' END))
  AND disabled_at IS NULL AND (lease_until IS NULL OR lease_until < now())`
	suspectDue = `SELECT EXISTS (SELECT 1 FROM siem.rule_state WHERE ` + due + ` AND (crashes > 0 OR started_at IS NOT NULL))`

	// FOR UPDATE SKIP LOCKED: hai bản hỏi cùng lúc thì mỗi bản lấy những dòng bản kia không khoá,
	// thay vì đứng chờ rồi giành nhau cùng một dòng.
	acquireHealthy = `UPDATE siem.rule_state AS s
SET lease_owner = $4, lease_until = now() + interval '30 seconds', lease_epoch = s.lease_epoch + 1
FROM (SELECT rule_id FROM siem.rule_state
      WHERE ` + due + ` AND crashes = 0 AND started_at IS NULL
      ORDER BY next_run_at LIMIT $5
      FOR UPDATE SKIP LOCKED) AS d
WHERE s.rule_id = d.rule_id
RETURNING s.rule_id, s.lease_epoch, s.covered_until`
	// old.started_at là giá trị trước câu UPDATE (PostgreSQL 18).
	acquireSuspect = `UPDATE siem.rule_state AS s
SET lease_owner = $4, lease_until = now() + interval '30 seconds', lease_epoch = s.lease_epoch + 1,
    crashes = s.crashes + (s.started_at IS NOT NULL)::int, started_at = NULL
FROM (SELECT rule_id FROM siem.rule_state
      WHERE ` + due + ` AND (crashes > 0 OR started_at IS NOT NULL)
      ORDER BY next_run_at LIMIT 1
      FOR UPDATE SKIP LOCKED) AS d
WHERE s.rule_id = d.rule_id
RETURNING s.rule_id, s.lease_epoch, s.covered_until, s.crashes, old.started_at IS NOT NULL`

	startRun   = `UPDATE siem.rule_state SET started_at = now() WHERE rule_id = $1 AND lease_epoch = $2 RETURNING now()`
	renewLease = `UPDATE siem.rule_state SET lease_until = now() + interval '30 seconds'
WHERE rule_id = $1 AND lease_epoch = $2 AND lease_owner = $3`
	commitMark = `UPDATE siem.rule_state
SET covered_until = $4, next_run_at = now() + $5::interval, lease_owner = NULL, lease_until = NULL, started_at = NULL,
    crashes = 0, timeouts = 0,
    last_error = CASE WHEN $6 THEN $7::text END, last_ok_at = CASE WHEN $8 THEN last_ok_at ELSE now() END,
    last_run_at = now(), error_since = NULL, partial_at = CASE WHEN $8 THEN now() ELSE partial_at END
WHERE rule_id = $1 AND lease_epoch = $2 AND covered_until = $3`
	// countMatches đi sau việc ghi dấu tín hiệu, khi đã biết cái nào mới. Dòng đã bị commitMark khoá.
	countMatches = `UPDATE siem.rule_state SET matches = matches + $2, empty_entities = empty_entities + $3, last_match_at = now()
WHERE rule_id = $1`
	// Cùng một khoảng được thấy ở nhiều lần chạy liên tiếp (phần lùi 2 phút), nên ghi lại chỉ nới
	// đầu cuối. old.* (PostgreSQL 18) phân biệt khoảng mới với khoảng đã có.
	insertGap = `INSERT INTO siem.rule_gaps AS g (rule_id, kind, from_time, to_time, reason) VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (rule_id, kind, from_time, reason) DO UPDATE SET to_time = greatest(g.to_time, excluded.to_time)
RETURNING old.rule_id IS NULL`
	// Đọc lại sau một COMMIT không rõ kết quả: mốc đã là giá trị mới và quyền đã nhả ở đúng thế hệ
	// này thì giao dịch đã vào.
	committedMark = `SELECT covered_until = $2 AND lease_owner IS NULL FROM siem.rule_state
WHERE rule_id = $1 AND lease_epoch = $3`
	// $6: tính một lần dừng giữa chừng; $7: tính một lần hết giờ, lần thứ ba thì ngắt. Trong SET,
	// timeouts là giá trị trước câu UPDATE.
	releaseLease = `UPDATE siem.rule_state
SET lease_owner = NULL, lease_until = NULL, started_at = NULL, next_run_at = now() + $4::interval,
    last_error = coalesce(nullif($5, ''), last_error),
    last_run_at = CASE WHEN $5 <> '' THEN now() ELSE last_run_at END,
    error_since = CASE WHEN $5 <> '' THEN coalesce(error_since, now()) ELSE error_since END,
    crashes = crashes + $6::boolean::int, timeouts = timeouts + $7::boolean::int,
    disabled_at = CASE WHEN $7 AND timeouts >= 2 THEN now() ELSE disabled_at END
WHERE rule_id = $1 AND lease_epoch = $2 AND lease_owner = $3
RETURNING $7 AND disabled_at IS NOT NULL`
)

// split đổi danh sách luật thành ba mảng song song cho due.
func split(rules []RuleRef) (ids []string, versions []int32, every []time.Duration) {
	ids, versions, every = make([]string, len(rules)), make([]int32, len(rules)), make([]time.Duration, len(rules))
	for i, r := range rules {
		ids[i], versions[i], every[i] = r.ID, r.Version, r.Every
	}
	return ids, versions, every
}

// Register thực hiện đăng ký ở LLD 04 mục 3.7 rồi đọc lại số bản.
func (s *PostgresState) Register(ctx context.Context, r RuleRef) (int32, error) {
	if _, err := s.db.Exec(ctx, registerRule, r.ID, r.Version); err != nil {
		return 0, fmt.Errorf("register rule %s: %w", r.ID, err)
	}
	var stored int32
	if err := s.db.QueryRow(ctx, storedVersion, r.ID).Scan(&stored); err != nil {
		return 0, fmt.Errorf("read version of rule %s: %w", r.ID, err)
	}
	return stored, nil
}

// Expire bỏ hạn các quyền mang tên owner.
func (s *PostgresState) Expire(ctx context.Context, owner string) (int64, error) {
	tag, err := s.db.Exec(ctx, expireOwned, owner)
	if err != nil {
		return 0, fmt.Errorf("expire leases of %s: %w", owner, err)
	}
	return tag.RowsAffected(), nil
}

// Marks đọc tuổi mốc và trạng thái ngắt.
func (s *PostgresState) Marks(ctx context.Context, ids []string) (map[string]RuleMark, error) {
	rows, err := s.db.Query(ctx, markAges, ids)
	if err != nil {
		return nil, fmt.Errorf("read marks: %w", err)
	}
	marks := map[string]RuleMark{}
	var id string
	var seconds float64
	var disabled bool
	if _, err := pgx.ForEachRow(rows, []any{&id, &seconds, &disabled}, func() error {
		marks[id] = RuleMark{Age: time.Duration(seconds * float64(time.Second)), Disabled: disabled}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read marks: %w", err)
	}
	return marks, nil
}

// SuspectDue hỏi có luật nghi tới hạn không.
func (s *PostgresState) SuspectDue(ctx context.Context, rules []RuleRef) (bool, error) {
	ids, versions, every := split(rules)
	var found bool
	if err := s.db.QueryRow(ctx, suspectDue, ids, versions, every).Scan(&found); err != nil {
		return false, fmt.Errorf("look for suspect rules: %w", err)
	}
	return found, nil
}

// Acquire nhận luật lành.
func (s *PostgresState) Acquire(ctx context.Context, owner string, rules []RuleRef, limit int) ([]Lease, error) {
	ids, versions, every := split(rules)
	rows, err := s.db.Query(ctx, acquireHealthy, ids, versions, every, owner, limit)
	if err != nil {
		return nil, fmt.Errorf("acquire rules: %w", err)
	}
	leases, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Lease, error) {
		l := Lease{Owner: owner}
		return l, row.Scan(&l.RuleID, &l.Epoch, &l.Mark)
	})
	if err != nil {
		return nil, fmt.Errorf("acquire rules: %w", err)
	}
	return leases, nil
}

// AcquireSuspect nhận một luật nghi.
func (s *PostgresState) AcquireSuspect(ctx context.Context, owner string, rules []RuleRef) (Lease, bool, error) {
	ids, versions, every := split(rules)
	l := Lease{Owner: owner}
	err := s.db.QueryRow(ctx, acquireSuspect, ids, versions, every, owner).Scan(&l.RuleID, &l.Epoch, &l.Mark, &l.Crashes, &l.Crashed)
	if errors.Is(err, pgx.ErrNoRows) {
		return Lease{}, false, nil
	}
	if err != nil {
		return Lease{}, false, fmt.Errorf("acquire suspect rule: %w", err)
	}
	return l, true, nil
}

// Start đánh dấu lần chạy.
func (s *PostgresState) Start(ctx context.Context, l Lease) (time.Time, bool, error) {
	var now time.Time
	err := s.db.QueryRow(ctx, startRun, l.RuleID, l.Epoch).Scan(&now)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, fmt.Errorf("mark rule run: %w", err)
	}
	return now, true, nil
}

// Renew gia hạn quyền.
func (s *PostgresState) Renew(ctx context.Context, l Lease) (bool, error) {
	tag, err := s.db.Exec(ctx, renewLease, l.RuleID, l.Epoch, l.Owner)
	if err != nil {
		return false, fmt.Errorf("renew lease: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// Commit ghi trong một giao dịch: dời mốc kèm nhả quyền, rồi cảnh báo và khoảng hở của res (LLD 04
// mục 3.9). Một trong ba không ghi được thì không cái nào ở lại, nên mốc không bao giờ vượt qua một
// đoạn mà cảnh báo của nó chưa được lưu.
//
// Câu dời mốc đứng đầu: nó mang thế hệ của quyền trong WHERE (INV-14), nên chủ cũ dừng trước khi
// chạm bảng cảnh báo và không khoá dòng nào mà chủ mới đang cần.
//
// COMMIT trả lỗi thì chưa biết đã ghi hay chưa (đường đứt đúng lúc chờ hồi đáp): đọc lại mốc, đã là
// mốc mới thì coi như thành công. Không đọc được thì trả lỗi gốc; lần chạy sau tính lại, và khoá
// cảnh báo giữ cho không có bản thứ hai.
func (s *PostgresState) Commit(ctx context.Context, l Lease, res Result, next time.Duration) (Written, bool, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Written{}, false, fmt.Errorf("begin rule run: %w", err)
	}
	// Sau Commit thì Rollback không làm gì. Dùng context không bị huỷ theo ctx: huỷ giữa Rollback làm
	// pgx bỏ cả kết nối.
	defer func() {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), releaseTimeout)
		defer cancel()
		_ = tx.Rollback(rctx)
	}()

	tag, err := tx.Exec(ctx, commitMark, l.RuleID, l.Epoch, l.Mark, res.CoveredUntil, next, res.Limited, kindRows,
		res.Limited || cuts(res.Gaps))
	if err != nil {
		return Written{}, false, fmt.Errorf("move rule mark: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return Written{}, false, nil
	}
	written, err := s.write(ctx, tx, l.RuleID, res)
	if err != nil {
		return Written{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		if s.committed(ctx, l, res.CoveredUntil) {
			return written, true, nil
		}
		return Written{}, false, fmt.Errorf("commit rule run: %w", err)
	}
	return written, true, nil
}

// write ghi dấu đã ghi của tín hiệu cùng số lần ngoại lệ chặn, rồi cảnh báo (thời gian nguội quyết lần khớp nào nhập
// vào cảnh báo nào), tin về những cảnh báo mới hay vừa quay về "mới", và khoảng hở của res trong giao dịch tx. Tín hiệu
// đi trước vì cảnh báo cần biết tín hiệu nào mới để đếm số cửa sổ đã nhập. Số đếm tăng thêm không có tin, vì một đợt dò
// mật khẩu kéo dài sẽ thành một tin mỗi phút. Lỗi đầu tiên dừng ngay, vì PostgreSQL từ chối mọi câu sau một câu lỗi
// trong cùng giao dịch.
func (s *PostgresState) write(ctx context.Context, tx pgx.Tx, rule string, res Result) (Written, error) {
	var w Written
	alerts := alert.NewStore(tx)
	fresh, suppressed, err := saveSignals(ctx, tx, res.Signals)
	if err != nil {
		return Written{}, err
	}
	w.Signals, w.Suppressed = len(fresh), suppressed
	opened := map[slot]bool{} // cửa sổ của thực thể vừa có tín hiệu đầu tiên
	var empty int             // tín hiệu mới không nói được "ai"
	for _, sig := range res.Signals {
		if sig.First && fresh[sig.ID] {
			opened[slotOf(sig.Entity, sig.WindowStart)] = true
		}
		if sig.EmptyEntity && fresh[sig.ID] {
			empty++
		}
	}
	if w.Signals > 0 {
		if _, err := tx.Exec(ctx, countMatches, rule, w.Signals, empty); err != nil {
			return Written{}, fmt.Errorf("count rule matches: %w", err)
		}
	}
	for i := range res.Firings {
		res.Firings[i].Fresh = opened[slotOf(res.Firings[i].Entity, res.Firings[i].WindowStart)]
	}
	if err := s.record(ctx, tx, res.Firings, &w); err != nil {
		return Written{}, err
	}
	for _, c := range res.Rechecks {
		if err := alerts.SetRecount(ctx, c); err != nil {
			return Written{}, err
		}
	}
	for _, g := range res.Gaps {
		var created bool
		if err := tx.QueryRow(ctx, insertGap, rule, g.Kind, g.From, g.To, g.Reason).Scan(&created); err != nil {
			return Written{}, fmt.Errorf("record rule gap: %w", err)
		}
		if created {
			w.Gaps = append(w.Gaps, g)
		}
	}
	return w, nil
}

// record ghi firings thành cảnh báo trong giao dịch tx theo đúng thứ tự đưa vào (người gọi xếp bằng alert.SortByWindow),
// thêm vào w.Alerts những cái thật sự đổi, và đưa tin về cái mới hay vừa quay về "mới" vào hộp thư chờ. Dùng chung cho
// luật theo lịch và luật tức thời, để hai đường không báo tin khác nhau. Người gọi phải giữ khoá dòng rule_state của luật.
//
// Cảnh báo của luật tức thời (alert.Firing.Additive) vừa mở hay vừa gộp còn được đánh dấu "đếm thiếu" theo khoảng hở "bị
// cắt" đã cất (ADR-0055), trước khi đọc lại để báo tin, nên tin cũng mang dấu. Luật theo lịch đếm lại trong kho chứ không
// bị trần tín hiệu nào cắt, nên không xét.
func (s *PostgresState) record(ctx context.Context, tx pgx.Tx, firings []alert.Firing, w *Written) error {
	alerts := alert.NewStore(tx)
	var told []string    // cảnh báo cần báo tin
	var instant []string // cảnh báo của luật tức thời vừa đổi
	for _, f := range firings {
		id, outcome, err := alerts.Record(ctx, s.install, f)
		if err != nil {
			return err
		}
		if outcome != alert.Unchanged {
			w.Alerts = append(w.Alerts, Recorded{ID: id, Outcome: outcome})
			if f.Additive {
				instant = append(instant, id.String())
			}
		}
		if outcome == alert.Created || outcome == alert.Returned {
			told = append(told, id.String())
		}
	}
	if _, err := alerts.MarkFromGaps(ctx, instant); err != nil {
		return err
	}
	if len(told) == 0 || s.tell == nil {
		return nil
	}
	// Luật chạy trên mọi nguồn, nên đọc lại cũng vậy. Đọc lại từ bảng thay vì dùng Firing: giá trị ở đó đã được làm sạch và cắt, nên một byte NUL trong tên đăng nhập không làm hộp thư chờ từ chối chính cảnh báo về nó.
	changed, err := alerts.ByID(ctx, contract.AllSources(), told)
	if err != nil {
		return err
	}
	return s.tell(ctx, tx, changed)
}

// committed đọc lại xem giao dịch của quyền l đã vào database chưa, bằng context riêng vì ctx của lần
// chạy có thể đã bị huỷ. Không đọc được cũng trả false.
func (s *PostgresState) committed(ctx context.Context, l Lease, mark time.Time) bool {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
	defer cancel()
	var done bool
	err := s.db.QueryRow(ctx, committedMark, l.RuleID, mark, l.Epoch).Scan(&done)
	return err == nil && done
}

// Release nhả quyền. Không dòng nào trúng nghĩa là quyền đã sang tay khác, không phải lỗi.
func (s *PostgresState) Release(ctx context.Context, l Lease, f Failure) (bool, error) {
	var disabled bool
	err := s.db.QueryRow(ctx, releaseLease, l.RuleID, l.Epoch, l.Owner, f.Next, f.LastError, f.Crash, f.Timeout).Scan(&disabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("release lease: %w", err)
	}
	return disabled, nil
}

// RuleStatus là trạng thái chạy của một luật, cho người vận hành đọc.
type RuleStatus struct {
	ID        string
	Version   int32
	Mark      time.Time
	Age       time.Duration // tuổi của mốc theo giờ PostgreSQL
	LastOK    time.Time     // zero: chưa lần nào chạy tốt
	LastError string        // loại lỗi của lần hỏng gần nhất; rỗng khi lần sau đó chạy tốt
	Disabled  time.Time     // zero: chưa bị ngắt
	Owner     string        // tiến trình đang giữ quyền; rỗng khi không ai giữ
}

// Gap là một chỗ mà một luật đã không xét.
type Gap struct {
	RuleID, Kind, Reason string
	From, To             time.Time
}

const (
	// Luật đã gỡ còn dòng trạng thái nhưng không còn chạy: in ra thì tuổi mốc của nó lớn mãi như một luật bị kẹt.
	allStatus = `SELECT rule_id, coalesce(config_version, rule_version), covered_until, extract(epoch FROM now() - covered_until)::float8,
    last_ok_at, coalesce(last_error, ''), disabled_at, coalesce(lease_owner, '')
FROM siem.rule_state AS s
WHERE NOT EXISTS (SELECT 1 FROM siem.rules r WHERE r.rule_id = s.rule_id AND r.removed_at IS NOT NULL) ORDER BY rule_id`
	newestGaps = `SELECT rule_id, kind, reason, from_time, to_time FROM siem.rule_gaps ORDER BY created_at DESC, rule_id, from_time LIMIT $1`
)

// Status đọc trạng thái mọi luật (theo mã) và tối đa gaps khoảng hở mới nhất. siemctl rule status
// dùng nó.
func Status(ctx context.Context, db DB, gaps int) ([]RuleStatus, []Gap, error) {
	rows, err := db.Query(ctx, allStatus)
	if err != nil {
		return nil, nil, fmt.Errorf("read rule state: %w", err)
	}
	rules, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (RuleStatus, error) {
		var (
			r                RuleStatus
			age              float64
			lastOK, disabled *time.Time
		)
		if err := row.Scan(&r.ID, &r.Version, &r.Mark, &age, &lastOK, &r.LastError, &disabled, &r.Owner); err != nil {
			return r, err
		}
		r.Age = time.Duration(age * float64(time.Second))
		if lastOK != nil {
			r.LastOK = *lastOK
		}
		if disabled != nil {
			r.Disabled = *disabled
		}
		return r, nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("read rule state: %w", err)
	}
	rows, err = db.Query(ctx, newestGaps, gaps)
	if err != nil {
		return nil, nil, fmt.Errorf("read rule gaps: %w", err)
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Gap, error) {
		var g Gap
		return g, row.Scan(&g.RuleID, &g.Kind, &g.Reason, &g.From, &g.To)
	})
	if err != nil {
		return nil, nil, fmt.Errorf("read rule gaps: %w", err)
	}
	return rules, found, nil
}

// Spans cài StateStore: đọc không khoá những cảnh báo có thể nhận firings rồi diễn lại quyết định. Commit quyết lại trên
// dòng đã khoá; số đếm chỉ được dùng khi nó rốt cuộc ghi vào đúng cảnh báo đã đo.
func (s *PostgresState) Spans(ctx context.Context, firings []alert.Firing) ([]alert.Span, error) {
	open, err := alert.NewStore(s.db).Candidates(ctx, s.install, firings, false)
	if err != nil {
		return nil, err
	}
	return alert.Spans(s.install, firings, open), nil
}

// Standing cài StateStore. Cảnh báo dài khác cửa sổ của luật bị bỏ qua: nó sinh từ một cách tính khác, nên "không còn
// khớp" không nói được gì.
func (s *PostgresState) Standing(ctx context.Context, r Rule, closed []time.Time, firings []alert.Firing) ([]alert.Span, []string, error) {
	alerts, err := alert.NewStore(s.db).Standing(ctx, r.ID, r.Query, closed)
	if err != nil || len(alerts) == 0 {
		return nil, nil, err
	}
	matching := make(map[string]bool, len(firings))
	for _, f := range firings {
		matching[ids.NewAlertID(s.install, f.RuleID, f.Entity, f.WindowStart).String()] = true
	}
	var gone []alert.Span
	var back []string
	for _, a := range alerts {
		switch {
		case a.WindowEnd.Sub(a.WindowStart) != r.Window:
		case !matching[a.AlertID]:
			gone = append(gone, alert.Span{AlertID: a.AlertID, Entity: a.Entity, From: a.WindowStart, To: a.WindowEnd})
		case a.Recount > 0:
			back = append(back, a.AlertID)
		}
	}
	return gone, back, nil
}

// Exceptions cài StateStore.
func (s *PostgresState) Exceptions(ctx context.Context, rule string, now time.Time) ([]Exception, error) {
	return readExceptions(ctx, s.db, activeExceptions, rule, now)
}
