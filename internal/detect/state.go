package detect

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// RuleRef là một luật mà tiến trình này cầm: mã và số bản.
type RuleRef struct {
	ID      string
	Version int32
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

// StateStore là mọi việc của vòng lập lịch với bảng rule_state (LLD 04 mục 3.7, 3.8). Mọi phương
// thức gọi đồng thời được.
type StateStore interface {
	// Register ghi luật nếu chưa có (mốc bắt đầu từ bây giờ), hay nâng số bản. Trả số bản đang lưu.
	Register(ctx context.Context, r RuleRef) (stored int32, err error)
	// Marks trả tuổi mốc của các luật có dòng, theo giờ của kho.
	Marks(ctx context.Context, ids []string) (map[string]time.Duration, error)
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
	// false khi quyền đã sang tay khác hay mốc đã đổi, và khi đó không gì được ghi.
	Commit(ctx context.Context, l Lease, res Result, next time.Duration) (held bool, err error)
	// Release nhả quyền và xoá dấu mà không dời mốc, hẹn lần sau sau next. lastError rỗng thì giữ
	// lỗi đang ghi. Quyền đã sang tay khác thì không làm gì.
	Release(ctx context.Context, l Lease, next time.Duration, lastError string) error
}

// DB là phần của *pgxpool.Pool (hay *pgx.Conn) mà gói này dùng.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// PostgresState là StateStore trên siem.rule_state. Đồng hồ là của PostgreSQL (now()), nên hai bản
// jobs lệch giờ máy vẫn hiểu một quyền hết hạn như nhau.
type PostgresState struct{ db DB }

// NewPostgresState dùng db, đăng nhập bằng siem_app.
func NewPostgresState(db DB) *PostgresState { return &PostgresState{db: db} }

const (
	registerRule = `INSERT INTO siem.rule_state (rule_id, rule_version, covered_until) VALUES ($1, $2, now())
ON CONFLICT (rule_id) DO UPDATE
SET rule_version = excluded.rule_version, disabled_at = NULL, crashes = 0, timeouts = 0, next_run_at = now()
WHERE siem.rule_state.rule_version < excluded.rule_version`
	storedVersion = `SELECT rule_version FROM siem.rule_state WHERE rule_id = $1`
	markAges      = `SELECT rule_id, extract(epoch FROM now() - covered_until)::float8 FROM siem.rule_state WHERE rule_id = ANY($1)`

	// due là phần chung của ba câu chọn luật tới hạn; $1 và $2 là hai mảng song song mã và bản.
	due = `(rule_id, rule_version) IN (SELECT * FROM unnest($1::text[], $2::int[]))
  AND disabled_at IS NULL AND next_run_at <= now() AND (lease_until IS NULL OR lease_until < now())`
	suspectDue = `SELECT EXISTS (SELECT 1 FROM siem.rule_state WHERE ` + due + ` AND (crashes > 0 OR started_at IS NOT NULL))`

	// FOR UPDATE SKIP LOCKED: hai bản hỏi cùng lúc thì mỗi bản lấy những dòng bản kia không khoá,
	// thay vì đứng chờ rồi giành nhau cùng một dòng.
	acquireHealthy = `UPDATE siem.rule_state AS s
SET lease_owner = $3, lease_until = now() + interval '30 seconds', lease_epoch = s.lease_epoch + 1
FROM (SELECT rule_id FROM siem.rule_state
      WHERE ` + due + ` AND crashes = 0 AND started_at IS NULL
      ORDER BY next_run_at LIMIT $4
      FOR UPDATE SKIP LOCKED) AS d
WHERE s.rule_id = d.rule_id
RETURNING s.rule_id, s.lease_epoch, s.covered_until`
	// old.started_at là giá trị trước câu UPDATE (PostgreSQL 18).
	acquireSuspect = `UPDATE siem.rule_state AS s
SET lease_owner = $3, lease_until = now() + interval '30 seconds', lease_epoch = s.lease_epoch + 1,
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
    crashes = 0, timeouts = 0, last_error = NULL, last_ok_at = now()
WHERE rule_id = $1 AND lease_epoch = $2 AND covered_until = $3`
	releaseLease = `UPDATE siem.rule_state
SET lease_owner = NULL, lease_until = NULL, started_at = NULL, next_run_at = now() + $4::interval,
    last_error = coalesce(nullif($5, ''), last_error)
WHERE rule_id = $1 AND lease_epoch = $2 AND lease_owner = $3`
)

// split đổi danh sách luật thành hai mảng song song cho unnest.
func split(rules []RuleRef) (ids []string, versions []int32) {
	ids, versions = make([]string, len(rules)), make([]int32, len(rules))
	for i, r := range rules {
		ids[i], versions[i] = r.ID, r.Version
	}
	return ids, versions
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

// Marks đọc tuổi mốc.
func (s *PostgresState) Marks(ctx context.Context, ids []string) (map[string]time.Duration, error) {
	rows, err := s.db.Query(ctx, markAges, ids)
	if err != nil {
		return nil, fmt.Errorf("read marks: %w", err)
	}
	ages := map[string]time.Duration{}
	var id string
	var seconds float64
	if _, err := pgx.ForEachRow(rows, []any{&id, &seconds}, func() error {
		ages[id] = time.Duration(seconds * float64(time.Second))
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read marks: %w", err)
	}
	return ages, nil
}

// SuspectDue hỏi có luật nghi tới hạn không.
func (s *PostgresState) SuspectDue(ctx context.Context, rules []RuleRef) (bool, error) {
	ids, versions := split(rules)
	var found bool
	if err := s.db.QueryRow(ctx, suspectDue, ids, versions).Scan(&found); err != nil {
		return false, fmt.Errorf("look for suspect rules: %w", err)
	}
	return found, nil
}

// Acquire nhận luật lành.
func (s *PostgresState) Acquire(ctx context.Context, owner string, rules []RuleRef, limit int) ([]Lease, error) {
	ids, versions := split(rules)
	rows, err := s.db.Query(ctx, acquireHealthy, ids, versions, owner, limit)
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
	ids, versions := split(rules)
	l := Lease{Owner: owner}
	err := s.db.QueryRow(ctx, acquireSuspect, ids, versions, owner).Scan(&l.RuleID, &l.Epoch, &l.Mark, &l.Crashes, &l.Crashed)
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

// Commit dời mốc và nhả quyền. Hiện chỉ một câu; cảnh báo và khoảng hở vào cùng giao dịch ở đây.
func (s *PostgresState) Commit(ctx context.Context, l Lease, res Result, next time.Duration) (bool, error) {
	tag, err := s.db.Exec(ctx, commitMark, l.RuleID, l.Epoch, l.Mark, res.CoveredUntil, next)
	if err != nil {
		return false, fmt.Errorf("commit rule run: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// Release nhả quyền.
func (s *PostgresState) Release(ctx context.Context, l Lease, next time.Duration, lastError string) error {
	if _, err := s.db.Exec(ctx, releaseLease, l.RuleID, l.Epoch, l.Owner, next, lastError); err != nil {
		return fmt.Errorf("release lease: %w", err)
	}
	return nil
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
	allStatus = `SELECT rule_id, rule_version, covered_until, extract(epoch FROM now() - covered_until)::float8,
    last_ok_at, coalesce(last_error, ''), disabled_at, coalesce(lease_owner, '')
FROM siem.rule_state ORDER BY rule_id`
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
