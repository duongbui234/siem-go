package detect

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// Bộ luật đang chạy nằm ở siem.rules cùng siem.rule_versions (LLD 09 mục 3.1). Tệp chỉ là hạt giống: siemctl migrate up
// gieo những luật bảng chưa có, api sửa, jobs đọc mỗi nhịp. Mọi câu SQL lên hai bảng này nằm trong tệp này.

// ErrNoRule là không có luật mang mã đó.
var ErrNoRule = errors.New("no such rule")

// InvalidError là tệp gửi lên không dùng được; lỗi bên trong là mọi chỗ sai, phần lớn là *FieldError. Tách kiểu này ra
// để người gọi trả 400 chứ không lẫn với lỗi của database.
type InvalidError struct{ Err error }

// Error trả mọi chỗ sai, mỗi chỗ một dòng.
func (e *InvalidError) Error() string { return e.Err.Error() }

// Unwrap trả lỗi bên trong.
func (e *InvalidError) Unwrap() error { return e.Err }

// VersionError là tệp gửi lên không phải phiên bản kế của bản đang chạy: người khác vừa sửa, hay người gửi quên tăng
// version. Không gì được ghi.
type VersionError struct{ Current int32 }

// Error nói bản đang chạy và version phải gửi.
func (e *VersionError) Error() string {
	return fmt.Sprintf("the rule is at version %d: read it again and send version %d", e.Current, e.Current+1)
}

// Stored là một luật như bảng giữ nó.
type Stored struct {
	ID        string
	Version   int32  // phiên bản đang chạy
	Mode      string // "draft", "record", "alert" hay "paused"
	ModeSince time.Time
	ResumedAt *time.Time // nil: chưa bật lại lần nào
	UpdatedAt time.Time
	Author    string // người lưu phiên bản đang chạy
	Source    string // YAML nguyên văn của phiên bản đang chạy
}

// Rule đọc phiên bản đang chạy thành luật, không chạy tests; bản không biên dịch được thì có Broken.
func (s Stored) Rule() Rule { return compile(s) }

// Revision là một phiên bản đã lưu.
type Revision struct {
	Version   int32
	Author    string
	Source    string
	CreatedAt time.Time
}

// Change là một lần sửa đã ghi: từ phiên bản From sang To.
type Change struct{ From, To int32 }

// Seeded là kết quả của một lần gieo.
type Seeded struct {
	Added     []Rule // luật vừa chèn
	Differing []Drift
}

// Drift là một tệp khác bản đang chạy của cùng luật: bảng là sự thật, tệp chỉ được nhắc tới.
type Drift struct {
	ID, File string
	Version  int32 // phiên bản đang chạy trong bảng
}

// seedAuthor là người lưu của phiên bản gieo từ tệp.
const seedAuthor = "siemctl"

const (
	selectRules = `SELECT r.rule_id, r.version, r.mode, r.mode_since, r.resumed_at, r.updated_at, v.author, v.source
FROM siem.rules r JOIN siem.rule_versions v ON v.rule_id = r.rule_id AND v.version = r.version`
	insertVersion = `INSERT INTO siem.rule_versions (rule_id, version, source, author) VALUES ($1, $2, $3, $4)`
	// Luật gieo từ tệp đang chạy trước bản này, nên mọi cửa sổ vẫn được cảnh báo: mode_since là mốc 1970.
	seedRule = `INSERT INTO siem.rules (rule_id, version, mode, mode_since) VALUES ($1, $2, $3, 'epoch')
ON CONFLICT (rule_id) DO NOTHING`
	// Điều kiện version = bản mới − 1 là khoá lạc quan: hai người cùng sửa thì người sau chờ khoá hàng, rồi thấy điều kiện
	// không còn đúng.
	advanceRule    = `UPDATE siem.rules SET version = $2, updated_at = now() WHERE rule_id = $1 AND version = $2 - 1`
	currentVersion = `SELECT version, mode FROM siem.rules WHERE rule_id = $1`
)

// mode trả tên chế độ của một luật đọc từ tệp.
func (r Rule) mode() string {
	if r.Paused {
		return "paused"
	}
	return "alert"
}

// List trả mọi luật theo mã, mỗi luật ở phiên bản đang chạy. db đăng nhập bằng siem_app hay siem_api.
func List(ctx context.Context, db DB) ([]Stored, error) {
	rows, err := db.Query(ctx, selectRules+" ORDER BY r.rule_id")
	if err != nil {
		return nil, fmt.Errorf("read rules: %w", err)
	}
	out, err := pgx.CollectRows(rows, scanStored)
	if err != nil {
		return nil, fmt.Errorf("read rules: %w", err)
	}
	return out, nil
}

// Get trả luật mã id, hay ErrNoRule.
func Get(ctx context.Context, db DB, id string) (Stored, error) {
	rows, err := db.Query(ctx, selectRules+" WHERE r.rule_id = $1", id)
	if err != nil {
		return Stored{}, fmt.Errorf("read rule: %w", err)
	}
	out, err := pgx.CollectExactlyOneRow(rows, scanStored)
	if errors.Is(err, pgx.ErrNoRows) {
		return Stored{}, ErrNoRule
	}
	if err != nil {
		return Stored{}, fmt.Errorf("read rule: %w", err)
	}
	return out, nil
}

// scanStored đọc một dòng của selectRules.
func scanStored(row pgx.CollectableRow) (Stored, error) {
	var s Stored
	err := row.Scan(&s.ID, &s.Version, &s.Mode, &s.ModeSince, &s.ResumedAt, &s.UpdatedAt, &s.Author, &s.Source)
	return s, err
}

// Revisions trả mọi phiên bản của luật id, mới nhất trước. Luật không có thì trả danh sách rỗng.
func Revisions(ctx context.Context, db DB, id string) ([]Revision, error) {
	rows, err := db.Query(ctx,
		`SELECT version, author, source, created_at FROM siem.rule_versions WHERE rule_id = $1 ORDER BY version DESC`, id)
	if err != nil {
		return nil, fmt.Errorf("read rule versions: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Revision, error) {
		var v Revision
		return v, row.Scan(&v.Version, &v.Author, &v.Source, &v.CreatedAt)
	})
	if err != nil {
		return nil, fmt.Errorf("read rule versions: %w", err)
	}
	return out, nil
}

// Seed chèn vào tx những luật trong rules (từ LoadDir) mà bảng chưa có mã; luật đã có thì không đụng, và được kể trong
// Differing khi tệp khác bản đang chạy. Chạy lại không đổi gì. Quá trần số luật là lỗi, và người gọi huỷ tx. Chỉ
// siemctl gọi, bằng tài khoản quản trị.
func Seed(ctx context.Context, tx pgx.Tx, rules []Rule) (Seeded, error) {
	var out Seeded
	for _, r := range rules {
		tag, err := tx.Exec(ctx, seedRule, r.ID, r.Version, r.mode())
		if err != nil {
			return Seeded{}, fmt.Errorf("seed rule %s: %w", r.ID, err)
		}
		if tag.RowsAffected() == 1 {
			if _, err := tx.Exec(ctx, insertVersion, r.ID, r.Version, r.Source, seedAuthor); err != nil {
				return Seeded{}, fmt.Errorf("seed rule %s: %w", r.ID, err)
			}
			out.Added = append(out.Added, r)
			continue
		}
		stored, err := Get(ctx, tx, r.ID)
		if err != nil {
			return Seeded{}, fmt.Errorf("seed rule %s: %w", r.ID, err)
		}
		if stored.Source != r.Source {
			out.Differing = append(out.Differing, Drift{ID: r.ID, File: r.File, Version: stored.Version})
		}
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM siem.rules`).Scan(&n); err != nil {
		return Seeded{}, fmt.Errorf("count rules: %w", err)
	}
	if n > maxRules {
		return Seeded{}, fmt.Errorf("more than %d rules", maxRules)
	}
	return out, nil
}

// Save lưu data làm phiên bản kế của luật id trong giao dịch tx, do author sửa. data qua đúng phép kiểm của tệp luật,
// kể cả tests; id trong tệp phải là id, mode phải giữ nguyên (đổi chế độ là việc khác), và version phải bằng bản đang
// chạy cộng một. Người gọi đã kiểm quyền và ghi kiểm toán trong cùng tx.
//
// Lỗi: ErrNoRule, *InvalidError, *VersionError, hay lỗi của PostgreSQL. Có lỗi thì người gọi huỷ tx.
func Save(ctx context.Context, tx pgx.Tx, id string, data []byte, author string) (Change, error) {
	r, err := Parse(id+".yaml", data)
	if err != nil {
		return Change{}, &InvalidError{Err: err}
	}
	var (
		current int32
		mode    string
	)
	switch err := tx.QueryRow(ctx, currentVersion, id).Scan(&current, &mode); {
	case errors.Is(err, pgx.ErrNoRows):
		return Change{}, ErrNoRule
	case err != nil:
		return Change{}, fmt.Errorf("read rule: %w", err)
	}
	var errs []error
	if r.ID != id {
		errs = append(errs, r.fieldError(id+".yaml", "id", fmt.Errorf("must be %q, the rule being edited", id)))
	}
	if r.mode() != mode {
		errs = append(errs, r.fieldError(id+".yaml", "mode", fmt.Errorf("must stay %q: an edit does not change the mode", mode)))
	}
	if len(errs) > 0 {
		return Change{}, &InvalidError{Err: errors.Join(errs...)}
	}
	if int64(r.Version) != int64(current)+1 {
		return Change{}, &VersionError{Current: current}
	}
	tag, err := tx.Exec(ctx, advanceRule, id, r.Version)
	if err != nil {
		return Change{}, fmt.Errorf("save rule: %w", err)
	}
	if tag.RowsAffected() != 1 {
		if err := tx.QueryRow(ctx, currentVersion, id).Scan(&current, &mode); err != nil {
			return Change{}, fmt.Errorf("read rule: %w", err)
		}
		return Change{}, &VersionError{Current: current}
	}
	if _, err := tx.Exec(ctx, insertVersion, id, r.Version, r.Source, author); err != nil {
		return Change{}, fmt.Errorf("save rule version: %w", err)
	}
	return Change{From: current, To: r.Version}, nil
}

// Loader đọc bộ luật đang chạy cho jobs và biên dịch mỗi phiên bản một lần. Không dùng đồng thời được.
type Loader struct {
	db       DB
	compiled map[string]Rule // khoá "mã@bản"
}

// NewLoader đọc qua db, đăng nhập bằng siem_app.
func NewLoader(db DB) *Loader { return &Loader{db: db} }

// Load trả mọi luật theo mã. Luật ở chế độ nháp hay tạm dừng có Paused. Một phiên bản không biên dịch được thì riêng nó
// mang Broken; các luật khác vẫn chạy. Lỗi trả về chỉ là lỗi đọc database.
func (l *Loader) Load(ctx context.Context) ([]Rule, error) {
	stored, err := List(ctx, l.db)
	if err != nil {
		return nil, err
	}
	out := make([]Rule, len(stored))
	// Chỉ giữ bản đang chạy, để bộ nhớ không lớn theo số lần sửa.
	compiled := make(map[string]Rule, len(stored))
	for i, s := range stored {
		key := s.ID + "@" + strconv.Itoa(int(s.Version))
		r, ok := l.compiled[key]
		if !ok {
			r = compile(s)
		}
		compiled[key] = r
		r.Paused = s.Mode == "draft" || s.Mode == "paused"
		out[i] = r
	}
	l.compiled = compiled
	return out, nil
}

// compile đọc phiên bản đang chạy của s mà không chạy tests. Không đọc được thì trả luật hỏng: vẫn có mã, số bản và
// một chu kỳ để vòng lập lịch ghi lỗi của nó.
func compile(s Stored) Rule {
	r, err := parse(s.ID+".yaml", []byte(s.Source), false)
	if err == nil && (r.ID != s.ID || r.Version != s.Version) {
		err = errors.New("the stored source names another rule or version")
	}
	if err != nil {
		return Rule{ID: s.ID, Version: s.Version, Name: s.ID, Every: time.Minute, Source: s.Source, Broken: err}
	}
	return r
}
