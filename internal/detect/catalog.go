package detect

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/query"
)

// Bộ luật đang chạy nằm ở siem.rules cùng siem.rule_versions (LLD 09 mục 3.1). Bảng là sự thật: siemctl migrate up gieo
// những luật bảng chưa có, api sửa, "siemctl rule sync" đưa thư mục trong Git vào (sync.go), jobs đọc mỗi nhịp. Mọi câu
// SQL lên hai bảng này nằm trong tệp này và sync.go.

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

// ErrRuleExists là mã của luật mới đã có người dùng.
var ErrRuleExists = errors.New("a rule with this id already exists")

// ErrRuleRemoved là mã của một luật đã bị "rule sync -prune" gỡ: dòng và lịch sử của nó còn đó, nên mã không dùng lại được
// từ web.
var ErrRuleRemoved = errors.New(`a rule with this id was removed by "siemctl rule sync -prune": add its file again, or pick another id`)

// ModeError là lần đổi chế độ không có trong bảng chuyển (Mode.CanBecome).
type ModeError struct{ From, To Mode }

// Error nói chế độ đang có và chế độ không đổi sang được.
func (e *ModeError) Error() string {
	return fmt.Sprintf("a rule in %s mode cannot go to %s", e.From, e.To)
}

// Switch là một lần đổi chế độ đã ghi: từ chế độ From, ở phiên bản Change.From sang Change.To. Đổi sang chế độ đang có
// thì hai số phiên bản bằng nhau và không gì được ghi. Change là trường có tên, không nhúng: nó cũng có From, mà là số
// phiên bản.
type Switch struct {
	Change Change
	From   Mode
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
	Managed   bool   // do Git quản: web và REST chỉ cho xem
	// Realtime là cột realtime của bảng: luật tức thời do matcher chạy. Đứng ở bảng để biết loại cả khi bản đang chạy
	// không còn biên dịch được.
	Realtime bool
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
	// Luật đã gỡ không còn là luật đối với mọi người đọc: mọi câu đọc và sửa đều lọc removed_at.
	selectRules = `SELECT r.rule_id, r.version, r.mode, r.mode_since, r.resumed_at, r.updated_at, v.author, v.source, r.managed,
    r.realtime
FROM siem.rules r JOIN siem.rule_versions v ON v.rule_id = r.rule_id AND v.version = r.version WHERE r.removed_at IS NULL`
	insertVersion = `INSERT INTO siem.rule_versions (rule_id, version, source, author) VALUES ($1, $2, $3, $4)`
	// Luật gieo từ tệp đang chạy trước bản này, nên mọi cửa sổ vẫn được cảnh báo: mode_since là mốc 1970.
	seedRule = `INSERT INTO siem.rules (rule_id, version, mode, mode_since, realtime) VALUES ($1, $2, $3, 'epoch', $4)
ON CONFLICT (rule_id) DO NOTHING`
	// Điều kiện version = bản mới − 1 là khoá lạc quan: hai người cùng sửa thì người sau chờ khoá hàng, rồi thấy điều kiện
	// không còn đúng. NOT managed đứng ngay trong câu vì sync có thể nhận luật mà không tăng phiên bản.
	advanceRule = `UPDATE siem.rules SET version = $2, realtime = $3, updated_at = now()
WHERE rule_id = $1 AND version = $2 - 1 AND NOT managed AND removed_at IS NULL`
	currentVersion = `SELECT version, mode, managed FROM siem.rules WHERE rule_id = $1 AND removed_at IS NULL`
	createRule     = `INSERT INTO siem.rules (rule_id, version, mode, realtime) VALUES ($1, 1, $2, $3) ON CONFLICT (rule_id) DO NOTHING`
	ruleRemoved    = `SELECT removed_at IS NOT NULL FROM siem.rules WHERE rule_id = $1`
	// Đổi chế độ khoá hàng rồi mới đọc nguyên văn bằng câu riêng: nội dung mới tính từ bản đang chạy, nên không được để
	// ai đổi nó giữa chừng. Ghép hai bảng trong một câu FOR UPDATE thì người chờ khoá sẽ không thấy dòng phiên bản mới.
	lockRule      = `SELECT version, mode, managed FROM siem.rules WHERE rule_id = $1 AND removed_at IS NULL FOR UPDATE`
	versionSource = `SELECT source FROM siem.rule_versions WHERE rule_id = $1 AND version = $2`
	switchMode    = `UPDATE siem.rules SET version = $2, mode = $3, mode_since = now(),
    resumed_at = CASE WHEN $4 THEN now() ELSE resumed_at END, updated_at = now() WHERE rule_id = $1`
)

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
	rows, err := db.Query(ctx, selectRules+" AND r.rule_id = $1", id)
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
	err := row.Scan(&s.ID, &s.Version, &s.Mode, &s.ModeSince, &s.ResumedAt, &s.UpdatedAt, &s.Author, &s.Source, &s.Managed, &s.Realtime)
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
	before, err := countByKind(ctx, tx)
	if err != nil {
		return Seeded{}, err
	}
	for _, r := range rules {
		tag, err := tx.Exec(ctx, seedRule, r.ID, r.Version, r.Mode, r.Realtime)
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
		if errors.Is(err, ErrNoRule) {
			continue // đã bị "rule sync -prune" gỡ: gieo lại là làm trái lệnh gỡ
		}
		if err != nil {
			return Seeded{}, fmt.Errorf("seed rule %s: %w", r.ID, err)
		}
		if stored.Source != r.Source {
			out.Differing = append(out.Differing, Drift{ID: r.ID, File: r.File, Version: stored.Version})
		}
	}
	after, err := countByKind(ctx, tx)
	if err != nil {
		return Seeded{}, err
	}
	return out, after.exceeds(before)
}

// Save lưu data làm phiên bản kế của luật id trong giao dịch tx, do author sửa. data qua đúng phép kiểm của tệp luật,
// kể cả tests; id trong tệp phải là id, mode phải giữ nguyên (đổi chế độ là việc khác), và version phải bằng bản đang
// chạy cộng một. Người gọi đã kiểm quyền và ghi kiểm toán trong cùng tx.
//
// Lỗi: ErrNoRule, ErrManaged, *InvalidError, *VersionError, ErrTooManyRules (bản mới đổi loại luật mà loại kia đã đầy),
// hay lỗi của PostgreSQL. Có lỗi thì người gọi huỷ tx.
func Save(ctx context.Context, tx pgx.Tx, id string, data []byte, author string) (Change, error) {
	r, err := Parse(id+".yaml", data)
	if err != nil {
		return Change{}, &InvalidError{Err: err}
	}
	current, mode, err := editable(ctx, tx, id)
	if err != nil {
		return Change{}, err
	}
	var errs []error
	if r.ID != id {
		errs = append(errs, r.fieldError(id+".yaml", "id", fmt.Errorf("must be %q, the rule being edited", id)))
	}
	if string(r.Mode) != mode {
		errs = append(errs, r.fieldError(id+".yaml", "mode", fmt.Errorf("must stay %q: an edit does not change the mode", mode)))
	}
	if len(errs) > 0 {
		return Change{}, &InvalidError{Err: errors.Join(errs...)}
	}
	if int64(r.Version) != int64(current)+1 {
		return Change{}, &VersionError{Current: current}
	}
	before, err := countByKind(ctx, tx)
	if err != nil {
		return Change{}, err
	}
	tag, err := tx.Exec(ctx, advanceRule, id, r.Version, r.Realtime)
	if err != nil {
		return Change{}, fmt.Errorf("save rule: %w", err)
	}
	if tag.RowsAffected() != 1 {
		// Câu trên đã chờ khoá hàng: đọc lại để nói đúng vì sao nó không trúng.
		if current, _, err = editable(ctx, tx, id); err != nil {
			return Change{}, err
		}
		return Change{}, &VersionError{Current: current}
	}
	if _, err := tx.Exec(ctx, insertVersion, id, r.Version, r.Source, author); err != nil {
		return Change{}, fmt.Errorf("save rule version: %w", err)
	}
	after, err := countByKind(ctx, tx)
	if err != nil {
		return Change{}, err
	}
	return Change{From: current, To: r.Version}, after.exceeds(before)
}

// editable đọc bản đang chạy và chế độ của luật id cho một lần sửa từ web hay REST: ErrNoRule khi không có hay đã gỡ,
// ErrManaged khi Git đang quản.
func editable(ctx context.Context, tx pgx.Tx, id string) (version int32, mode string, err error) {
	var managed bool
	switch err := tx.QueryRow(ctx, currentVersion, id).Scan(&version, &mode, &managed); {
	case errors.Is(err, pgx.ErrNoRows):
		return 0, "", ErrNoRule
	case err != nil:
		return 0, "", fmt.Errorf("read rule: %w", err)
	case managed:
		return 0, "", ErrManaged
	}
	return version, mode, nil
}

// Create lưu data làm luật mới ở phiên bản 1 trong giao dịch tx, do author viết, và trả mã của nó. data qua đúng phép
// kiểm của tệp luật; version phải là 1 và mode là draft hay record: không luật nào kêu trước khi có người thấy nó ghi
// nhận được gì. Người gọi đã kiểm quyền và ghi kiểm toán trong cùng tx.
//
// Lỗi: *InvalidError, ErrRuleExists, ErrRuleRemoved, ErrTooManyRules, hay lỗi của PostgreSQL. Có lỗi thì người gọi huỷ tx.
func Create(ctx context.Context, tx pgx.Tx, data []byte, author string) (string, Mode, error) {
	const file = "rule.yaml"
	r, err := Parse(file, data)
	if err != nil {
		return "", "", &InvalidError{Err: err}
	}
	var errs []error
	if r.Version != 1 {
		errs = append(errs, r.fieldError(file, "version", errors.New("must be 1 for a new rule")))
	}
	if r.Mode != ModeDraft && r.Mode != ModeRecord {
		errs = append(errs, r.fieldError(file, "mode", errors.New("a new rule starts as draft or record")))
	}
	if len(errs) > 0 {
		return "", "", &InvalidError{Err: errors.Join(errs...)}
	}
	before, err := countByKind(ctx, tx)
	if err != nil {
		return "", "", err
	}
	tag, err := tx.Exec(ctx, createRule, r.ID, r.Mode, r.Realtime)
	if err != nil {
		return "", "", fmt.Errorf("create rule: %w", err)
	}
	if tag.RowsAffected() != 1 {
		var removed bool
		if err := tx.QueryRow(ctx, ruleRemoved, r.ID).Scan(&removed); err != nil {
			return "", "", fmt.Errorf("read rule: %w", err)
		}
		if removed {
			return "", "", ErrRuleRemoved
		}
		return "", "", ErrRuleExists
	}
	if _, err := tx.Exec(ctx, insertVersion, r.ID, 1, r.Source, author); err != nil {
		return "", "", fmt.Errorf("create rule version: %w", err)
	}
	after, err := countByKind(ctx, tx)
	if err != nil {
		return "", "", err
	}
	if err := after.exceeds(before); err != nil {
		return "", "", err
	}
	return r.ID, r.Mode, nil
}

// SetMode đổi chế độ của luật id sang to trong giao dịch tx. Đổi chế độ là một phiên bản mới, nguyên văn chỉ khác hai
// giá trị version và mode (xem rewrite). Bật lại từ nháp hay tạm dừng thì ghi resumed_at, để jobs không chạy bù.
// Người gọi đã kiểm quyền và ghi kiểm toán trong cùng tx.
//
// expect khác 0 là phiên bản người bấm đang nhìn: hàng đã khoá mà ở bản khác thì trả *VersionError, để nút "bật cảnh
// báo" trên một trang cũ không bật một câu truy vấn mà người bấm chưa đọc. 0 là không hỏi (REST).
//
// Lỗi: ErrNoRule, ErrManaged, *VersionError, *ModeError, *InvalidError (tệp không sửa tại chỗ được), ErrTooManyRules
// (bật thêm một luật tức thời khi đã đủ), hay lỗi của PostgreSQL.
func SetMode(ctx context.Context, tx pgx.Tx, id string, to Mode, expect int32, author string) (Switch, error) {
	var (
		current int32
		from    Mode
		managed bool
		source  string
	)
	switch err := tx.QueryRow(ctx, lockRule, id).Scan(&current, &from, &managed); {
	case errors.Is(err, pgx.ErrNoRows):
		return Switch{}, ErrNoRule
	case err != nil:
		return Switch{}, fmt.Errorf("read rule: %w", err)
	case managed:
		return Switch{}, ErrManaged
	}
	if expect != 0 && expect != current {
		return Switch{}, &VersionError{Current: current}
	}
	if from == to {
		return Switch{Change: Change{From: current, To: current}, From: from}, nil
	}
	if !from.CanBecome(to) {
		return Switch{}, &ModeError{From: from, To: to}
	}
	if err := tx.QueryRow(ctx, versionSource, id, current).Scan(&source); err != nil {
		return Switch{}, fmt.Errorf("read rule version: %w", err)
	}
	next := current + 1
	source, err := rewrite(source, next, to)
	if err != nil {
		return Switch{}, &InvalidError{Err: err}
	}
	resumed := !from.Runs() && to.Runs()
	before, err := countByKind(ctx, tx)
	if err != nil {
		return Switch{}, err
	}
	if _, err := tx.Exec(ctx, switchMode, id, next, to, resumed); err != nil {
		return Switch{}, fmt.Errorf("change rule mode: %w", err)
	}
	if _, err := tx.Exec(ctx, insertVersion, id, next, source, author); err != nil {
		return Switch{}, fmt.Errorf("save rule version: %w", err)
	}
	after, err := countByKind(ctx, tx)
	if err != nil {
		return Switch{}, err
	}
	return Switch{Change: Change{From: current, To: next}, From: from}, after.exceeds(before)
}

// Switched là một luật vừa được SwitchToAlert chuyển chế độ, kèm lần đổi để người gọi ghi kiểm toán.
type Switched struct {
	RuleID string
	Switch Switch
}

// SwitchToAlert đổi mọi luật đang "chỉ ghi nhận" mà đọc bảng tra table sang "cảnh báo", trong giao dịch tx. Dùng lúc bật
// một danh sách tải có ô "chuyển luật dùng danh sách này sang cảnh báo" (LLD 12 mục 3.11.2). Luật đang nháp hay tạm dừng
// giữ nguyên: ai đó đã cố ý để vậy. Luật do Git quản không sửa được ở đây, nên mã của chúng trả về ở managed để người
// gọi nói ra. Người gọi đã kiểm rules.publish và ghi một dòng kiểm toán cho mỗi luật trong switched, cùng tx.
func SwitchToAlert(ctx context.Context, tx pgx.Tx, table, author string) (switched []Switched, managed []string, err error) {
	rules, err := List(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	for _, stored := range rules {
		if Mode(stored.Mode) != ModeRecord {
			continue
		}
		rule := stored.Rule()
		if rule.Plan == nil || !slices.Contains(rule.Plan.TableNames(), table) {
			continue
		}
		if stored.Managed {
			managed = append(managed, stored.ID)
			continue
		}
		sw, err := SetMode(ctx, tx, stored.ID, ModeAlert, stored.Version, author)
		if err != nil {
			return nil, nil, fmt.Errorf("switch rule %s to alert: %w", stored.ID, err)
		}
		switched = append(switched, Switched{RuleID: stored.ID, Switch: sw})
	}
	return switched, managed, nil
}

// TableShapes đọc các bảng tra đang có, đủ để gắn thử một câu: tên bảng, tên cột và số bản, không cần dữ liệu. detect
// không import gói bảng tra, nên app đưa hàm này vào.
type TableShapes func(ctx context.Context) (query.Tables, error)

// Loader đọc bộ luật đang chạy cho jobs và biên dịch mỗi phiên bản một lần. Không dùng đồng thời được.
type Loader struct {
	db       DB
	tables   TableShapes     // nil: không gắn thử bảng tra
	compiled map[string]Rule // khoá "mã@bản"
}

// NewLoader đọc qua db, đăng nhập bằng siem_app.
func NewLoader(db DB) *Loader { return &Loader{db: db} }

// WithTables đặt nơi đọc bảng tra và trả chính l. Có nó thì luật tức thời tra một bảng không có, hay một cột bản đang
// chạy không còn, được trả về ở dạng hỏng: matcher bỏ đúng luật đó, và đây là chỗ người vận hành được báo (LLD 12 mục
// 3.10.4).
func (l *Loader) WithTables(tables TableShapes) *Loader {
	l.tables = tables
	return l
}

// Load trả mọi luật theo mã, chế độ và hai mốc lấy từ bảng. Một phiên bản không biên dịch được, hay không gắn được với
// bảng tra đang có, thì riêng nó mang Broken; các luật khác vẫn chạy. Lỗi trả về chỉ là lỗi đọc database.
func (l *Loader) Load(ctx context.Context) ([]Rule, error) {
	stored, err := List(ctx, l.db)
	if err != nil {
		return nil, err
	}
	out := make([]Rule, len(stored))
	// Chỉ giữ bản đang chạy, để bộ nhớ không lớn theo số lần sửa.
	compiled := make(map[string]Rule, len(stored))
	var tables query.Tables // đọc khi gặp luật đầu tiên cần nó, một lần cho cả lượt
	for i, s := range stored {
		key := s.ID + "@" + strconv.Itoa(int(s.Version))
		r, ok := l.compiled[key]
		if !ok {
			r = compile(s)
		}
		compiled[key] = r
		// Bảng là sự thật, kể cả khi YAML của một phiên bản cũ ghi khác.
		r.Mode, r.ModeSince, r.Realtime = Mode(s.Mode), s.ModeSince, s.Realtime
		if s.ResumedAt != nil {
			r.ResumedAt = *s.ResumedAt
		}
		// Gắn thử lại ở mỗi lượt, không nhớ kết quả: bảng đổi mà luật không đổi.
		if l.tables != nil && r.Realtime && r.Mode.Runs() && r.Broken == nil && len(r.Plan.TableNames()) > 0 {
			if tables == nil {
				if tables, err = l.tables(ctx); err != nil {
					return nil, fmt.Errorf("read lookup tables for the rules: %w", err)
				}
			}
			if _, err := r.Plan.Bind(tables); err != nil {
				r.Broken, r.Every = fmt.Errorf("lookup tables: %w", err), time.Minute
			}
		}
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
