package detect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Giữ luật trong Git (LLD 11c mục 3.5, ADR-0034): "siemctl rule diff" và "rule sync" đưa một thư mục tệp vào bảng luật.
// Phép so là hàm thuần planSync, chung cho cả hai lệnh, nên thứ diff in ra đúng là thứ sync sẽ làm. Luật sync đã nhận
// được đánh dấu managed: hai đường ghi của web và REST (Save, SetMode) từ chối nó. Người gọi ghi kiểm toán.

// ErrManaged là luật đang do Git quản: web và REST chỉ cho xem.
var ErrManaged = errors.New(`this rule is kept in Git: change its file and run "siemctl rule sync", or hand it back to the web with "siemctl rule release"`)

// errSyncRace là một luật xuất hiện giữa lúc sync đọc bảng và lúc nó chèn. Không gì được ghi.
var errSyncRace = errors.New("a rule appeared while syncing: run the command again")

// syncLock là khoá advisory để hai lần sync không chạy đè nhau: khoá hàng không chặn được hai bên cùng chèn vào một
// bảng rỗng. Byte là "siem" "rule".
const syncLock int64 = 0x7369656d_72756c65

const (
	// lockAllRules khoá mọi hàng trước khi đọc, bằng câu riêng: ở READ COMMITTED câu đọc đi sau thấy đúng bản đã nằm sau
	// khoá, còn gộp FOR UPDATE vào câu ghép hai bảng thì không thấy dòng phiên bản người khác vừa thêm.
	lockAllRules = `SELECT 1 FROM siem.rules ORDER BY rule_id FOR UPDATE`
	syncRows     = `SELECT r.rule_id, r.version, r.mode, r.managed, r.removed_at IS NOT NULL, v.source, r.realtime
FROM siem.rules r JOIN siem.rule_versions v ON v.rule_id = r.rule_id AND v.version = r.version ORDER BY r.rule_id`
	syncInsert = `INSERT INTO siem.rules (rule_id, version, mode, managed, realtime) VALUES ($1, $2, $3, true, $4)
ON CONFLICT (rule_id) DO NOTHING`
	// Biểu thức bên phải của SET đọc giá trị cũ, nên mode_since và updated_at chỉ đổi khi chế độ hay phiên bản đổi.
	syncUpdate = `UPDATE siem.rules SET version = $2, mode = $3, managed = true, realtime = $5,
    mode_since = CASE WHEN mode = $3 THEN mode_since ELSE now() END,
    resumed_at = CASE WHEN $4 THEN now() ELSE resumed_at END,
    updated_at = CASE WHEN version = $2 THEN updated_at ELSE now() END WHERE rule_id = $1`
	// Sống lại: mode_since và resumed_at là bây giờ, nên jobs không chạy bù quãng luật đã bị gỡ.
	syncRevive = `UPDATE siem.rules SET version = $2, mode = $3, managed = true, realtime = $4, removed_at = NULL, mode_since = now(),
    resumed_at = now(), updated_at = now() WHERE rule_id = $1`
	syncRemove  = `UPDATE siem.rules SET removed_at = now(), updated_at = now() WHERE rule_id = $1`
	syncRelease = `UPDATE siem.rules SET managed = false WHERE rule_id = $1 AND managed AND removed_at IS NULL`
)

// SyncKind là việc rule sync làm với một luật.
type SyncKind string

// Các việc của rule sync.
const (
	SyncAdd     SyncKind = "add"     // luật mới
	SyncRevive  SyncKind = "revive"  // luật đã gỡ có tệp trở lại
	SyncManage  SyncKind = "manage"  // Git nhận một luật đang có, kèm nội dung của tệp nếu khác
	SyncUpdate  SyncKind = "update"  // phiên bản mới: nội dung đổi, hay người viết tăng version
	SyncMode    SyncKind = "mode"    // chỉ đổi chế độ
	SyncRemove  SyncKind = "remove"  // không còn tệp và có -prune
	SyncRelease SyncKind = "release" // luật đi kèm không còn tệp và có -prune: trả về cho web
)

// SyncChange là một luật sẽ đổi.
type SyncChange struct {
	Kind SyncKind
	ID   string
	File string // rỗng với remove và release
	// Version bằng PreviousVersion là không thêm phiên bản nào. PreviousVersion 0 là luật chưa có.
	Version, PreviousVersion int32
	Mode, PreviousMode       Mode
	Source, Previous         string // nguyên văn sau và trước; Previous rỗng khi luật chưa có
	SHA256                   string // của tệp trên đĩa, cho kiểm toán; rỗng khi không có tệp

	resumed  bool // bật lại từ nháp hay tạm dừng: ghi resumed_at để jobs không chạy bù
	realtime bool // kind của tệp, ghi vào cột realtime
}

// SyncPlan là việc rule sync sẽ làm (hay đã làm).
type SyncPlan struct {
	Changes []SyncChange // theo thứ tự tệp, rồi tới luật không còn tệp theo mã
	Kept    []string     // luật do Git quản không còn tệp, được giữ vì không có -prune
}

// SyncOptions là lựa chọn của một lần so hay ghi.
type SyncOptions struct {
	Prune bool // gỡ luật do Git quản không còn tệp
	// Shipped là nguyên văn của các luật đi kèm binary theo mã: nội dung của chúng không sửa tại chỗ (ADR-0032).
	Shipped map[string]string
}

// RefusedError là các chỗ rule sync không chịu làm, mỗi chỗ một dòng. Có lỗi này thì không gì được ghi.
type RefusedError struct{ Err error }

// Error trả mọi chỗ bị từ chối.
func (e *RefusedError) Error() string { return e.Err.Error() }

// Unwrap trả các lỗi bên trong.
func (e *RefusedError) Unwrap() error { return e.Err }

// syncRow là một luật như bảng giữ nó, kể cả luật đã gỡ.
type syncRow struct {
	ID               string
	Version          int32
	Mode             Mode
	Managed, Removed bool
	Source           string
	Realtime         bool
}

// readSyncRows đọc mọi luật theo mã cho planSync.
func readSyncRows(ctx context.Context, db DB) ([]syncRow, error) {
	rows, err := db.Query(ctx, syncRows)
	if err != nil {
		return nil, fmt.Errorf("read rules: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (syncRow, error) {
		var r syncRow
		return r, row.Scan(&r.ID, &r.Version, &r.Mode, &r.Managed, &r.Removed, &r.Source, &r.Realtime)
	})
	if err != nil {
		return nil, fmt.Errorf("read rules: %w", err)
	}
	return out, nil
}

// DiffSync trả việc Sync sẽ làm với files mà không ghi và không khoá gì. files là luật đã qua Check. Lỗi *RefusedError
// đi cùng phần kế hoạch làm được, để người xem thấy cả hai.
func DiffSync(ctx context.Context, db DB, files []Rule, opts SyncOptions) (SyncPlan, error) {
	rows, err := readSyncRows(ctx, db)
	if err != nil {
		return SyncPlan{}, err
	}
	return planSync(files, rows, opts)
}

// Sync đưa files (đã qua Check) vào bảng luật trong giao dịch tx, người lưu mỗi phiên bản mới là author. Tất cả hoặc
// không gì: có một chỗ bị từ chối thì trả *RefusedError và chưa ghi dòng nào. Chạy lại với cùng tệp thì không đổi gì.
// tx phải ở READ COMMITTED và đăng nhập bằng tài khoản quản trị; lỗi thì người gọi huỷ tx. Người gọi ghi một dòng kiểm
// toán cho mỗi SyncChange trong cùng tx.
//
// Sync khoá mọi hàng luật tới khi tx xong: người đang lưu trên web phải chờ, rồi thấy luật đã sang bản khác hay đã do
// Git quản.
func Sync(ctx context.Context, tx pgx.Tx, files []Rule, author string, opts SyncOptions) (SyncPlan, error) {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", syncLock); err != nil {
		return SyncPlan{}, fmt.Errorf("lock the rules: %w", err)
	}
	if _, err := tx.Exec(ctx, lockAllRules); err != nil {
		return SyncPlan{}, fmt.Errorf("lock the rules: %w", err)
	}
	rows, err := readSyncRows(ctx, tx)
	if err != nil {
		return SyncPlan{}, err
	}
	plan, err := planSync(files, rows, opts)
	if err != nil {
		return SyncPlan{}, err
	}
	for _, c := range plan.Changes {
		if err := applyChange(ctx, tx, c, author); err != nil {
			return SyncPlan{}, fmt.Errorf("sync rule %s: %w", c.ID, err)
		}
	}
	return plan, nil
}

// applyChange ghi một việc của kế hoạch, hàng đã bị khoá.
func applyChange(ctx context.Context, tx pgx.Tx, c SyncChange, author string) error {
	var err error
	switch c.Kind {
	case SyncAdd:
		tag, insertErr := tx.Exec(ctx, syncInsert, c.ID, c.Version, c.Mode, c.realtime)
		if err = insertErr; err == nil && tag.RowsAffected() != 1 {
			err = errSyncRace
		}
	case SyncRevive:
		_, err = tx.Exec(ctx, syncRevive, c.ID, c.Version, c.Mode, c.realtime)
	case SyncManage, SyncUpdate, SyncMode:
		_, err = tx.Exec(ctx, syncUpdate, c.ID, c.Version, c.Mode, c.resumed, c.realtime)
	case SyncRemove:
		_, err = tx.Exec(ctx, syncRemove, c.ID)
	case SyncRelease:
		_, err = tx.Exec(ctx, syncRelease, c.ID)
	}
	if err != nil || c.Version == c.PreviousVersion {
		return err
	}
	_, err = tx.Exec(ctx, insertVersion, c.ID, c.Version, c.Source, author)
	return err
}

// Release trả luật id về cho web: bỏ dấu "do Git quản". released false là luật vốn không do Git quản. Cần nó vì luật do
// Git quản không tạm dừng được trên web, mà kho Git có thể ở xa người đang trực. Lỗi ErrNoRule khi không có luật.
func Release(ctx context.Context, tx pgx.Tx, id string) (released bool, err error) {
	tag, err := tx.Exec(ctx, syncRelease, id)
	if err != nil {
		return false, fmt.Errorf("release rule: %w", err)
	}
	if tag.RowsAffected() == 1 {
		return true, nil
	}
	if _, err := Get(ctx, tx, id); err != nil {
		return false, err
	}
	return false, nil
}

// planSync so các tệp files với bảng rows (theo mã), theo bảng của LLD 11c mục 3.5. Hàm thuần: không đọc đồng hồ, không
// chạm database, nên bảng trường hợp được thử trực tiếp. Lỗi là *RefusedError mang mọi chỗ sai; kế hoạch trả kèm chỉ
// gồm những việc làm được, cho diff in ra, và Sync không được ghi nó.
func planSync(files []Rule, rows []syncRow, opts SyncOptions) (SyncPlan, error) {
	byID := make(map[string]syncRow, len(rows))
	var before ruleCounts
	for _, row := range rows {
		byID[row.ID] = row
		if !row.Removed {
			before.add(row.Realtime, row.Mode, 1)
		}
	}
	after := before // số luật sau khi kế hoạch được ghi
	var (
		plan     SyncPlan
		problems []error
	)
	inFiles := make(map[string]bool, len(files))
	for _, r := range files {
		inFiles[r.ID] = true
		row, exists := byID[r.ID]
		shipped, isShipped := opts.Shipped[r.ID]
		// Giữ nguyên bản trong bảng cũng được: bản đó có thể là bản cũ của luật đi kèm, hay bản đã sửa từ trước.
		asStored := exists && sameContent(r.Source, row.Source)
		if isShipped && !asStored && !sameContent(r.Source, shipped) {
			problems = append(problems, r.fieldError(r.File, "id", fmt.Errorf(
				"%q ships with siem-go, so only its mode can be changed here: to change what it detects, copy it to a file with another id", r.ID)))
			continue
		}
		change, err := planRule(r, row, exists)
		if err != nil {
			problems = append(problems, err)
			continue
		}
		if change == nil {
			continue
		}
		if exists && !row.Removed {
			after.add(row.Realtime, row.Mode, -1)
		}
		after.add(r.Realtime, r.Mode, 1)
		plan.Changes = append(plan.Changes, *change)
	}
	for _, row := range rows {
		if row.Removed || !row.Managed || inFiles[row.ID] {
			continue
		}
		if !opts.Prune {
			plan.Kept = append(plan.Kept, row.ID)
			continue
		}
		kind := SyncRemove
		// Luật đi kèm không bao giờ bị gỡ: xoá tệp của nó trong Git chỉ có nghĩa là thôi giữ nó trong Git.
		if _, ok := opts.Shipped[row.ID]; ok {
			kind = SyncRelease
		} else {
			after.add(row.Realtime, row.Mode, -1)
		}
		plan.Changes = append(plan.Changes, SyncChange{
			Kind: kind, ID: row.ID, Version: row.Version, PreviousVersion: row.Version,
			Mode: row.Mode, PreviousMode: row.Mode, Previous: row.Source,
		})
	}
	if err := after.exceeds(before); err != nil {
		problems = append(problems, err)
	}
	if len(problems) > 0 {
		return plan, &RefusedError{Err: errors.Join(problems...)}
	}
	return plan, nil
}

// planRule so tệp r với dòng row cùng mã (exists false là chưa có). Trả nil, nil khi không có gì phải làm, hay
// *FieldError khi sync không chịu làm.
func planRule(r Rule, row syncRow, exists bool) (*SyncChange, error) {
	refuse := func(key, format string, args ...any) (*SyncChange, error) {
		return nil, r.fieldError(r.File, key, fmt.Errorf(format, args...))
	}
	sum := sha256.Sum256([]byte(r.Source))
	c := &SyncChange{ID: r.ID, File: r.File, Mode: r.Mode, SHA256: hex.EncodeToString(sum[:]), realtime: r.Realtime}
	if exists {
		c.PreviousVersion, c.PreviousMode, c.Previous = row.Version, row.Mode, row.Source
	}
	// Luật vào bảng lần đầu, hay trở lại, thì không kêu trước khi có người thấy nó ghi nhận gì.
	if (!exists || row.Removed) && r.Mode != ModeRecord && r.Mode != ModeDraft {
		return refuse("mode", "a new rule starts as draft or record: sync it, look at what it records, then change the mode")
	}
	switch {
	case !exists:
		c.Kind, c.Version = SyncAdd, r.Version
	case row.Removed:
		c.Kind, c.Version, c.resumed = SyncRevive, max(row.Version+1, r.Version), true
	default:
		changed, switched, bumped := !sameContent(r.Source, row.Source), r.Mode != row.Mode, r.Version > row.Version
		switch {
		case !row.Managed && switched:
			return refuse("mode", "the running rule is in %s mode: write that mode here to hand the rule to Git, then change it", row.Mode)
		case !row.Managed:
			c.Kind = SyncManage
		case !changed && !switched && !bumped:
			return nil, nil
		case switched && !row.Mode.CanBecome(r.Mode):
			return refuse("mode", "a rule in %s mode cannot go to %s", row.Mode, r.Mode)
		case switched && !changed && !bumped:
			c.Kind = SyncMode
		default:
			c.Kind = SyncUpdate
		}
		c.Version = row.Version
		if changed || switched || bumped {
			// Người viết không phải tự tăng số: tăng cho họ, và chỉ lấy số của tệp khi nó lớn hơn.
			c.Version = max(row.Version+1, r.Version)
		}
		c.resumed = switched && !row.Mode.Runs() && r.Mode.Runs()
		if c.Version == row.Version {
			c.Source = row.Source
			return c, nil
		}
	}
	c.Source = r.Source
	if c.Version != r.Version {
		source, err := rewrite(r.Source, c.Version, r.Mode)
		if err != nil {
			return refuse("version", "%w", err)
		}
		c.Source = source
	}
	return c, nil
}

// sameContent cho biết hai nguyên văn có cùng một luật không, không kể giá trị version, mode và kiểu xuống dòng. Hai giá
// trị đó được so riêng: chúng đổi mỗi lần bật tắt. Bản không sửa tại chỗ được thì so nguyên văn.
func sameContent(a, b string) bool { return normalized(a) == normalized(b) }

// normalized trả nguyên văn với version và mode đặt về cùng một giá trị và xuống dòng là LF, chỉ để so trong
// sameContent: kết quả không bao giờ được lưu.
func normalized(source string) string {
	if out, err := rewrite(source, 1, ModeDraft); err == nil {
		source = out
	}
	return strings.ReplaceAll(source, "\r\n", "\n")
}
