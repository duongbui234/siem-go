package auth

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Người và vai trò trong PostgreSQL (LLD 07 mục 3.3, 3.5, 4). siemctl gọi các hàm đổi bằng tài khoản quản trị; trang
// quản trị gọi qua Directory (directory.go) bằng siem_api, kèm luật "không cấp thứ mình không có". Phiên đăng nhập ở
// session.go.

// MaxRoleSources là số nguồn tối đa của một vai trò. Danh sách này đi vào mọi câu đọc cảnh báo của người mang nó.
const MaxRoleSources = 500

// Lỗi canh gác của Store. Lỗi trả về bọc chúng, có khi kèm lời nói rõ hơn.
var (
	ErrExists         = errors.New("already exists")
	ErrNotFound       = errors.New("no such user")
	ErrUnknownRole    = errors.New("no such role")
	ErrBadName        = errors.New("name not accepted")
	ErrBuiltinRole    = errors.New("built-in roles cannot be changed")
	ErrLastAdmin      = errors.New("this is the last active admin")
	ErrUnknownSource  = errors.New("no such source")
	ErrTooManySources = errors.New("too many sources for one role")
)

// DB là phần của *pgx.Conn, *pgxpool.Pool và pgx.Tx mà Store dùng. Đưa một giao dịch thì giao dịch riêng của Store
// thành savepoint, nên thay đổi đi cùng dòng kiểm toán của người gọi.
type DB interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// Store đọc và ghi người và vai trò. Dùng được từ nhiều goroutine khi db của nó dùng được (pool thì được). Mọi hàm
// chặn tới khi PostgreSQL trả lời hay ctx huỷ.
type Store struct{ db DB }

// NewStore trả Store trên db.
func NewStore(db DB) *Store { return &Store{db: db} }

// User là một người, không kèm băm mật khẩu: không chỗ nào cần in hay trả nó ra.
type User struct {
	ID           uuid.UUID
	Login        string
	Role         string
	Disabled     bool
	FailedLogins int       // số lần đăng nhập sai liên tiếp
	RetryAt      time.Time // zero khi không phải chờ
	CreatedAt    time.Time
	// MustChangePassword là mật khẩu đang dùng do người khác đặt và phải đổi ở lần đăng nhập tới; PasswordExpiresAt là
	// lúc mật khẩu đó thôi dùng được (zero khi không có hạn).
	MustChangePassword bool
	PasswordExpiresAt  time.Time
	HasTOTP            bool // đã đăng ký mã hai lớp
	Emergency          bool // tài khoản khẩn cấp (emergency.go)
	Linked             bool // đã nối với một danh tính của nhà cung cấp (link.go)
	// NoSecondFactor là người này, ở lượt này, chưa có lớp thứ hai nào: không có mã TOTP và phiên cũng không qua lớp
	// hai ở nơi khác. Chỉ chỗ dựng Principal từ phiên hay khoá đặt; UserPrincipal dùng nó.
	NoSecondFactor bool
}

// loginPattern chép đúng ràng buộc users_login_check, để tên sai bị từ chối trước khi bắt người ta gõ mật khẩu.
var loginPattern = regexp.MustCompile(`^[a-z][a-z0-9._-]{1,63}$`)

// NormaliseLogin đưa tên đăng nhập người dùng gõ về dạng lưu: bỏ khoảng trắng hai đầu, chữ thường. Mọi chỗ nhận tên
// đều đi qua đây, nên "Truc-1 " và "truc-1" là một người.
func NormaliseLogin(login string) string { return strings.ToLower(strings.TrimSpace(login)) }

// CheckLogin cho biết login (đã chuẩn hoá) có đặt được cho người mới không. Lỗi bọc ErrBadName. "unknown" bị cấm vì
// kiểm toán ghi chữ đó cho tên không có thật.
func CheckLogin(login string) error {
	if !loginPattern.MatchString(login) || login == "unknown" {
		return fmt.Errorf("%w: want 2 to 64 characters of a-z, 0-9, dot, _ and -, starting with a letter; unknown is reserved", ErrBadName)
	}
	return nil
}

// Roles trả mọi vai trò, xếp theo tên.
func (s *Store) Roles(ctx context.Context) ([]Role, error) {
	rows, err := s.db.Query(ctx, "SELECT role_id, permissions, source_ids, builtin FROM siem.roles ORDER BY role_id")
	if err != nil {
		return nil, fmt.Errorf("read roles: %w", err)
	}
	roles, err := pgx.CollectRows(rows, scanRole)
	if err != nil {
		return nil, fmt.Errorf("read roles: %w", err)
	}
	return roles, nil
}

// Role trả vai trò id, hay lỗi bọc ErrUnknownRole.
func (s *Store) Role(ctx context.Context, id string) (Role, error) {
	rows, err := s.db.Query(ctx, "SELECT role_id, permissions, source_ids, builtin FROM siem.roles WHERE role_id = $1", id)
	if err != nil {
		return Role{}, fmt.Errorf("read role: %w", err)
	}
	role, err := pgx.CollectExactlyOneRow(rows, scanRole)
	if errors.Is(err, pgx.ErrNoRows) {
		return Role{}, fmt.Errorf("role %q: %w", id, ErrUnknownRole)
	}
	if err != nil {
		return Role{}, fmt.Errorf("read role: %w", err)
	}
	return role, nil
}

// scanRole đọc một dòng của siem.roles theo thứ tự cột của Roles.
func scanRole(row pgx.CollectableRow) (Role, error) {
	var (
		id              string
		stored, sources []string
		builtin         bool
	)
	if err := row.Scan(&id, &stored, &sources, &builtin); err != nil {
		return Role{}, err
	}
	return newRole(id, stored, sources, builtin), nil
}

// CreateRole tạo vai trò id có quyền của vai trò dựng sẵn like (viewer hay analyst), giới hạn ở sources; sources nil
// là mọi nguồn. Quyền được chép ra bảng tại lúc tạo, nên quyền mà bản sau thêm cho like không tự đến với vai trò này.
// Lỗi: ErrExists, ErrBadName, ErrUnknownRole (like), ErrUnknownSource, ErrTooManySources.
func (s *Store) CreateRole(ctx context.Context, id, like string, sources []string) error {
	perms, err := likePermissions(like)
	if err != nil {
		return err
	}
	return s.transact(ctx, func(tx pgx.Tx) error {
		sources, err := checkSources(ctx, tx, sources)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO siem.roles (role_id, permissions, source_ids) VALUES ($1, $2, $3)", id, perms, sources)
		if err != nil {
			return fmt.Errorf("create role %q: %w", id, constraintError(err))
		}
		return nil
	})
}

// RoleChange là phần muốn đổi của một vai trò; trường để trống thì giữ nguyên.
type RoleChange struct {
	Like       string   // lấy lại quyền từ vai trò dựng sẵn này
	Sources    []string // thay danh sách nguồn; nil là giữ
	AllSources bool     // bỏ giới hạn nguồn; không dùng cùng Sources
}

// UpdateRole đổi vai trò tự tạo id và cho biết có gì đổi thật không. Người mang vai trò đó thấy thay đổi ở yêu cầu kế
// tiếp (INV-09). Lỗi: ErrUnknownRole, ErrBuiltinRole, ErrUnknownSource, ErrTooManySources.
func (s *Store) UpdateRole(ctx context.Context, id string, c RoleChange) (changed bool, err error) {
	var perms []string
	if c.Like != "" {
		if perms, err = likePermissions(c.Like); err != nil {
			return false, err
		}
	}
	if c.AllSources && c.Sources != nil {
		return false, errors.New("update role: give either a list of sources or all sources, not both")
	}
	err = s.transact(ctx, func(tx pgx.Tx) error {
		var (
			old        []string
			oldSources []string
			builtin    bool
		)
		row := tx.QueryRow(ctx, "SELECT permissions, source_ids, builtin FROM siem.roles WHERE role_id = $1 FOR UPDATE", id)
		if err := row.Scan(&old, &oldSources, &builtin); errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("role %q: %w", id, ErrUnknownRole)
		} else if err != nil {
			return fmt.Errorf("read role: %w", err)
		}
		if builtin {
			return fmt.Errorf("role %q: %w", id, ErrBuiltinRole)
		}
		next, nextSources := old, oldSources
		if perms != nil {
			next = perms
		}
		switch {
		case c.AllSources:
			nextSources = nil
		case c.Sources != nil:
			if nextSources, err = checkSources(ctx, tx, c.Sources); err != nil {
				return err
			}
		}
		// nil và rỗng khác nghĩa ở source_ids (mọi nguồn và không nguồn nào), mà slices.Equal coi là một.
		if slices.Equal(next, old) && slices.Equal(nextSources, oldSources) && (nextSources == nil) == (oldSources == nil) {
			return nil
		}
		changed = true
		if _, err := tx.Exec(ctx, "UPDATE siem.roles SET permissions = $2, source_ids = $3 WHERE role_id = $1", id, next, nextSources); err != nil {
			return fmt.Errorf("update role %q: %w", id, constraintError(err))
		}
		return nil
	})
	return changed && err == nil, err
}

// likePermissions trả cột permissions cho vai trò tạo theo like. Chỉ viewer và analyst: vai trò tự tạo không làm được
// quản trị, vì quyền quản trị thêm ở bản sau không được lan sang chúng.
func likePermissions(like string) ([]string, error) {
	if like != RoleViewer && like != RoleAnalyst {
		return nil, fmt.Errorf("%w: a new role is like %s or %s, not %q", ErrUnknownRole, RoleViewer, RoleAnalyst, like)
	}
	perms, _ := builtinPermissions(like)
	out := make([]string, len(perms))
	for i, p := range perms {
		out[i] = string(p)
	}
	return out, nil
}

// checkSources trả sources đã xếp và bỏ trùng, sau khi chắc mỗi tên là một nguồn có thật. nil (mọi nguồn) trả nil.
// Tên gõ sai mà lọt thì người mang vai trò không thấy gì và không ai biết vì sao.
func checkSources(ctx context.Context, tx pgx.Tx, sources []string) ([]string, error) {
	if sources == nil {
		return nil, nil
	}
	sorted := slices.Compact(slices.Sorted(slices.Values(sources)))
	if sorted == nil {
		sorted = []string{}
	}
	if len(sorted) > MaxRoleSources {
		return nil, fmt.Errorf("%w: at most %d", ErrTooManySources, MaxRoleSources)
	}
	rows, err := tx.Query(ctx, "SELECT source_id FROM siem.sources WHERE source_id = ANY($1)", sorted)
	if err != nil {
		return nil, fmt.Errorf("read sources: %w", err)
	}
	known, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("read sources: %w", err)
	}
	for _, id := range sorted {
		if !slices.Contains(known, id) {
			return nil, fmt.Errorf("source %q: %w", id, ErrUnknownSource)
		}
	}
	return sorted, nil
}

// Users trả mọi người, xếp theo tên đăng nhập.
func (s *Store) Users(ctx context.Context) ([]User, error) {
	rows, err := s.db.Query(ctx, selectUsers+" ORDER BY login")
	if err != nil {
		return nil, fmt.Errorf("read users: %w", err)
	}
	users, err := pgx.CollectRows(rows, scanUser)
	if err != nil {
		return nil, fmt.Errorf("read users: %w", err)
	}
	return users, nil
}

// User trả người tên login, hay lỗi bọc ErrNotFound.
func (s *Store) User(ctx context.Context, login string) (User, error) {
	rows, err := s.db.Query(ctx, selectUsers+" WHERE login = $1", login)
	if err != nil {
		return User{}, fmt.Errorf("read user: %w", err)
	}
	user, err := pgx.CollectExactlyOneRow(rows, scanUser)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, fmt.Errorf("user %q: %w", login, ErrNotFound)
	}
	if err != nil {
		return User{}, fmt.Errorf("read user: %w", err)
	}
	return user, nil
}

// selectUsers là phần chung của Users và User; scanUser đọc đúng thứ tự cột này. Không có password_hash.
const selectUsers = `SELECT user_id, login, role_id, disabled_at IS NOT NULL, failed_logins, retry_at, created_at,
    must_change_password, password_expires_at, totp_secret IS NOT NULL, emergency, oidc_subject IS NOT NULL FROM siem.users`

// scanUser đọc một dòng của selectUsers.
func scanUser(row pgx.CollectableRow) (User, error) {
	var (
		u              User
		retry, expires *time.Time
	)
	if err := row.Scan(&u.ID, &u.Login, &u.Role, &u.Disabled, &u.FailedLogins, &retry, &u.CreatedAt, &u.MustChangePassword, &expires, &u.HasTOTP, &u.Emergency, &u.Linked); err != nil {
		return User{}, err
	}
	if retry != nil {
		u.RetryAt = *retry
	}
	if expires != nil {
		u.PasswordExpiresAt = *expires
	}
	return u, nil
}

// CreateUser tạo người login có vai trò role và băm mật khẩu hash (từ HashPassword), trả mã của họ. login phải đã qua
// NormaliseLogin. Lỗi: ErrBadName, ErrExists, ErrUnknownRole.
func (s *Store) CreateUser(ctx context.Context, login, role string, hash PasswordHash) (uuid.UUID, error) {
	if err := CheckLogin(login); err != nil {
		return uuid.Nil, err
	}
	id := uuid.New()
	err := s.transact(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO siem.users (user_id, login, role_id, password_hash) VALUES ($1, $2, $3, $4)",
			id, login, role, string(hash))
		return err
	})
	if err != nil {
		return uuid.Nil, fmt.Errorf("create user %q: %w", login, constraintError(err))
	}
	return id, nil
}

// SetPassword đặt băm mật khẩu mới cho login, xoá số lần sai để người vừa được đặt lại mật khẩu không còn phải chờ,
// và xoá mọi phiên của họ: đổi mật khẩu thường là vì sợ ai đó đang dùng nó. Cờ phải đổi và hạn của mật khẩu đầu cũng
// bỏ: người vận hành đặt tay thì đó không còn là mật khẩu đầu, và đây là cách cứu người đã quá hạn. Lỗi ErrNotFound.
func (s *Store) SetPassword(ctx context.Context, login string, hash PasswordHash) error {
	return s.transact(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE siem.users SET password_hash = $2, failed_logins = 0, retry_at = NULL,
			must_change_password = false, password_expires_at = NULL WHERE login = $1`, login, string(hash))
		if err != nil {
			return fmt.Errorf("set password: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("user %q: %w", login, ErrNotFound)
		}
		return endSessions(ctx, tx, login)
	})
}

// SetRole đổi vai trò của login, trả vai trò cũ; previous bằng role nghĩa là không đổi gì. Lỗi: ErrNotFound,
// ErrUnknownRole, ErrLastAdmin, ErrEmergency (tài khoản khẩn cấp luôn là admin; database giữ điều đó).
func (s *Store) SetRole(ctx context.Context, login, role string) (previous string, err error) {
	err = s.keepAnAdmin(ctx, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, "SELECT role_id FROM siem.users WHERE login = $1 FOR UPDATE", login)
		if err := row.Scan(&previous); errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("user %q: %w", login, ErrNotFound)
		} else if err != nil {
			return fmt.Errorf("read user: %w", err)
		}
		if previous == role {
			return nil
		}
		if _, err := tx.Exec(ctx, "UPDATE siem.users SET role_id = $2 WHERE login = $1", login, role); err != nil {
			return fmt.Errorf("set role: %w", constraintError(err))
		}
		return nil
	})
	return previous, err
}

// SetDisabled khoá (disabled true) hay mở lại người login và cho biết có đổi gì không. Khoá thì xoá mọi phiên trong
// cùng giao dịch, nên mở lại không làm phiên cũ sống lại. Không có lệnh xoá người: kiểm toán trỏ tới tên đó. Lỗi:
// ErrNotFound, ErrLastAdmin.
func (s *Store) SetDisabled(ctx context.Context, login string, disabled bool) (changed bool, err error) {
	err = s.keepAnAdmin(ctx, func(tx pgx.Tx) error {
		var was bool
		row := tx.QueryRow(ctx, "SELECT disabled_at IS NOT NULL FROM siem.users WHERE login = $1 FOR UPDATE", login)
		if err := row.Scan(&was); errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("user %q: %w", login, ErrNotFound)
		} else if err != nil {
			return fmt.Errorf("read user: %w", err)
		}
		if was == disabled {
			return nil
		}
		changed = true
		_, err := tx.Exec(ctx, "UPDATE siem.users SET disabled_at = CASE WHEN $2 THEN now() END WHERE login = $1", login, disabled)
		if err != nil {
			return fmt.Errorf("set disabled: %w", err)
		}
		if disabled {
			return endSessions(ctx, tx, login)
		}
		return nil
	})
	return changed && err == nil, err
}

// RemoveTOTP gỡ mã hai lớp của login, cho người mất điện thoại (siemctl user mfa-remove): xoá khoá, mã khôi phục, bước
// chờ và mọi phiên. changed false là người đó không có mã. Quản trị sẽ bị ép đăng ký lại ở lần đăng nhập tới. Lỗi
// ErrNotFound, ErrEmergency (tài khoản khẩn cấp không gỡ được mã: tạo tài khoản khác rồi khoá cái này).
func (s *Store) RemoveTOTP(ctx context.Context, login string) (changed bool, err error) {
	err = s.transact(ctx, func(tx pgx.Tx) error {
		var (
			id       uuid.UUID
			enrolled bool
		)
		row := tx.QueryRow(ctx, "SELECT user_id, totp_secret IS NOT NULL FROM siem.users WHERE login = $1 FOR UPDATE", login)
		if err := row.Scan(&id, &enrolled); errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("user %q: %w", login, ErrNotFound)
		} else if err != nil {
			return fmt.Errorf("read user: %w", err)
		}
		if !enrolled {
			return nil
		}
		changed = true
		if err := dropSecondFactor(ctx, tx, id); err != nil {
			return err
		}
		return endSessions(ctx, tx, login)
	})
	return changed && err == nil, err
}

// Unlock xoá số lần sai và thời gian chờ của login, cho biết có gì để xoá không. Lỗi ErrNotFound.
func (s *Store) Unlock(ctx context.Context, login string) (changed bool, err error) {
	err = s.transact(ctx, func(tx pgx.Tx) error {
		var waiting bool
		row := tx.QueryRow(ctx, "SELECT failed_logins > 0 OR retry_at IS NOT NULL FROM siem.users WHERE login = $1 FOR UPDATE", login)
		if err := row.Scan(&waiting); errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("user %q: %w", login, ErrNotFound)
		} else if err != nil {
			return fmt.Errorf("read user: %w", err)
		}
		if !waiting {
			return nil
		}
		changed = true
		if _, err := tx.Exec(ctx, "UPDATE siem.users SET failed_logins = 0, retry_at = NULL WHERE login = $1", login); err != nil {
			return fmt.Errorf("unlock: %w", err)
		}
		return nil
	})
	return changed && err == nil, err
}

// keepAnAdmin chạy change trong một giao dịch và từ chối (ErrLastAdmin, không ghi gì) nếu sau nó không còn quản trị
// nào dùng được, trong khi trước đó có (ca nano số 17). Tài khoản khẩn cấp không được tính: nó là đường dự phòng, và một
// bản cài chỉ còn nó là đã mất người quản trị.
//
// Câu đầu khoá mọi dòng quản trị đang dùng được, theo cùng một thứ tự nên không khoá chéo nhau. Hai quản trị khoá
// nhau cùng lúc: người sau đứng chờ ở câu đó, rồi câu đếm lại (một câu mới, nên thấy điều người trước đã COMMIT) ra 0.
// Chỉ đếm mà không khoá thì cả hai cùng thấy còn một người khác và cùng làm.
func (s *Store) keepAnAdmin(ctx context.Context, change func(tx pgx.Tx) error) error {
	return s.transact(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "SELECT user_id FROM siem.users WHERE role_id = $1 AND disabled_at IS NULL AND NOT emergency ORDER BY user_id FOR UPDATE", RoleAdmin)
		if err != nil {
			return fmt.Errorf("lock admins: %w", err)
		}
		if err := change(tx); err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return nil // chưa từng có quản trị: không có gì để giữ
		}
		var left int
		row := tx.QueryRow(ctx, "SELECT count(*) FROM siem.users WHERE role_id = $1 AND disabled_at IS NULL AND NOT emergency", RoleAdmin)
		if err := row.Scan(&left); err != nil {
			return fmt.Errorf("count admins: %w", err)
		}
		if left == 0 {
			return ErrLastAdmin
		}
		return nil
	})
}

// endSessions xoá mọi phiên và bước chờ mã của login trong tx. Gọi SAU câu sửa dòng người: câu đó giữ khoá dòng, nên
// một lần đăng nhập chạy cùng lúc hoặc đã COMMIT (và phiên của nó bị xoá ở đây), hoặc đang chờ rồi thấy tài khoản đã
// đổi.
func endSessions(ctx context.Context, tx pgx.Tx, login string) error {
	var batch pgx.Batch
	batch.Queue("DELETE FROM siem.sessions WHERE user_id = (SELECT user_id FROM siem.users WHERE login = $1)", login)
	batch.Queue("DELETE FROM siem.login_steps WHERE user_id = (SELECT user_id FROM siem.users WHERE login = $1)", login)
	if err := tx.SendBatch(ctx, &batch).Close(); err != nil {
		return fmt.Errorf("end sessions: %w", err)
	}
	return nil
}

// transact chạy fn trong một giao dịch của db (pgdb.Transact).
func (s *Store) transact(ctx context.Context, fn func(pgx.Tx) error) error {
	return pgdb.Transact(ctx, s.db, fn)
}

// constraintError đổi lỗi ràng buộc thành lỗi canh gác, nhận theo tên ràng buộc. Lỗi khác trả nguyên.
func constraintError(err error) error {
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	if !ok {
		return err
	}
	switch pgErr.ConstraintName {
	case "roles_pkey", "users_login_key":
		return ErrExists
	case "roles_role_id_check":
		return fmt.Errorf("%w: want 2 to 32 characters of a-z, 0-9 and -, starting with a letter", ErrBadName)
	case "users_login_check":
		return ErrBadName
	case "users_role_id_fkey":
		return ErrUnknownRole
	case "users_emergency_is_admin", "users_emergency_has_totp", "users_emergency_no_oidc":
		return ErrEmergency
	case "users_oidc_idx":
		return ErrLinked
	}
	return err
}
