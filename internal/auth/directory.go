package auth

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Quản trị người, vai trò và khoá API thay cho một người đang đăng nhập (LLD 09 mục 3.10). Store là phần đọc ghi bảng,
// dùng chung với siemctl; Directory thêm ba điều mà dòng lệnh không cần:
//
//   - "không cấp được thứ mình không có" (T-51): kiểm trong cùng giao dịch với thay đổi, trên đúng vai trò bảng đang
//     giữ, rồi lùi cả giao dịch nếu vượt;
//   - mật khẩu đầu tiên do máy chủ sinh, người mới buộc đổi;
//   - dòng kiểm toán mang tên người đang đăng nhập, cùng tên việc và chi tiết với siemctl.

// ErrCannotGrant là việc đụng tới quyền hay nguồn mà người làm không có.
var ErrCannotGrant = errors.New("you cannot give or take away more than you have")

// Tên trong kiểm toán của các việc quản trị; siemctl ghi cùng những tên này.
const (
	ActionUserCreate  = "user.create"
	ActionUserRole    = "user.role"
	ActionUserDisable = "user.disable"
	ActionUserEnable  = "user.enable"
	ActionRoleCreate  = "role.create"
	ActionRoleUpdate  = "role.update"
	ActionKeyCreate   = "apikey.create"
	ActionKeyRevoke   = "apikey.revoke"
)

// Directory làm việc quản trị cho trang web, bằng siem_api. Dùng đồng thời được.
type Directory struct {
	db      DB
	denials Denials
	hashing chan struct{} // một phép băm mật khẩu đầu mỗi lúc, để trang quản trị không làm cạn RAM (T-08)
}

// NewDirectory trả Directory trên db, ghi lần bị từ chối vào denials.
func NewDirectory(db DB, denials Denials) *Directory {
	return &Directory{db: db, denials: denials, hashing: make(chan struct{}, 1)}
}

// Users trả mọi người, theo tên.
func (d *Directory) Users(ctx context.Context) ([]User, error) { return NewStore(d.db).Users(ctx) }

// Roles trả mọi vai trò, theo tên.
func (d *Directory) Roles(ctx context.Context) ([]Role, error) { return NewStore(d.db).Roles(ctx) }

// Keys trả khoá của owner, hay của mọi người khi owner rỗng. Không bao giờ có chính khoá.
func (d *Directory) Keys(ctx context.Context, owner string) ([]APIKey, error) {
	return NewStore(d.db).Keys(ctx, owner)
}

// CreateUser tạo người login vai trò role và trả mật khẩu đầu tiên của họ, chỉ lần này. Người mới phải đổi nó ở lần
// đăng nhập đầu, trong FirstPasswordLifetime. Lỗi: ErrBadName, ErrExists, ErrUnknownRole, ErrCannotGrant, hay lỗi của
// PostgreSQL. Lỗi pgdb.ErrCommitUnknown đi KÈM mật khẩu: không biết đã tạo chưa, và nếu đã tạo mà không hiện thì
// không ai lấy lại được nó.
func (d *Directory) CreateUser(ctx context.Context, by Principal, from Origin, login, role string) (logging.Secret, error) {
	login = NormaliseLogin(login)
	if err := CheckLogin(login); err != nil {
		return "", err
	}
	password := firstPassword(login)
	select {
	case d.hashing <- struct{}{}:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	hash, err := HashPassword(login, password)
	<-d.hashing
	if err != nil {
		return "", err
	}
	err = d.change(ctx, by, from, ActionUserCreate, login, func(tx pgx.Tx, s *Store) (any, error) {
		if _, err := s.CreateUser(ctx, login, role, hash); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `UPDATE siem.users SET must_change_password = true,
			password_expires_at = now() + $2::interval WHERE login = $1`, login, FirstPasswordLifetime); err != nil {
			return nil, err
		}
		return map[string]string{"role": role}, grantable(ctx, s, by, role)
	})
	if err != nil && !errors.Is(err, pgdb.ErrCommitUnknown) {
		return "", err
	}
	return password, err
}

// SetRole đổi vai trò của login. Người làm phải cho được cả vai trò cũ lẫn mới: hạ một người quyền hơn mình cũng là
// đụng tới thứ mình không có. Đổi sang đúng vai trò đang có thì không làm gì. Lỗi: ErrNotFound, ErrUnknownRole,
// ErrLastAdmin, ErrCannotGrant, hay lỗi của PostgreSQL.
func (d *Directory) SetRole(ctx context.Context, by Principal, from Origin, login, role string) error {
	login = NormaliseLogin(login)
	return d.change(ctx, by, from, ActionUserRole, login, func(_ pgx.Tx, s *Store) (any, error) {
		if err := touchable(ctx, s, by, login); err != nil {
			return nil, err
		}
		previous, err := s.SetRole(ctx, login, role)
		if err != nil {
			return nil, err
		}
		if previous == role {
			return nil, audit.ErrNoChange
		}
		if err := grantable(ctx, s, by, previous); err != nil {
			return nil, err
		}
		return map[string]string{"from": previous, "to": role}, grantable(ctx, s, by, role)
	})
}

// SetDisabled khoá (disabled) hay mở lại login; khoá thì mọi phiên của họ chết. Người làm phải cho được vai trò của
// người đó. Lỗi: ErrNotFound, ErrLastAdmin, ErrCannotGrant, hay lỗi của PostgreSQL.
func (d *Directory) SetDisabled(ctx context.Context, by Principal, from Origin, login string, disabled bool) error {
	login = NormaliseLogin(login)
	action := ActionUserEnable
	if disabled {
		action = ActionUserDisable
	}
	return d.change(ctx, by, from, action, login, func(_ pgx.Tx, s *Store) (any, error) {
		if err := touchable(ctx, s, by, login); err != nil {
			return nil, err
		}
		changed, err := s.SetDisabled(ctx, login, disabled)
		if err != nil {
			return nil, err
		}
		if !changed {
			return nil, audit.ErrNoChange
		}
		// Kiểm lại trên dòng đã khoá: người đó có thể vừa được nâng giữa lần kiểm đầu và lần ghi.
		return nil, touchable(ctx, s, by, login)
	})
}

// CreateRole tạo vai trò id giống like, giới hạn ở sources (nil là mọi nguồn). Người làm phải cho được mọi quyền và
// nguồn của vai trò vừa tạo. Lỗi như Store.CreateRole, thêm ErrCannotGrant.
func (d *Directory) CreateRole(ctx context.Context, by Principal, from Origin, id, like string, sources []string) error {
	return d.change(ctx, by, from, ActionRoleCreate, id, func(_ pgx.Tx, s *Store) (any, error) {
		if err := s.CreateRole(ctx, id, like, sources); err != nil {
			return nil, err
		}
		detail := map[string]any{"like": like, "sources": "all"}
		if sources != nil {
			detail["sources"] = sources
		}
		return detail, grantable(ctx, s, by, id)
	})
}

// UpdateRole đổi vai trò tự tạo id. Người làm phải cho được vai trò cả trước lẫn sau khi đổi, vì đổi vai trò là đổi
// quyền của mọi người đang mang nó. Không đổi gì thì không có dòng kiểm toán. Lỗi như Store.UpdateRole, thêm
// ErrCannotGrant.
func (d *Directory) UpdateRole(ctx context.Context, by Principal, from Origin, id string, c RoleChange) error {
	return d.change(ctx, by, from, ActionRoleUpdate, id, func(tx pgx.Tx, s *Store) (any, error) {
		// Khoá dòng trước khi đọc bản cũ, để người khác không đổi nó giữa lúc kiểm và lúc ghi.
		if _, err := tx.Exec(ctx, "SELECT 1 FROM siem.roles WHERE role_id = $1 FOR UPDATE", id); err != nil {
			return nil, err
		}
		before, err := s.Role(ctx, id)
		if err != nil {
			return nil, err
		}
		changed, err := s.UpdateRole(ctx, id, c)
		if err != nil {
			return nil, err
		}
		if !changed {
			return nil, audit.ErrNoChange
		}
		if !by.CanGrant(before) {
			return nil, ErrCannotGrant
		}
		detail := map[string]any{}
		if c.Like != "" {
			detail["like"] = c.Like
		}
		switch {
		case c.Sources != nil:
			detail["sources"] = c.Sources
		case c.AllSources:
			detail["sources"] = "all"
		}
		return detail, grantable(ctx, s, by, id)
	})
}

// CreateKey tạo khoá name của chính người gọi, với perms, sống lifetime; trả chính khoá, chỉ lần này. Chỉ phiên trình
// duyệt có apikeys.own tạo được: khoá API không tạo được khoá, không thì một khoá lộ tự sinh khoá thay thế trước khi bị
// thu hồi. Lỗi: ErrCannotGrant, ErrNotGranted, ErrBadName, ErrBadLifetime, ErrExists. Lỗi pgdb.ErrCommitUnknown đi kèm
// khoá, như CreateUser. Quyền không có (ErrNotGranted) do Store.CreateKey kiểm, trên vai trò đọc trong chính giao dịch
// này; kiểm thêm trên by ở đây là lặp lại bằng bản cũ hơn.
func (d *Directory) CreateKey(ctx context.Context, by Principal, from Origin, name string, perms []Permission,
	lifetime time.Duration,
) (logging.Secret, APIKey, error) {
	var (
		token logging.Secret
		key   APIKey
	)
	object := by.Actor + "/" + name
	err := d.change(ctx, by, from, ActionKeyCreate, object, func(_ pgx.Tx, s *Store) (any, error) {
		if by.KeyID != uuid.Nil || !by.Allows(APIKeysOwn) {
			return nil, ErrCannotGrant
		}
		var err error
		if token, key, err = s.CreateKey(ctx, by.Actor, name, perms, lifetime); err != nil {
			return nil, err
		}
		return map[string]any{"permissions": key.Permissions, "expires_at": key.ExpiresAt.UTC().Format(time.RFC3339)}, nil
	})
	if err != nil && !errors.Is(err, pgdb.ErrCommitUnknown) {
		return "", APIKey{}, err
	}
	return token, key, err
}

// RevokeKey thu hồi khoá name của owner; hiệu lực từ yêu cầu kế tiếp, và không thu hồi lại được. Khoá của người khác
// đòi users.write. Thu hồi khoá đã thu hồi thì không làm gì. Lỗi: ErrNotFound, ErrCannotGrant, hay lỗi của PostgreSQL.
func (d *Directory) RevokeKey(ctx context.Context, by Principal, from Origin, owner, name string) error {
	owner = NormaliseLogin(owner)
	// Hai tên đi vào cột object của kiểm toán, cả khi bị từ chối; chữ lạ trong địa chỉ thì không.
	if !loginPattern.MatchString(owner) || !loginPattern.MatchString(name) {
		return ErrNotFound
	}
	return d.change(ctx, by, from, ActionKeyRevoke, owner+"/"+name, func(_ pgx.Tx, s *Store) (any, error) {
		if owner != by.Actor && !by.Allows(UsersWrite) {
			return nil, ErrCannotGrant
		}
		changed, err := s.RevokeKey(ctx, owner, name)
		if err != nil {
			return nil, err
		}
		if !changed {
			return nil, audit.ErrNoChange
		}
		return nil, nil
	})
}

// change chạy fn trong một giao dịch rồi ghi dòng kiểm toán action lên object, với chi tiết fn trả về. fn trả lỗi thì
// lùi cả giao dịch; lỗi thiếu quyền còn để lại một dòng "denied" ngoài giao dịch đó.
func (d *Directory) change(ctx context.Context, by Principal, from Origin, action, object string,
	fn func(tx pgx.Tx, s *Store) (detail any, err error),
) error {
	entry := audit.Entry{
		Actor: by.Actor, Action: action, Object: object, Result: audit.OK, ClientIP: from.ClientIP, RequestID: from.RequestID,
	}
	err := audit.Do(ctx, d.db, func(tx pgx.Tx) (audit.Entry, error) {
		detail, err := fn(tx, NewStore(tx))
		e := entry
		e.Detail = detail
		return e, err
	})
	if errors.Is(err, ErrCannotGrant) || errors.Is(err, ErrNotGranted) {
		d.denials.Denied(ctx, by.Actor, entry)
	}
	return err
}

// touchable trả ErrCannotGrant khi by không cho được vai trò mà người login đang mang. Kiểm TRƯỚC khi đổi, để người
// thiếu quyền nhận đúng lời từ chối đó chứ không phải lỗi của luật khác, như "đây là quản trị cuối".
func touchable(ctx context.Context, s *Store, by Principal, login string) error {
	user, err := s.User(ctx, login)
	if err != nil {
		return err
	}
	return grantable(ctx, s, by, user.Role)
}

// grantable trả ErrCannotGrant khi by không cho được vai trò role như bảng đang ghi trong giao dịch này.
func grantable(ctx context.Context, s *Store, by Principal, role string) error {
	r, err := s.Role(ctx, role)
	if err != nil {
		return err
	}
	if !by.CanGrant(r) {
		return ErrCannotGrant
	}
	return nil
}
