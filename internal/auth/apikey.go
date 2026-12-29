package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Khoá API (LLD 08 mục 3.1): mỗi script một khoá riêng, mang tên chủ, có hạn, thu hồi được. Khoá không có quyền của
// riêng nó: lúc dùng, nó được đúng phần giao của quyền ghi trên khoá và quyền chủ đang có, và phạm vi nguồn của chủ
// (INV-09). Đây là chỗ duy nhất viết SQL lên siem.api_keys.

const (
	// keyPrefix đứng đầu mọi khoá: công cụ quét bí mật và người đọc nhận ra ngay, và không nhầm với token nguồn "sgo_".
	keyPrefix   = "sgk_"
	apiKeyBytes = 32
	// keyLen là độ dài cả chuỗi: tiền tố và 32 byte viết base64url không đệm.
	keyLen = len(keyPrefix) + 43

	// MinKeyLifetime là hạn ngắn nhất của một khoá: ngắn hơn thì gần như chắc là gõ nhầm đơn vị.
	MinKeyLifetime = time.Hour
	// MaxKeyLifetime là hạn dài nhất. Hạn là bắt buộc: khoá quên trong một script cũ tự chết.
	MaxKeyLifetime = 365 * 24 * time.Hour

	// keyTouch: last_used_at chỉ ghi lại khi đã cũ hơn chừng này, để mỗi yêu cầu không thành một lần ghi.
	keyTouch = time.Minute
)

// Lỗi canh gác riêng của khoá API.
var (
	ErrNotGranted  = errors.New("the owner does not have that permission")
	ErrBadLifetime = errors.New("a key lives at least 1 hour and at most 365 days")
)

// APIKey là một khoá như người quản trị thấy nó: không bao giờ có chính khoá, kho chỉ giữ băm.
type APIKey struct {
	ID          uuid.UUID
	Owner, Name string
	Permissions []Permission
	CreatedAt   time.Time
	ExpiresAt   time.Time
	LastUsedAt  time.Time // zero: chưa dùng lần nào
	RevokedAt   time.Time // zero: chưa thu hồi
}

// newKeyToken sinh chuỗi khoá. 32 byte ngẫu nhiên nên băm SHA-256 trơn là đủ: không đoán được từ băm, khác mật khẩu.
func newKeyToken() logging.Secret {
	raw := make([]byte, apiKeyBytes)
	_, _ = rand.Read(raw) // từ Go 1.24 không bao giờ trả lỗi: không đọc được ngẫu nhiên thì tiến trình dừng
	return logging.Secret(keyPrefix + base64.RawURLEncoding.EncodeToString(raw))
}

// CreateKey tạo khoá name cho người owner (đã qua NormaliseLogin) với các quyền perms, sống lifetime tính từ giờ của
// PostgreSQL, trả chính khoá (chỉ lần này) và thông tin của nó.
//
// Quyền được kiểm với vai trò của chủ lúc tạo, chỉ để người gõ lệnh không tưởng khoá có quyền mà chủ không có; lúc
// dùng quyền còn được giao lại lần nữa. Lỗi: ErrBadName, ErrBadLifetime, ErrNotGranted, ErrNotFound (không có người),
// ErrExists (chủ đã có khoá tên đó), ErrEmergency (tài khoản khẩn cấp không có khoá: khoá là đường vào không ai được
// báo).
func (s *Store) CreateKey(ctx context.Context, owner, name string, perms []Permission, lifetime time.Duration) (logging.Secret, APIKey, error) {
	if !loginPattern.MatchString(name) {
		return "", APIKey{}, fmt.Errorf("%w: want 2 to 64 characters of a-z, 0-9, ., _ and -, starting with a letter", ErrBadName)
	}
	if lifetime < MinKeyLifetime || lifetime > MaxKeyLifetime {
		return "", APIKey{}, ErrBadLifetime
	}
	if len(perms) == 0 {
		return "", APIKey{}, fmt.Errorf("%w: a key needs at least one permission", ErrNotGranted)
	}
	key := APIKey{ID: uuid.New(), Owner: owner, Name: name}
	token := newKeyToken()
	sum := sha256.Sum256([]byte(token.Reveal()))
	err := s.transact(ctx, func(tx pgx.Tx) error {
		store := NewStore(tx)
		user, err := store.User(ctx, owner)
		if err != nil {
			return err
		}
		if user.Emergency {
			return ErrEmergency
		}
		role, err := store.Role(ctx, user.Role)
		if err != nil {
			return err
		}
		for _, p := range perms {
			if !role.Allows(p) {
				return fmt.Errorf("%w: %q is not in the role %s", ErrNotGranted, p, role.ID)
			}
		}
		// Ghi theo thứ tự cố định và không lặp, dù người gõ đưa -perm thế nào.
		stored := make([]string, 0, len(perms))
		for _, p := range permissions {
			if slices.Contains(perms, p) {
				stored = append(stored, string(p))
				key.Permissions = append(key.Permissions, p)
			}
		}
		rows, err := tx.Query(ctx, `INSERT INTO siem.api_keys (key_id, token_sha256, name, owner_id, permissions, expires_at)
			VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6)) RETURNING created_at, expires_at`,
			key.ID, sum[:], name, user.ID, stored, lifetime.Seconds())
		if err != nil {
			return err
		}
		_, err = pgx.ForEachRow(rows, []any{&key.CreatedAt, &key.ExpiresAt}, func() error { return nil })
		return err
	})
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.ConstraintName == "api_keys_owner_id_name_key" {
		err = ErrExists
	}
	if err != nil {
		return "", APIKey{}, fmt.Errorf("create key %q of %q: %w", name, owner, err)
	}
	return token, key, nil
}

// Keys trả các khoá của owner, hay của mọi người khi owner rỗng, xếp theo chủ rồi tên, gồm cả khoá đã hết hạn và đã
// thu hồi: chúng là lịch sử. owner không có thật là ErrNotFound, để gõ sai tên không ra một bảng rỗng.
func (s *Store) Keys(ctx context.Context, owner string) ([]APIKey, error) {
	if owner != "" {
		if _, err := s.User(ctx, owner); err != nil {
			return nil, err
		}
	}
	rows, err := s.db.Query(ctx, `SELECT k.key_id, u.login, k.name, k.permissions, k.created_at, k.expires_at, k.last_used_at, k.revoked_at
		FROM siem.api_keys k JOIN siem.users u ON u.user_id = k.owner_id WHERE $1 = '' OR u.login = $1 ORDER BY u.login, k.name`, owner)
	if err != nil {
		return nil, fmt.Errorf("list keys: %w", err)
	}
	keys, err := pgx.CollectRows(rows, scanKey)
	if err != nil {
		return nil, fmt.Errorf("list keys: %w", err)
	}
	return keys, nil
}

// IdleKeyOwner là một người đã nối đang có khoá API còn sống mà lâu không thấy.
type IdleKeyOwner struct {
	Login    string
	LastSeen time.Time // lần đăng nhập hay hỏi lại nhà cung cấp gần nhất; chưa lần nào thì là lúc tạo
}

// IdleKeyOwners trả những người đã nối có khoá còn sống mà từ mốc before chưa thấy, theo tên. Đọc khung nhìn
// siem.oidc_key_owners, nên siem_app của jobs gọi được dù không đọc được bảng người và bảng khoá.
func (s *Store) IdleKeyOwners(ctx context.Context, before time.Time) ([]IdleKeyOwner, error) {
	rows, err := s.db.Query(ctx, "SELECT login, last_seen FROM siem.oidc_key_owners WHERE last_seen <= $1 ORDER BY login", before)
	if err != nil {
		return nil, fmt.Errorf("read the key owners: %w", err)
	}
	owners, err := pgx.CollectRows(rows, pgx.RowToStructByPos[IdleKeyOwner])
	if err != nil {
		return nil, fmt.Errorf("read the key owners: %w", err)
	}
	return owners, nil
}

// UnlinkedKeys trả các khoá còn sống của người CHƯA nối với nhà cung cấp (trừ tài khoản khẩn cấp, vốn không có khoá),
// theo người rồi tên. Khi bản cài đăng nhập qua nhà cung cấp, đó là những khoá không chịu quy tắc vắng KeyIdleLimit:
// chúng sống tới hạn dù người đó đã nghỉ (TD-63), nên trang sức khoẻ kể tên. Chỉ Owner, Name và ExpiresAt có giá trị.
func (s *Store) UnlinkedKeys(ctx context.Context) ([]APIKey, error) {
	rows, err := s.db.Query(ctx, `SELECT u.login, k.name, k.expires_at
		FROM siem.api_keys k JOIN siem.users u ON u.user_id = k.owner_id
		WHERE k.revoked_at IS NULL AND k.expires_at > now() AND u.disabled_at IS NULL AND u.oidc_subject IS NULL
		ORDER BY u.login, k.name`)
	if err != nil {
		return nil, fmt.Errorf("list keys of unlinked users: %w", err)
	}
	keys, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (APIKey, error) {
		var k APIKey
		err := row.Scan(&k.Owner, &k.Name, &k.ExpiresAt)
		return k, err
	})
	if err != nil {
		return nil, fmt.Errorf("list keys of unlinked users: %w", err)
	}
	return keys, nil
}

// scanKey đọc một dòng của câu trong Keys.
func scanKey(row pgx.CollectableRow) (APIKey, error) {
	var (
		k             APIKey
		perms         []string
		used, revoked *time.Time
	)
	if err := row.Scan(&k.ID, &k.Owner, &k.Name, &perms, &k.CreatedAt, &k.ExpiresAt, &used, &revoked); err != nil {
		return APIKey{}, err
	}
	for _, p := range perms {
		k.Permissions = append(k.Permissions, Permission(p))
	}
	if used != nil {
		k.LastUsedAt = *used
	}
	if revoked != nil {
		k.RevokedAt = *revoked
	}
	return k, nil
}

// RevokeKey thu hồi khoá name của owner; hiệu lực từ yêu cầu kế tiếp. changed false là khoá đã thu hồi từ trước.
// Không có khoá đó là ErrNotFound.
func (s *Store) RevokeKey(ctx context.Context, owner, name string) (changed bool, err error) {
	err = s.transact(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE siem.api_keys k SET revoked_at = now() FROM siem.users u
			WHERE u.user_id = k.owner_id AND u.login = $1 AND k.name = $2 AND k.revoked_at IS NULL`, owner, name)
		if err != nil {
			return err
		}
		if changed = tag.RowsAffected() > 0; changed {
			return nil
		}
		var found bool
		err = tx.QueryRow(ctx, `SELECT true FROM siem.api_keys k JOIN siem.users u ON u.user_id = k.owner_id
			WHERE u.login = $1 AND k.name = $2`, owner, name).Scan(&found)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: %q has no key %q", ErrNotFound, owner, name)
		}
		return err
	})
	if err != nil {
		return false, fmt.Errorf("revoke key: %w", err)
	}
	return changed, nil
}

// KeyPrincipal là danh tính của một yêu cầu mang khoá keyName của user, người đang giữ role. granted là quyền ghi trên
// khoá: quyền dùng được là phần giao của nó và quyền của role lúc này, còn phạm vi nguồn là của role. TimeZone để
// rỗng: khoá đi REST, nơi giờ viết ra luôn là UTC; Current điền nó cho phần tính theo múi giờ.
func KeyPrincipal(user User, role Role, keyID uuid.UUID, keyName string, granted []string) Principal {
	p := Principal{Actor: "key:" + user.Login + "/" + keyName, UserID: user.ID, Role: role.ID, KeyID: keyID, Scope: role.Scope}
	for _, perm := range role.Permissions() {
		if slices.Contains(granted, string(perm)) {
			p.perms = append(p.perms, perm)
		}
	}
	if !slices.Contains(p.perms, AuditRead) { // khoá hẹp hơn chủ của nó: phạm vi cũng phải hẹp theo
		p.Scope = p.Scope.WithoutAudit()
	}
	return p
}

// selectKey trả chủ của một khoá còn dùng được cùng vai trò đang có lúc này, nên đổi vai trò, khoá người, thu hồi hay
// hết hạn có hiệu lực ở yêu cầu kế tiếp. Người còn phải đổi mật khẩu đầu tiên chưa nhận tài khoản, nên khoá của họ
// chưa dùng được. Cột thứ tư báo đã tới lúc ghi lại last_used_at, cột cuối là chủ có lớp thứ hai chưa: mã đã đăng ký,
// hay được nối với nhà cung cấp (LLD 10 mục 3.1). $3 là mốc của quy tắc vắng: người đã nối mà từ mốc đó chưa thấy lại
// thì khoá của họ ngừng (mục 3.7), vì khoá không đăng nhập nên không ai hỏi nhà cung cấp hộ nó.
const selectKey = `SELECT k.key_id, k.name, k.permissions, k.last_used_at IS NULL OR k.last_used_at <= now() - $2::interval,
    u.user_id, u.login, r.role_id, r.permissions, r.source_ids, r.builtin, u.totp_secret IS NOT NULL OR u.oidc_subject IS NOT NULL
FROM siem.api_keys k JOIN siem.users u ON u.user_id = k.owner_id JOIN siem.roles r ON r.role_id = u.role_id
WHERE k.token_sha256 = $1 AND k.revoked_at IS NULL AND k.expires_at > now() AND u.disabled_at IS NULL
    AND NOT u.must_change_password AND (u.oidc_subject IS NULL OR coalesce(u.last_login_at, u.created_at) > $3)`

// Key trả người đứng sau khoá token. Khoá sai dạng, không có, hết hạn, đã thu hồi hay của người bị khoá: Principal
// zero và lỗi nil. Lỗi khác nil là không hỏi được, KHÔNG phải khoá sai, để script không bỏ khoá vì PostgreSQL chết.
// Gọi ở mỗi yêu cầu REST mang khoá. Dùng đồng thời được.
func (a *Authenticator) Key(ctx context.Context, token logging.Secret) (Principal, error) {
	s := token.Reveal()
	if len(s) != keyLen || !strings.HasPrefix(s, keyPrefix) {
		return Principal{}, nil // chuỗi không thể là khoá thì không tốn một lần hỏi PostgreSQL
	}
	sum := sha256.Sum256([]byte(s))
	p, stale, err := a.lookupKey(ctx, sum[:])
	if err != nil || !stale {
		return p, err
	}
	if err := a.exec(ctx, "UPDATE siem.api_keys SET last_used_at = now() WHERE key_id = $1", p.KeyID); err != nil {
		return Principal{}, fmt.Errorf("record the use of a key: %w", err)
	}
	return p, nil
}

// CheckKeys chạy thử câu tra khoá, để thiếu bảng hay thiếu quyền lộ ra lúc khởi động.
func (a *Authenticator) CheckKeys(ctx context.Context) error {
	_, _, err := a.lookupKey(ctx, make([]byte, sha256.Size))
	return err
}

// lookupKey chạy selectKey cho băm sum. stale báo giờ dùng gần nhất đã cũ hơn keyTouch.
func (a *Authenticator) lookupKey(ctx context.Context, sum []byte) (p Principal, stale bool, err error) {
	rows, err := a.db.Query(ctx, selectKey, sum, keyTouch, a.now().Add(-KeyIdleLimit))
	if err != nil {
		return Principal{}, false, fmt.Errorf("read the key: %w", err)
	}
	var (
		user            User
		keyID           uuid.UUID
		name, roleID    string
		granted, stored []string
		sources         []string
		builtin, found  bool
		second          bool
	)
	_, err = pgx.ForEachRow(rows, []any{&keyID, &name, &granted, &stale, &user.ID, &user.Login, &roleID, &stored, &sources, &builtin, &second},
		func() error { found = true; return nil })
	if err != nil {
		return Principal{}, false, fmt.Errorf("read the key: %w", err)
	}
	role := newRole(roleID, stored, sources, builtin)
	// Khoá của quản trị chưa có lớp thứ hai bị từ chối như khoá lạ: không thì khoá là đường vòng qua lớp đó.
	if !found || (!second && requiresSecondFactor(role)) {
		return Principal{}, false, nil
	}
	return KeyPrincipal(user, role, keyID, name, granted), stale, nil
}
