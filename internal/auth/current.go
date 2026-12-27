package auth

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// selectCurrent đọc một người cùng vai trò lúc này, và khoá keyID của họ nếu khoá còn dùng được. LEFT JOIN để phân
// biệt "người không còn được vào" (không dòng) với "khoá không còn dùng được" (dòng có khoá NULL).
const selectCurrent = `SELECT u.user_id, u.login, r.role_id, r.permissions, r.source_ids, r.builtin, k.name, k.permissions
FROM siem.users u
JOIN siem.roles r ON r.role_id = u.role_id
LEFT JOIN siem.api_keys k ON k.key_id = $2 AND k.owner_id = u.user_id AND k.revoked_at IS NULL AND k.expires_at > now()
WHERE u.user_id = $1 AND u.disabled_at IS NULL`

// Current trả quyền lúc này của người userID, qua khoá keyID nếu khác zero. Dùng cho việc làm thay một người sau khi
// họ đã đi: câu tìm chạy nền kiểm lại quyền ngay trước khi đọc kho, nên bị khoá, hạ quyền hay thu hồi khoá sau lúc
// đặt câu là câu đó không chạy (INV-09). Principal zero và lỗi nil là người đó, hay khoá đó, không còn được vào; lỗi
// khác nil là không hỏi được. Dùng đồng thời được.
func (a *Authenticator) Current(ctx context.Context, userID, keyID uuid.UUID) (Principal, error) {
	rows, err := a.db.Query(ctx, selectCurrent, userID, keyID)
	if err != nil {
		return Principal{}, fmt.Errorf("read the owner: %w", err)
	}
	var (
		user            User
		roleID          string
		stored, sources []string
		builtin, found  bool
		keyName         *string
		granted         []string
	)
	_, err = pgx.ForEachRow(rows, []any{&user.ID, &user.Login, &roleID, &stored, &sources, &builtin, &keyName, &granted},
		func() error { found = true; return nil })
	if err != nil {
		return Principal{}, fmt.Errorf("read the owner: %w", err)
	}
	role := newRole(roleID, stored, sources, builtin)
	switch {
	case !found:
		return Principal{}, nil
	case keyID == uuid.Nil:
		return UserPrincipal(user, role), nil
	case keyName == nil:
		return Principal{}, nil
	}
	return KeyPrincipal(user, role, keyID, *keyName, granted), nil
}
