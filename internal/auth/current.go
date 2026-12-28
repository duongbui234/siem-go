package auth

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// selectCurrent đọc một người cùng vai trò lúc này, và khoá keyID của họ nếu khoá còn dùng được. LEFT JOIN để phân
// biệt "người không còn được vào" (không dòng) với "khoá không còn dùng được" (dòng có khoá NULL). Cột cuối là múi giờ
// của bản cài, lấy bằng câu con như selectSession: câu tìm cần nó cho hour(), weekday(), strftime() (ADR-0048).
const selectCurrent = `SELECT u.user_id, u.login, r.role_id, r.permissions, r.source_ids, r.builtin, k.name, k.permissions,
    coalesce((SELECT time_zone FROM siem.install), ''), u.totp_secret IS NOT NULL, u.oidc_subject IS NOT NULL
FROM siem.users u
JOIN siem.roles r ON r.role_id = u.role_id
LEFT JOIN siem.api_keys k ON k.key_id = $2 AND k.owner_id = u.user_id AND k.revoked_at IS NULL AND k.expires_at > now()
    AND (u.oidc_subject IS NULL OR coalesce(u.last_login_at, u.created_at) > $3)
WHERE u.user_id = $1 AND u.disabled_at IS NULL AND NOT u.must_change_password`

// Current trả quyền lúc này của người userID, qua khoá keyID nếu khác zero. Dùng cho việc làm thay một người sau khi
// họ đã đi: câu tìm chạy nền kiểm lại quyền ngay trước khi đọc kho, nên bị khoá, hạ quyền hay thu hồi khoá sau lúc
// đặt câu là câu đó không chạy (INV-09). Principal zero và lỗi nil là người đó, hay khoá đó, không còn được vào; lỗi
// khác nil là không hỏi được. Principal mang múi giờ của bản cài, kể cả khi đi bằng khoá. Dùng đồng thời được.
func (a *Authenticator) Current(ctx context.Context, userID, keyID uuid.UUID) (Principal, error) {
	rows, err := a.db.Query(ctx, selectCurrent, userID, keyID, a.now().Add(-KeyIdleLimit))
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
		zone            string
		linked          bool
	)
	_, err = pgx.ForEachRow(rows, []any{&user.ID, &user.Login, &roleID, &stored, &sources, &builtin, &keyName, &granted, &zone, &user.HasTOTP, &linked},
		func() error { found = true; return nil })
	if err != nil {
		return Principal{}, fmt.Errorf("read the owner: %w", err)
	}
	role := newRole(roleID, stored, sources, builtin)
	// Việc chạy nền không có phiên, nên lớp thứ hai là mã đã đăng ký, hay việc người đó được nối với nhà cung cấp: lớp hai
	// của họ nằm ở đó và đã được kiểm lúc đăng nhập (LLD 10 mục 3.1).
	user.NoSecondFactor = !user.HasTOTP && !linked
	var p Principal
	switch {
	case !found:
		return Principal{}, nil
	case keyID == uuid.Nil:
		p = UserPrincipal(user, role)
	case keyName == nil, user.NoSecondFactor && requiresSecondFactor(role):
		return Principal{}, nil
	default:
		p = KeyPrincipal(user, role, keyID, *keyName, granted)
	}
	p.TimeZone = zone
	return p, nil
}
