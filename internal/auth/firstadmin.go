package auth

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Người quản trị đầu tiên của một bản cài (LLD 11b mục 3.11). `siemctl install` gọi nó qua `siemctl user first-admin`,
// vì lúc đó chưa có ai đăng nhập được để tạo người trên web.

// FirstAdminResult nói FirstAdmin đã làm gì. Mọi giá trị khác FirstAdminKept nghĩa là mật khẩu vừa đưa vào đang có
// hiệu lực, nên người gọi phải hiện nó ra.
type FirstAdminResult int

// Ba kết quả của FirstAdmin.
const (
	FirstAdminKept     FirstAdminResult = iota // đã có người quản trị: không đổi gì
	FirstAdminCreated                          // vừa tạo
	FirstAdminReissued                         // cấp mật khẩu mới cho người quản trị chưa đổi mật khẩu đầu
)

// NewFirstPassword sinh mật khẩu đầu cho login (đã qua NormaliseLogin) và băm nó. Tách khỏi FirstAdmin để phép băm,
// thứ chậm có chủ ý, chạy trước khi mở giao dịch. Lỗi chỉ khi không băm được.
func NewFirstPassword(login string) (logging.Secret, PasswordHash, error) {
	password := firstPassword(login)
	hash, err := HashPassword(login, password)
	if err != nil {
		return "", "", fmt.Errorf("prepare the first password: %w", err)
	}
	return password, hash, nil
}

// FirstAdmin làm cho bản cài có một người quản trị đăng nhập được, với mật khẩu đầu có băm là hash. Mật khẩu đó phải
// đổi ở lần đăng nhập đầu và hết hạn sau FirstPasswordLifetime.
//
// Chưa có quản trị nào đang dùng được (tài khoản khẩn cấp không tính, như keepAnAdmin) thì tạo login. Đã có thì không
// làm gì, trừ khi reissue: lúc đó, nếu chính login còn là quản trị và CHƯA đổi mật khẩu đầu, thì đặt lại mật khẩu và
// đóng mọi phiên của họ. Người gọi chỉ đặt reissue khi bản cài chưa xong lần nào: lần chạy trước có thể bị giết sau
// khi tạo người mà trước khi in mật khẩu, và không ai lấy lại được nó. Mật khẩu người ta đã tự đổi thì không bao giờ
// bị ghi đè.
//
// Không chặn hai lần gọi chạy đồng thời bằng khoá: lần sau đụng ràng buộc tên đăng nhập và trả ErrExists. Lỗi:
// ErrBadName, ErrExists (login đã có nhưng không phải quản trị đang dùng được), hay lỗi của PostgreSQL.
func (s *Store) FirstAdmin(ctx context.Context, login string, hash PasswordHash, reissue bool) (FirstAdminResult, error) {
	result := FirstAdminKept
	err := s.transact(ctx, func(tx pgx.Tx) error {
		var admins int
		row := tx.QueryRow(ctx, "SELECT count(*) FROM siem.users WHERE role_id = $1 AND disabled_at IS NULL AND NOT emergency", RoleAdmin)
		if err := row.Scan(&admins); err != nil {
			return fmt.Errorf("count admins: %w", err)
		}
		switch {
		case admins == 0:
			if _, err := NewStore(tx).CreateUser(ctx, login, RoleAdmin, hash); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE siem.users SET must_change_password = true,
				password_expires_at = now() + $2::interval WHERE login = $1`, login, FirstPasswordLifetime); err != nil {
				return fmt.Errorf("mark the first password: %w", err)
			}
			result = FirstAdminCreated
		case reissue:
			tag, err := tx.Exec(ctx, `UPDATE siem.users SET password_hash = $3, password_expires_at = now() + $4::interval,
				failed_logins = 0, retry_at = NULL
				WHERE login = $1 AND role_id = $2 AND disabled_at IS NULL AND NOT emergency AND must_change_password`,
				login, RoleAdmin, string(hash), FirstPasswordLifetime)
			if err != nil {
				return fmt.Errorf("reissue the first password: %w", err)
			}
			if tag.RowsAffected() == 0 {
				return nil
			}
			result = FirstAdminReissued
			return endSessions(ctx, tx, login)
		}
		return nil
	})
	if err != nil {
		return FirstAdminKept, fmt.Errorf("first administrator %q: %w", login, err)
	}
	return result, nil
}
