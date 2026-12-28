package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Nối một người đang có với một danh tính của nhà cung cấp (LLD 10 mục 3.6). Chỉ làm bằng tay, từ siemctl, với mã
// subject chép từ dòng kiểm toán của lần bị từ chối: nối tự động theo tên hay email là trao tài khoản cho ai đặt được
// tên đó ở nhà cung cấp (T-53).

// Tên trong kiểm toán của việc nối và gỡ.
const (
	ActionUserLink   = "user.link"
	ActionUserUnlink = "user.unlink"
)

var (
	// ErrLinked là danh tính đó đã nối với một người khác.
	ErrLinked = errors.New("this identity is already linked to another user")
	// ErrAlreadyLinked là người đó đang nối với một danh tính khác; gỡ trước, để một lệnh gõ nhầm không lặng lẽ thay.
	ErrAlreadyLinked = errors.New("the user is linked to another identity; unlink it first")
	// ErrBadSubject là mã subject không cất được: rỗng, quá 255 byte, không phải UTF-8 hay có byte NUL.
	ErrBadSubject = errors.New("the subject is empty, longer than 255 bytes or not text")
)

// LinkOIDC nối người login với danh tính (issuer, subject); changed false là họ đã nối đúng danh tính đó rồi. Từ đó họ
// đăng nhập qua nhà cung cấp và giữ nguyên tên, vai trò, lịch sử. Mọi phiên của họ bị đóng; mật khẩu đầu chưa đổi bị
// bỏ (dropFirstPassword). issuer phải đúng như cấu hình của api, nếu không lượt đăng nhập không tìm ra họ.
//
// Lỗi: ErrNotFound, ErrEmergency (tài khoản khẩn cấp không nối được: đường dự phòng không được phụ thuộc nhà cung
// cấp), ErrLinked, ErrAlreadyLinked, ErrBadSubject, hay lỗi của PostgreSQL.
func (s *Store) LinkOIDC(ctx context.Context, login, issuer, subject string) (changed bool, err error) {
	if issuer == "" || !validSubject(subject) {
		return false, ErrBadSubject
	}
	err = s.transact(ctx, func(tx pgx.Tx) error {
		id, emergency, was, err := lockLink(ctx, tx, login)
		switch {
		case err != nil:
			return err
		case emergency:
			return ErrEmergency
		case was.subject == subject && was.issuer == issuer:
			return nil
		case was.subject != "":
			return ErrAlreadyLinked
		}
		changed = true
		if _, err := tx.Exec(ctx, "UPDATE siem.users SET oidc_issuer = $2, oidc_subject = $3 WHERE user_id = $1", id, issuer, subject); err != nil {
			return fmt.Errorf("link the user: %w", constraintError(err))
		}
		if err := dropFirstPassword(ctx, tx, id); err != nil {
			return err
		}
		return endSessions(ctx, tx, login)
	})
	return changed && err == nil, err
}

// UnlinkOIDC gỡ người login khỏi danh tính của nhà cung cấp và đóng mọi phiên của họ; changed false là họ chưa nối.
// Người được tạo từ nhà cung cấp không có mật khẩu, nên sau đó muốn họ vào được thì phải đặt mật khẩu, và khi OIDC
// bật thì mật khẩu vẫn không vào được. Lỗi: ErrNotFound, hay lỗi của PostgreSQL.
func (s *Store) UnlinkOIDC(ctx context.Context, login string) (changed bool, err error) {
	err = s.transact(ctx, func(tx pgx.Tx) error {
		id, _, was, err := lockLink(ctx, tx, login)
		if err != nil || was.subject == "" {
			return err
		}
		changed = true
		_, err = tx.Exec(ctx, `UPDATE siem.users SET oidc_issuer = NULL, oidc_subject = NULL, oidc_refresh_token = NULL,
			oidc_refresh_at = NULL WHERE user_id = $1`, id)
		if err != nil {
			return fmt.Errorf("unlink the user: %w", err)
		}
		return endSessions(ctx, tx, login)
	})
	return changed && err == nil, err
}

// identity là danh tính đang nối của một người; zero là chưa nối.
type identity struct{ issuer, subject string }

// lockLink đọc và khoá dòng người login cho việc nối hay gỡ, nên một lượt đăng nhập chạy cùng lúc không chen vào giữa.
// Lỗi bọc ErrNotFound khi không có người đó.
func lockLink(ctx context.Context, tx pgx.Tx, login string) (id uuid.UUID, emergency bool, was identity, err error) {
	row := tx.QueryRow(ctx, `SELECT user_id, emergency, coalesce(oidc_issuer, ''), coalesce(oidc_subject, '')
		FROM siem.users WHERE login = $1 FOR UPDATE`, login)
	switch err := row.Scan(&id, &emergency, &was.issuer, &was.subject); {
	case errors.Is(err, pgx.ErrNoRows):
		return uuid.Nil, false, identity{}, fmt.Errorf("user %q: %w", login, ErrNotFound)
	case err != nil:
		return uuid.Nil, false, identity{}, fmt.Errorf("read user: %w", err)
	}
	return id, emergency, was, nil
}
