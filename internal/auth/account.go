package auth

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Việc người đang đăng nhập làm với tài khoản của mình (LLD 07 mục 3.5, 3.7): xem phiên, đóng phiên khác, đổi mật
// khẩu. Mọi hàm nhận người từ phiên đã qua kiểm quyền, không bao giờ từ một trường của form, nên không ai đụng được
// tài khoản khác.

// ErrSamePassword là mật khẩu mới trùng mật khẩu đang dùng. Với mật khẩu đầu do người khác đặt, để trùng là người
// đó vẫn đăng nhập thay được.
var ErrSamePassword = fmt.Errorf("%w: it is the current one", ErrBadPassword)

// Tên trong kiểm toán của hai việc đổi.
const (
	ActionChangePassword = "user.password"
	ActionCloseSessions  = "auth.close_sessions"
)

// SessionInfo là một phiên còn sống, cho trang "của tôi".
type SessionInfo struct {
	Current   bool // phiên đang xem trang này
	Created   time.Time
	LastSeen  time.Time
	ClientIP  netip.Addr // zero khi không ghi được
	UserAgent string     // do trình duyệt tự khai: chữ của người ngoài
}

// selectSessions liệt kê các phiên còn dùng được của một người, phiên đang dùng đứng đầu.
const selectSessions = `SELECT token_sha256 = $2, created_at, last_seen_at, client_ip, user_agent FROM siem.sessions
WHERE user_id = $1 AND expires_at > now() AND last_seen_at > now() - $3::interval
ORDER BY token_sha256 = $2 DESC, last_seen_at DESC, created_at DESC`

// Sessions trả các phiên còn sống của by, tối đa MaxSessions. token là token của yêu cầu này, để đánh dấu phiên đó.
func (a *Authenticator) Sessions(ctx context.Context, token logging.Secret, by Principal) ([]SessionInfo, error) {
	sum := sha256.Sum256([]byte(token))
	rows, err := a.db.Query(ctx, selectSessions, by.UserID, sum[:], SessionIdle)
	if err != nil {
		return nil, fmt.Errorf("read sessions: %w", err)
	}
	var (
		s    SessionInfo
		ip   *netip.Addr
		list []SessionInfo
	)
	_, err = pgx.ForEachRow(rows, []any{&s.Current, &s.Created, &s.LastSeen, &ip, &s.UserAgent}, func() error {
		s.ClientIP = netip.Addr{}
		if ip != nil {
			s.ClientIP = *ip
		}
		list = append(list, s)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read sessions: %w", err)
	}
	return list, nil
}

// CloseOtherSessions xoá mọi phiên của by trừ phiên mang token, cùng dòng kiểm toán trong một giao dịch. Không có
// phiên nào khác thì không làm gì. Lỗi pgdb.ErrCommitUnknown: không biết đã đóng chưa.
func (a *Authenticator) CloseOtherSessions(ctx context.Context, token logging.Secret, by Principal, from Origin) error {
	sum := sha256.Sum256([]byte(token))
	return audit.Do(ctx, a.db, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(ctx, "DELETE FROM siem.sessions WHERE user_id = $1 AND token_sha256 <> $2", by.UserID, sum[:])
		if err != nil {
			return audit.Entry{}, fmt.Errorf("close sessions: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, audit.ErrNoChange
		}
		return audit.Entry{
			Actor: by.Actor, Action: ActionCloseSessions, Object: by.Actor, Result: audit.OK,
			ClientIP: from.ClientIP, RequestID: from.RequestID,
			Detail: map[string]int64{"closed": tag.RowsAffected()},
		}, nil
	})
}

// ChangePassword đổi mật khẩu của by từ current sang next: đóng mọi phiên của người đó, kể cả phiên đang dùng, và
// trả một phiên mới. Phiên bị lấy trộm trước đó chết cùng mật khẩu cũ.
//
// Mật khẩu cũ được kiểm y như lúc đăng nhập, nên ai cầm một phiên không đoán được mật khẩu nhanh hơn người đứng
// ngoài: cùng số đếm theo tài khoản và địa chỉ, cùng trần băm. next được kiểm luật trước, để gõ mật khẩu mới quá
// ngắn không tốn một lần thử.
//
// Đổi xong thì mật khẩu là của riêng người đó: cờ phải đổi và hạn của mật khẩu đầu bỏ đi.
//
// Lỗi: ErrCannotGrant (by vào qua nhà cung cấp nên không dùng mật khẩu), ErrBadPassword (next không đạt;
// ErrSamePassword là một trường hợp), ErrDenied (current sai hay tài khoản đang phải chờ), ErrBusy, *ThrottledError, pgdb.ErrCommitUnknown (không biết đã đổi chưa), hay lỗi của PostgreSQL.
func (a *Authenticator) ChangePassword(ctx context.Context, by Principal, current, next logging.Secret, from Origin) (Session, error) {
	if by.NoPassword {
		return Session{}, ErrCannotGrant // người vào qua nhà cung cấp không có mật khẩu để đổi (LLD 10 mục 3.6)
	}
	if err := CheckPassword(by.Actor, next); err != nil {
		return Session{}, err
	}
	if SamePassword(current, next) {
		return Session{}, ErrSamePassword
	}
	var fresh Session
	err := a.withPassword(ctx, ActionChangePassword, by.Actor, current, from, func(account reserved) error {
		hash, err := HashPassword(by.Actor, next) // vẫn trong chỗ băm của lần kiểm
		if err != nil {
			return err
		}
		return audit.Do(ctx, a.db, func(tx pgx.Tx) (audit.Entry, error) {
			tag, err := tx.Exec(ctx, `UPDATE siem.users SET password_hash = $3, failed_logins = 0, retry_at = NULL,
must_change_password = false, password_expires_at = NULL
WHERE user_id = $1 AND password_hash = $2 AND disabled_at IS NULL`, account.id, string(account.hash), string(hash))
			if err != nil {
				return audit.Entry{}, fmt.Errorf("set the password: %w", err)
			}
			if tag.RowsAffected() == 0 {
				return audit.Entry{}, ErrDenied // bị khoá hay được đặt lại mật khẩu trong lúc đang băm
			}
			var batch pgx.Batch
			batch.Queue("DELETE FROM siem.login_steps WHERE user_id = $1", account.id) // bước chờ của mật khẩu cũ
			batch.Queue("DELETE FROM siem.sessions WHERE user_id = $1", account.id)
			// Phiên mới giữ lớp thứ hai của phiên đang dùng: người đã có mã không bị đá ra vì đổi mật khẩu.
			fresh, err = addSession(ctx, tx, &batch, account.id, from, factor{passed: !by.mfaAt.IsZero(), at: by.mfaAt}, lifetime{})
			if err != nil {
				return audit.Entry{}, err
			}
			return audit.Entry{
				Actor: by.Actor, Action: ActionChangePassword, Object: by.Actor, Result: audit.OK,
				ClientIP: from.ClientIP, RequestID: from.RequestID,
			}, nil
		})
	})
	if err != nil {
		return Session{}, fmt.Errorf("change password: %w", err)
	}
	return fresh, nil
}
