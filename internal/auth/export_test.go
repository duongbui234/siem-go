package auth

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// SetAfterVerify đặt việc chạy giữa phép kiểm mật khẩu và giao dịch tạo phiên, để bài thử đổi tài khoản đúng khe đó.
func (a *Authenticator) SetAfterVerify(f func()) { a.afterVerify = f }

// SetDummy thay băm giả dùng cho tên không có thật, để bài về phép đếm không đo tốc độ Argon2id.
func (a *Authenticator) SetDummy(h PasswordHash) { a.dummy = h }

// SetWait thay hạn chờ một chỗ băm.
func (a *Authenticator) SetWait(d time.Duration) { a.wait = d }

// SetNow thay đồng hồ của mã TOTP và của quy tắc khoá vắng.
func (a *Authenticator) SetNow(now func() time.Time) { a.now = now }

// Reserve chạy riêng câu giữ chỗ lần thử, cho bài đo giờ của nó.
func (a *Authenticator) Reserve(ctx context.Context, login string) error {
	_, err := a.reserve(ctx, login, false)
	return err
}

// Recheck hỏi lại về người userID như một yêu cầu đã thấy tới giờ: bài hai tab cần nhiều yêu cầu cùng qua bước tra
// phiên trước khi ai giành lượt.
func (a *Authenticator) Recheck(ctx context.Context, userID uuid.UUID) error {
	return a.recheck(ctx, userID)
}
