package auth

import "time"

// SetAfterVerify đặt việc chạy giữa phép kiểm mật khẩu và giao dịch tạo phiên, để bài thử đổi tài khoản đúng khe đó.
func (a *Authenticator) SetAfterVerify(f func()) { a.afterVerify = f }

// SetDummy thay băm giả dùng cho tên không có thật, để bài về phép đếm không đo tốc độ Argon2id.
func (a *Authenticator) SetDummy(h PasswordHash) { a.dummy = h }

// SetWait thay hạn chờ một chỗ băm.
func (a *Authenticator) SetWait(d time.Duration) { a.wait = d }
