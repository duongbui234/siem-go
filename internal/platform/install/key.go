package install

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/platform/secretbox"
)

// Khoá của bản cài (SIEM_INSTALL_KEY) khoá mọi bí mật nằm trong PostgreSQL. Tệp này giữ một cái dấu ở siem.install để nhận ra nó: máy dựng lại từ bản sao lưu mà gõ nhầm khoá thì phải biết ngay lúc đó.

// ErrKeyUnknown là lỗi khi bản cài chưa có dấu nào để so: chưa chạy `siemctl migrate up` với khoá.
var ErrKeyUnknown = errors.New("this install has no key check yet: run siemctl migrate up with SIEM_INSTALL_KEY set")

// keyPhrase là câu được khoá lại. Nó không bí mật; thứ cần biết là có mở ra được không.
const keyPhrase = "siem-go"

// KeyCheck đọc dấu đã ghi; ErrKeyUnknown khi chưa có.
func KeyCheck(ctx context.Context, q Querier) ([]byte, error) {
	var check []byte
	if err := q.QueryRow(ctx, "SELECT key_check FROM siem.install").Scan(&check); err != nil {
		return nil, fmt.Errorf("read the install key check: %w", err)
	}
	if check == nil {
		return nil, ErrKeyUnknown
	}
	return check, nil
}

// VerifyKey trả nil khi k đúng là khoá của bản cài id, theo dấu check.
func VerifyKey(check []byte, id uuid.UUID, k secretbox.Key) error {
	got, err := k.Open(check, "install", id.String())
	if err == nil && string(got) != keyPhrase {
		err = secretbox.ErrTampered
	}
	if err != nil {
		return fmt.Errorf("SIEM_INSTALL_KEY is not the key of this install (item 6 of the recovery kit): %w", err)
	}
	return nil
}

// BindKey ghi dấu của k khi bản cài chưa có, hay đòi k khớp dấu đang có. Chỉ siemctl gọi, bằng tài khoản quản trị. Không bao giờ thay dấu cũ: thay được thì một lần gõ nhầm khoá làm mọi bí mật đang cất thành rác
// mà không ai được báo.
func BindKey(ctx context.Context, db interface {
	Querier
	Execer
}, id uuid.UUID, k secretbox.Key,
) error {
	check, err := KeyCheck(ctx, db)
	if errors.Is(err, ErrKeyUnknown) {
		if _, err := db.Exec(ctx, "UPDATE siem.install SET key_check = $1 WHERE key_check IS NULL", k.Seal([]byte(keyPhrase), "install", id.String())); err != nil {
			return fmt.Errorf("write the install key check: %w", err)
		}
		return nil
	}
	if err != nil {
		return err
	}
	return VerifyKey(check, id, k)
}
