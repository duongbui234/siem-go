package auth

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
)

// Tài khoản khẩn cấp (LLD 10 mục 3.2): một quản trị để dành cho lúc nhà cung cấp danh tính chết. Nó được tạo một lần
// bằng siemctl với mật khẩu, khoá TOTP và mã khôi phục sinh sẵn, rồi cất đi. Đổi lại việc là một đường vào đứng ngoài
// mọi thứ khác, mỗi lần dùng đều được báo cho mọi kênh (T-62), và không việc nào được lặng lẽ mở thêm đường từ nó: không
// đổi vai trò, không gỡ mã, không tạo khoá API, không tính là quản trị còn lại.

const (
	// EmergencyPasswordLen là số ký tự của mật khẩu sinh cho tài khoản khẩn cấp: 24 ký tự base32 là 120 bit, không đoán
	// được, và vẫn chép tay được từ tờ giấy.
	EmergencyPasswordLen = 24
	// EmergencyUntriedAfter là quãng không ai đăng nhập thử mà quá đó trang sức khoẻ nhắc. Đường dự phòng không ai thử
	// thì không biết nó còn mở được không: mật khẩu cất nhầm chỗ, khoá bản cài đã đổi, đồng hồ máy lệch.
	EmergencyUntriedAfter = 90 * 24 * time.Hour
)

// ErrEmergency là việc không làm được với tài khoản khẩn cấp: nó luôn là quản trị, luôn có mã hai lớp, và không có khoá
// API.
var ErrEmergency = errors.New("not allowed for an emergency account")

// EmergencyKit là những thứ được in ra đúng một lần khi tạo tài khoản khẩn cấp. Mỗi trường đọc được là một bí mật; bảng
// chỉ giữ băm của mật khẩu và mã khôi phục, còn khoá TOTP thì niêm, nên mất bộ này là phải tạo tài khoản khác.
type EmergencyKit struct {
	Password      logging.Secret
	TOTPKey       logging.Secret // base32, để gõ tay vào ứng dụng sinh mã
	URL           logging.Secret // địa chỉ otpauth, mang cả khoá
	RecoveryCodes []logging.Secret

	hash   PasswordHash
	secret []byte
}

// NewEmergencyKit sinh bộ cho tài khoản login (đã qua NormaliseLogin). Tách khỏi CreateEmergency để phép băm mật khẩu,
// thứ chậm có chủ ý, chạy trước khi mở giao dịch. Lỗi chỉ khi không băm được.
func NewEmergencyKit(login string) (EmergencyKit, error) {
	password := randomPassword(login, EmergencyPasswordLen)
	hash, err := HashPassword(login, password)
	if err != nil {
		return EmergencyKit{}, fmt.Errorf("prepare the emergency account: %w", err)
	}
	secret := newTOTPSecret()
	return EmergencyKit{
		Password: password, TOTPKey: logging.Secret(base32Text.EncodeToString(secret)),
		URL: logging.Secret(otpauthURL(login, secret)), RecoveryCodes: newRecoveryCodes(), hash: hash, secret: secret,
	}, nil
}

// CreateEmergency tạo tài khoản khẩn cấp login từ bộ kit (của NewEmergencyKit), trả mã của nó. Khoá TOTP được niêm bằng
// key, khoá của bản cài, và đăng ký sẵn: để tới lần vào đầu thì ai cầm mật khẩu trước sẽ gắn điện thoại của mình. Mật
// khẩu không có hạn và không bị ép đổi, vì người đầu tiên đổi nó sẽ làm tờ giấy đã cất thành sai.
//
// Lỗi: ErrBadName, ErrExists, hay lỗi của PostgreSQL. Chặn tới khi xong hay ctx huỷ.
func (s *Store) CreateEmergency(ctx context.Context, login string, kit EmergencyKit, key secretbox.Key) (uuid.UUID, error) {
	if err := CheckLogin(login); err != nil {
		return uuid.Nil, err
	}
	if kit.hash == "" {
		return uuid.Nil, errors.New("create the emergency account: the kit was not made by NewEmergencyKit")
	}
	id := uuid.New()
	sealed := key.Seal(kit.secret, bindTOTP, id.String())
	err := s.transact(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO siem.users (user_id, login, role_id, password_hash, totp_secret, emergency)
			VALUES ($1, $2, $3, $4, $5, true)`, id, login, RoleAdmin, string(kit.hash), sealed); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO siem.recovery_codes (user_id, code_sha256) SELECT $1, unnest($2::bytea[])",
			id, recoveryHashes(kit.RecoveryCodes))
		return err
	})
	if err != nil {
		return uuid.Nil, fmt.Errorf("create the emergency account %q: %w", login, constraintError(err))
	}
	return id, nil
}

// UntriedEmergencies trả tên các tài khoản khẩn cấp đang bật mà từ trước mốc before chưa ai đăng nhập vào; tài khoản
// chưa dùng lần nào tính từ lúc tạo. Đọc khung nhìn siem.emergency_accounts, nên siem_app của jobs gọi được dù không đọc
// được bảng người.
func (s *Store) UntriedEmergencies(ctx context.Context, before time.Time) ([]string, error) {
	rows, err := s.db.Query(ctx, "SELECT login FROM siem.emergency_accounts WHERE NOT disabled AND last_tried < $1 ORDER BY login", before)
	if err != nil {
		return nil, fmt.Errorf("read the emergency accounts: %w", err)
	}
	logins, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("read the emergency accounts: %w", err)
	}
	return logins, nil
}

// HasEmergency cho biết có tài khoản khẩn cấp đang bật không. Bản cài đăng nhập qua nhà cung cấp mà không có thì ngày
// nhà cung cấp chết không ai vào được. Đọc khung nhìn siem.emergency_accounts, nên cả jobs (siem_app) lẫn api đều hỏi
// được.
func (s *Store) HasEmergency(ctx context.Context) (bool, error) {
	rows, err := s.db.Query(ctx, "SELECT EXISTS (SELECT 1 FROM siem.emergency_accounts WHERE NOT disabled)")
	if err != nil {
		return false, fmt.Errorf("read the emergency accounts: %w", err)
	}
	has, err := pgx.CollectExactlyOneRow(rows, pgx.RowTo[bool])
	if err != nil {
		return false, fmt.Errorf("read the emergency accounts: %w", err)
	}
	return has, nil
}

// EmergencyUse là một lần tài khoản khẩn cấp vào được.
type EmergencyUse struct {
	Login    string
	ClientIP netip.Addr
}

// Alarm xếp tin về một lần vào của tài khoản khẩn cấp, bằng giao dịch tx đang tạo phiên: phiên được ghi thì tin cũng
// được ghi. auth chạy nó trong một savepoint, nên lỗi của nó chỉ mất tin chứ không chặn người đang vào. app nối nó vào
// hộp thư chờ của notify; auth không biết có những kênh nào. Hàm tự ghi log khi hỏng.
type Alarm func(ctx context.Context, tx pgx.Tx, use EmergencyUse) error

// raise báo lần vào use trong một savepoint của tx. Trả lỗi khi tin không xếp được; tx vẫn dùng tiếp được.
func (a *Authenticator) raise(ctx context.Context, tx pgx.Tx, use EmergencyUse) error {
	if a.alarm == nil {
		return errors.New("no alarm is wired in this process")
	}
	return pgdb.Transact(ctx, tx, func(sp pgx.Tx) error { return a.alarm(ctx, sp, use) })
}
