package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Lớp thứ hai của đăng nhập (LLD 10 mục 3.1): đăng ký mã, bước chờ mã sau mật khẩu, mã khôi phục, gỡ mã. Phép tính mã
// nằm ở totp.go; đây là phần giữ trạng thái trong PostgreSQL. Mọi đường đoán mã đi qua đúng các bộ đếm của mật khẩu
// (theo tài khoản và theo địa chỉ, T-50), nên không có lối đoán nào nhanh hơn lối kia.

const (
	// StepLifetime là hạn của bước chờ mã: đủ để mở điện thoại, không đủ để bỏ quên trên máy chung.
	StepLifetime = 5 * time.Minute
	// maxSteps là số bước chờ cùng lúc của một người; bước mới đẩy bước cũ nhất ra.
	maxSteps = 3
	// maxNextPath là số byte tối đa của đường quay lại được giữ trong bước chờ, đúng trần của cột.
	maxNextPath = 2048
	// enrolLifetime là hạn của ô niêm chở khoá TOTP qua lại giữa trang đăng ký và lần gửi mã.
	enrolLifetime = 10 * time.Minute

	// Hai chuỗi buộc hộp niêm vào đúng chỗ dùng của nó, cùng với mã người: khoá đã đăng ký và khoá đang đăng ký.
	bindTOTP  = "totp"
	bindEnrol = "totp-enrol"
)

// Tên trong kiểm toán của ba việc với lớp thứ hai. "auth.code" là một lần nhập mã sai.
const (
	ActionEnrolTOTP  = "user.mfa_enrol"
	ActionRemoveTOTP = "user.mfa_remove"
	ActionCode       = "auth.code"
)

var (
	// ErrNoStep là không có đăng nhập nào đang chờ mã: hết 5 phút, đã bị bước mới đẩy ra, hay tài khoản vừa đổi. Người
	// dùng làm lại từ ô mật khẩu.
	ErrNoStep = errors.New("no login is waiting for a code")
	// ErrEnrolled là người đó đã có mã hai lớp; muốn đổi điện thoại thì gỡ trước.
	ErrEnrolled = errors.New("a second factor is already set up")
	// ErrNotEnrolled là người đó chưa có mã hai lớp để gỡ.
	ErrNotEnrolled = errors.New("no second factor is set up")
	// ErrEnrolExpired là ô niêm của trang đăng ký không mở được: quá 10 phút, bị sửa, hay của người khác.
	ErrEnrolExpired = errors.New("this second factor setup page has expired")
	// ErrStaleSession là người không có mật khẩu xin đăng ký mã bằng một phiên đã mở quá lâu: phải đăng nhập lại, để
	// ai lấy được phiên cũ không gắn được điện thoại của mình vào tài khoản.
	ErrStaleSession = errors.New("sign in again to set up a second factor")
)

// SignIn là kết quả của một lần gõ đúng mật khẩu: đúng một trong hai trường có giá trị. Đăng nhập qua nhà cung cấp
// (ticket 51) trả cùng kiểu này, nên trang web không cần biết người dùng vào bằng đường nào.
type SignIn struct {
	Session Session        // phiên đã tạo; zero khi còn phải nhập mã
	Pending logging.Secret // token của bước chờ mã, đi vào cookie riêng; rỗng khi đã có phiên
}

// CodeLogin là kết quả của việc gửi mã cho một bước chờ.
type CodeLogin struct {
	Session Session
	Next    string // đường sẽ quay lại, đúng như Login nhận; rỗng khi không có hay không giữ được
	// TimeZone là múi giờ của bản cài, có cả khi mã sai (miễn là bước chờ còn đó), để trang in được giờ máy chủ.
	TimeZone string
}

// Enrolment là một khoá TOTP đang chờ người dùng xác nhận. Chưa được cất ở đâu: nó chỉ đi trong trang.
type Enrolment struct {
	Key    string         // khoá dạng base32, cho người gõ tay vào ứng dụng
	URL    logging.Secret // địa chỉ otpauth, cho mã QR; chứa khoá
	Sealed string         // khoá và hạn, niêm bằng khoá bản cài; trang gửi nó lại cùng mã
}

// secondCode là một lớp thứ hai đã kiểm xong phần không đụng bảng: hoặc một bước TOTP, hoặc một mã khôi phục còn phải
// đánh dấu đã dùng.
type secondCode struct {
	step     *int64 // nil với mã khôi phục
	recovery []byte // SHA-256 của mã khôi phục; nil với TOTP
}

// kind là chữ đi vào chi tiết kiểm toán.
func (c secondCode) kind() string {
	if c.step != nil {
		return "totp"
	}
	return "recovery"
}

// newSecret sinh một token phiên hay token bước chờ: 256 bit ngẫu nhiên.
func newSecret() logging.Secret {
	raw := make([]byte, tokenBytes)
	_, _ = rand.Read(raw) // không bao giờ lỗi
	return logging.Secret(base64.RawURLEncoding.EncodeToString(raw))
}

// keepNext trả next nếu cất được vào cột text của bước chờ. Đường này tới từ địa chỉ mà người khác gửi được: để byte
// lạ làm hỏng câu INSERT thì một đường link đủ làm nạn nhân không đăng nhập được.
func keepNext(next string) string {
	if len(next) > maxNextPath || !utf8.ValidString(next) || strings.ContainsRune(next, 0) {
		return ""
	}
	return next
}

// queueStep thêm vào batch việc ghi một bước chờ mã của người userID và trả token của nó: dọn bước hết hạn và bước
// cũ nhất nếu đã đủ maxSteps, rồi chèn bước mới. oidc là bước của một lượt đăng nhập qua nhà cung cấp, và refresh là
// refresh token đã niêm của lượt đó (nil khi không có). Người gọi phải đang giữ khoá dòng người trong cùng giao dịch,
// để các lần cùng lúc không vượt trần.
func queueStep(batch *pgx.Batch, userID, next string, oidc bool, refresh []byte) logging.Secret {
	token := newSecret()
	sum := sha256.Sum256([]byte(token.Reveal()))
	batch.Queue(`DELETE FROM siem.login_steps WHERE user_id = $1 AND (expires_at <= now() OR token_sha256 IN
		(SELECT token_sha256 FROM siem.login_steps WHERE user_id = $1 AND expires_at > now()
		 ORDER BY created_at DESC, token_sha256 OFFSET $2))`, userID, maxSteps-1)
	batch.Queue(`INSERT INTO siem.login_steps (token_sha256, user_id, expires_at, next_path, oidc, refresh_token)
		VALUES ($1, $2, now() + $3::interval, $4, $5, $6)`, sum[:], userID, StepLifetime, keepNext(next), oidc, refresh)
	return token
}

// pend ghi một bước chờ mã cho người vừa gõ đúng mật khẩu và trả token của nó. Số lần sai của họ KHÔNG được xoá: nếu
// xoá, kẻ biết mật khẩu cứ xen một lần mật khẩu giữa hai lần đoán mã là đoán không giới hạn (T-61).
//
// Câu đầu khoá dòng người và chỉ khoá được khi mật khẩu chưa đổi, người chưa bị khoá và vẫn còn mã: ba lần đăng nhập
// cùng lúc không vượt trần ba bước, và đổi mật khẩu chạy cùng lúc không để lại bước chờ của mật khẩu cũ.
func (a *Authenticator) pend(ctx context.Context, account reserved, next string) (logging.Secret, error) {
	var token logging.Secret
	err := pgdb.Transact(ctx, a.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `SELECT 1 FROM siem.users
			WHERE user_id = $1 AND password_hash = $2 AND disabled_at IS NULL AND totp_secret IS NOT NULL FOR UPDATE`,
			account.id, string(account.hash))
		if err != nil {
			return fmt.Errorf("lock the user: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrDenied
		}
		var batch pgx.Batch
		token = queueStep(&batch, account.id, next, false, nil)
		if err := tx.SendBatch(ctx, &batch).Close(); err != nil {
			return fmt.Errorf("record the login step: %w", err)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// selectStep trả người đang chờ mã của một bước còn hạn, cùng khoá TOTP đã niêm và bước đã dùng gần nhất. Người bị
// khoá, mật khẩu đầu đã hết hạn hay không còn mã thì không có dòng nào. Ba cột cuối nói bước đó của đường nào, và
// refresh token đã niêm mà nó mang theo.
const selectStep = `SELECT u.user_id, u.login, s.next_path, u.totp_secret, coalesce(u.totp_last_step, -1),
    coalesce((SELECT time_zone FROM siem.install), ''), s.oidc, u.emergency, s.refresh_token
FROM siem.login_steps s JOIN siem.users u USING (user_id)
WHERE s.token_sha256 = $1 AND s.expires_at > now() AND u.disabled_at IS NULL AND u.totp_secret IS NOT NULL
    AND (u.password_expires_at IS NULL OR u.password_expires_at > now())`

// pendingLogin là một dòng của selectStep.
type pendingLogin struct {
	userID            uuid.UUID
	login, next, zone string
	sealed            []byte
	lastStep          int64
	oidc, emergency   bool
	refresh           []byte // refresh token đã niêm của lượt OIDC; nil khi không có
}

// readStep đọc bước chờ mang băm sum; found false khi không còn bước đó.
func (a *Authenticator) readStep(ctx context.Context, sum []byte) (p pendingLogin, found bool, err error) {
	rows, err := a.db.Query(ctx, selectStep, sum)
	if err != nil {
		return pendingLogin{}, false, fmt.Errorf("read the login step: %w", err)
	}
	_, err = pgx.ForEachRow(rows, []any{&p.userID, &p.login, &p.next, &p.sealed, &p.lastStep, &p.zone, &p.oidc, &p.emergency, &p.refresh},
		func() error { found = true; return nil })
	if err != nil {
		return pendingLogin{}, false, fmt.Errorf("read the login step: %w", err)
	}
	return p, found, nil
}

// checkCode kiểm code là mã TOTP (6 số) hay mã khôi phục của người userID, mà khoá đã niêm là sealed và bước đã dùng
// gần nhất là last. Nó chưa đánh dấu gì đã dùng: việc đó làm trong giao dịch tạo phiên. Khoá không mở được là lỗi của
// bản cài (bảng bị sửa hay sai khoá), không phải một lần đoán sai.
func (a *Authenticator) checkCode(userID uuid.UUID, sealed []byte, last int64, code logging.Secret) (secondCode, error) {
	text := strings.ReplaceAll(code.Reveal(), " ", "")
	if len(text) == totpDigits && strings.Trim(text, "0123456789") == "" {
		secret, err := a.key.Open(sealed, bindTOTP, userID.String())
		if err != nil {
			return secondCode{}, fmt.Errorf("open the second factor of user %s: %w", userID, err)
		}
		step, err := matchTOTP(secret, text, a.now(), last)
		if err != nil {
			return secondCode{}, err
		}
		return secondCode{step: &step}, nil
	}
	if plain, ok := recoveryCode(text); ok {
		sum := sha256.Sum256([]byte(plain))
		return secondCode{recovery: sum[:]}, nil
	}
	return secondCode{}, ErrDenied
}

// spend đánh dấu c đã dùng trong tx, cho người userID mà khoá TOTP đang là sealed, và xoá số lần sai của họ. Mọi điều
// kiện nằm trong WHERE, nên hai yêu cầu cùng một mã tới cùng lúc thì đúng một cái thắng: cái sau chờ khoá dòng rồi
// thấy bước đã dùng. Lỗi ErrDenied khi mã đã bị dùng hay tài khoản vừa đổi.
func spend(ctx context.Context, tx pgx.Tx, userID uuid.UUID, sealed []byte, c secondCode) error {
	tag, err := tx.Exec(ctx, `UPDATE siem.users SET failed_logins = 0, retry_at = NULL,
		totp_last_step = coalesce($3::bigint, totp_last_step)
		WHERE user_id = $1 AND totp_secret = $2 AND disabled_at IS NULL
		AND ($3::bigint IS NULL OR totp_last_step IS NULL OR totp_last_step < $3)`, userID, sealed, c.step)
	if err != nil {
		return fmt.Errorf("mark the code as used: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrDenied
	}
	if c.recovery == nil {
		return nil
	}
	tag, err = tx.Exec(ctx, "UPDATE siem.recovery_codes SET used_at = now() WHERE user_id = $1 AND code_sha256 = $2 AND used_at IS NULL",
		userID, c.recovery)
	if err != nil {
		return fmt.Errorf("mark the recovery code as used: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrDenied
	}
	return nil
}

// CompleteLogin kiểm code cho bước chờ step (từ Login) và tạo phiên đã qua hai lớp. Mỗi lần gọi tính một lần thử cho
// địa chỉ và cho tài khoản như một lần gõ mật khẩu, TRƯỚC khi kiểm; chỉ mã đúng mới xoá số đếm. Vào được thì ghi giờ
// vào; là tài khoản khẩn cấp thì trong cùng giao dịch xếp thêm một tin gấp cho các kênh (emergency.go), và xếp không
// được vẫn cho vào, kiểm toán ghi "alarm": "failed".
//
// Lỗi: ErrNoStep (làm lại từ mật khẩu), ErrDenied (mã sai, đã dùng, hay tài khoản đang phải chờ), ErrClockSkew (mã của
// quá khứ; nó thoả ErrDenied), *ThrottledError, pgdb.ErrCommitUnknown (không biết đã vào chưa), hay lỗi của
// PostgreSQL. Kết quả mang TimeZone cả khi mã sai. Chặn tới khi xong hay ctx huỷ. Dùng đồng thời được.
func (a *Authenticator) CompleteLogin(ctx context.Context, step, code logging.Secret, from Origin) (out CodeLogin, err error) {
	giveBack, wait := a.addresses.Take(from.ClientIP)
	if wait > 0 {
		return CodeLogin{}, &ThrottledError{Wait: wait}
	}
	var login string
	defer func() {
		if errors.Is(err, ErrDenied) {
			a.denied(ctx, ActionCode, login, true, from)
			return
		}
		giveBack() // mã đúng, hay không kiểm được: không tính cho địa chỉ
	}()

	sum := sha256.Sum256([]byte(step.Reveal()))
	pending, found, err := a.readStep(ctx, sum[:])
	if err != nil {
		return CodeLogin{}, err
	}
	if !found {
		return CodeLogin{}, ErrNoStep // token lạ không tính lần sai cho ai, nên không ai bị khoá nhờ nó
	}
	// Bước của một đường đã đóng thì coi như không còn: bước mật khẩu ghi trước khi bật OIDC (trừ tài khoản khẩn cấp),
	// và bước OIDC ghi trước khi tắt nó.
	if pending.oidc && a.sso == nil || !pending.oidc && a.sso != nil && !pending.emergency {
		return CodeLogin{}, ErrNoStep
	}
	login, out.TimeZone = pending.login, pending.zone
	account, err := a.reserve(ctx, login, false)
	if err != nil {
		return out, err
	}
	if account.id == "" { // đang phải chờ
		return out, ErrDenied
	}
	second, err := a.checkCode(pending.userID, pending.sealed, pending.lastStep, code)
	if err != nil {
		return out, err
	}
	err = audit.Do(ctx, a.db, func(tx pgx.Tx) (audit.Entry, error) {
		if err := spend(ctx, tx, pending.userID, pending.sealed, second); err != nil {
			return audit.Entry{}, err
		}
		tag, err := tx.Exec(ctx, "DELETE FROM siem.login_steps WHERE token_sha256 = $1 AND expires_at > now()", sum[:])
		if err != nil {
			return audit.Entry{}, fmt.Errorf("close the login step: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, ErrNoStep
		}
		var batch pgx.Batch
		pruneSessions(&batch, account.id)
		var until lifetime
		switch {
		case pending.oidc && pending.refresh == nil:
			until.life = unrefreshedLife // không hỏi lại được thì phiên ngắn (refresh.go)
		case pending.oidc:
			queueRefresh(&batch, account.id, pending.refresh) // qua đủ hai lớp: đây là lần đăng nhập mới nhất
		}
		out.Session, err = addSession(ctx, tx, &batch, account.id, from, passedNow, until)
		if err != nil {
			return audit.Entry{}, err
		}
		var emergency bool
		row := tx.QueryRow(ctx, "UPDATE siem.users SET last_login_at = now() WHERE user_id = $1 RETURNING emergency", account.id)
		if err := row.Scan(&emergency); err != nil {
			return audit.Entry{}, fmt.Errorf("record the login time: %w", err)
		}
		detail := map[string]any{"second_factor": second.kind()}
		if pending.oidc {
			detail["via"] = "oidc"
		}
		if emergency {
			// Tin đi cùng giao dịch với phiên; không xếp được thì vẫn cho vào, và dòng kiểm toán nói điều đó (T-62).
			detail["emergency"] = true
			if err := a.raise(ctx, tx, EmergencyUse{Login: login, ClientIP: from.ClientIP}); err != nil {
				detail["alarm"] = "failed"
			}
		}
		return audit.Entry{
			Actor: login, Action: "auth.login", Object: login, Result: audit.OK,
			ClientIP: from.ClientIP, RequestID: from.RequestID, Detail: detail,
		}, nil
	})
	if err != nil {
		out.Session = Session{}
		return out, err
	}
	out.Next = pending.next
	return out, nil
}

// mayEnrol cho biết by có được đăng ký mã không. Chỉ phiên trình duyệt của chính người đó, sau khi họ đã đổi mật khẩu
// đầu: người đặt mật khẩu đầu cho họ không được gắn điện thoại của mình vào tài khoản. Người không có mật khẩu thì
// thay việc gõ lại mật khẩu bằng một phiên vừa đăng nhập.
func mayEnrol(by Principal) error {
	switch {
	case !by.Known() || by.KeyID != uuid.Nil || by.MustChangePassword:
		return ErrCannotGrant
	case by.HasTOTP:
		return ErrEnrolled
	case by.NoPassword && !by.fresh:
		return ErrStaleSession
	}
	return nil
}

// enrolment dựng phần trang hiện cho một khoá đang đăng ký.
func enrolment(login string, secret []byte, sealed string) Enrolment {
	return Enrolment{Key: base32Text.EncodeToString(secret), URL: logging.Secret(otpauthURL(login, secret)), Sealed: sealed}
}

// BeginEnrolment sinh một khoá TOTP mới cho by. Không ghi gì: khoá đi theo trang trong ô niêm (gắn mã người, hạn 10
// phút), nên trang mở rồi bỏ không để lại gì. Lỗi: ErrEnrolled, ErrCannotGrant.
func (a *Authenticator) BeginEnrolment(by Principal) (Enrolment, error) {
	if err := mayEnrol(by); err != nil {
		return Enrolment{}, err
	}
	secret := newTOTPSecret()
	plain := binary.BigEndian.AppendUint64(nil, uint64(a.now().Add(enrolLifetime).Unix())) //nolint:gosec // G115: giờ sau 1970
	sealed := a.key.Seal(append(plain, secret...), bindEnrol, by.UserID.String())
	return enrolment(by.Actor, secret, base64.RawURLEncoding.EncodeToString(sealed)), nil
}

// ResumeEnrolment mở lại ô niêm của by để trang hiện đúng khoá đó sau một mã sai; hạn không được kéo dài. Lỗi:
// ErrEnrolled, ErrCannotGrant, ErrEnrolExpired.
func (a *Authenticator) ResumeEnrolment(by Principal, sealed string) (Enrolment, error) {
	if err := mayEnrol(by); err != nil {
		return Enrolment{}, err
	}
	secret, err := a.openEnrolment(by.UserID, sealed)
	if err != nil {
		return Enrolment{}, err
	}
	return enrolment(by.Actor, secret, sealed), nil
}

// openEnrolment mở ô niêm của trang đăng ký của người userID. Mọi kiểu hỏng là ErrEnrolExpired: người dùng chỉ cần
// biết phải mở lại trang.
func (a *Authenticator) openEnrolment(userID uuid.UUID, sealed string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		return nil, ErrEnrolExpired
	}
	plain, err := a.key.Open(raw, bindEnrol, userID.String())
	if err != nil || len(plain) != 8+totpSecretBytes {
		return nil, ErrEnrolExpired
	}
	until := int64(binary.BigEndian.Uint64(plain)) //nolint:gosec // G115: chính tiến trình này ghi, rồi AES-GCM giữ nguyên
	if a.now().Unix() > until {
		return nil, ErrEnrolExpired
	}
	return plain[8:], nil
}

// Enrol gắn khoá trong ô niêm sealed vào tài khoản của by, sau khi by gõ lại mật khẩu hiện tại và một mã của khoá đó:
// phiên bị lấy cắp không cài được mã của kẻ cắp. Người không có mật khẩu (by.NoPassword) không gõ gì ngoài mã, nhưng
// phiên phải vừa đăng nhập, và phiên mới không sống lâu hơn phiên cũ. Xong thì mọi phiên chết, by nhận một phiên mới
// đã qua hai lớp, và mười mã khôi phục, chỉ lần này (bảng giữ băm).
//
// Lỗi: ErrDenied (mật khẩu hay mã sai, hay đang phải chờ), ErrClockSkew, ErrEnrolled, ErrEnrolExpired,
// ErrStaleSession, ErrCannotGrant, ErrBusy, *ThrottledError, hay lỗi của PostgreSQL. Lỗi pgdb.ErrCommitUnknown đi KÈM
// các mã: không biết đã gắn chưa, và nếu đã gắn mà không hiện mã thì không ai lấy lại được chúng.
func (a *Authenticator) Enrol(ctx context.Context, by Principal, sealed string, password, code logging.Secret, from Origin,
) (Session, []logging.Secret, error) {
	if err := mayEnrol(by); err != nil {
		return Session{}, nil, err
	}
	secret, err := a.openEnrolment(by.UserID, sealed)
	if err != nil {
		return Session{}, nil, err
	}
	var fresh Session
	codes := newRecoveryCodes()
	// bind gắn khoá vào người id. hash khác nil thì mật khẩu vừa kiểm phải vẫn là mật khẩu đó lúc ghi.
	bind := func(id string, hash *string, totp bool, until lifetime) error {
		step, err := matchTOTP(secret, strings.ReplaceAll(code.Reveal(), " ", ""), a.now(), -1)
		if err != nil {
			return err
		}
		stored := a.key.Seal(secret, bindTOTP, by.UserID.String())
		return audit.Do(ctx, a.db, func(tx pgx.Tx) (audit.Entry, error) {
			tag, err := tx.Exec(ctx, `UPDATE siem.users SET totp_secret = $3, totp_last_step = $4, failed_logins = 0, retry_at = NULL
				WHERE user_id = $1 AND ($2::text IS NULL AND NOT emergency OR password_hash = $2) AND disabled_at IS NULL
					AND totp_secret IS NULL`, id, hash, stored, step)
			if err != nil {
				return audit.Entry{}, fmt.Errorf("store the second factor: %w", err)
			}
			if tag.RowsAffected() == 0 {
				if totp {
					return audit.Entry{}, ErrEnrolled
				}
				return audit.Entry{}, ErrDenied // vừa bị khoá, hay vừa đổi mật khẩu
			}
			hashes := recoveryHashes(codes)
			var batch pgx.Batch
			batch.Queue("DELETE FROM siem.recovery_codes WHERE user_id = $1", id)
			batch.Queue("INSERT INTO siem.recovery_codes (user_id, code_sha256) SELECT $1, unnest($2::bytea[])", id, hashes)
			batch.Queue("DELETE FROM siem.login_steps WHERE user_id = $1", id)
			batch.Queue("DELETE FROM siem.sessions WHERE user_id = $1", id)
			fresh, err = addSession(ctx, tx, &batch, id, from, passedNow, until)
			if err != nil {
				return audit.Entry{}, err
			}
			return audit.Entry{
				Actor: by.Actor, Action: ActionEnrolTOTP, Object: by.Actor, Result: audit.OK,
				ClientIP: from.ClientIP, RequestID: from.RequestID,
			}, nil
		})
	}
	if by.NoPassword {
		// Không đếm lần sai: mã đang kiểm là mã của khoá vừa hiện cho chính người này, đoán nó không được gì.
		err = bind(by.UserID.String(), nil, false, lifetime{notAfter: by.expires})
	} else {
		err = a.withPassword(ctx, ActionEnrolTOTP, by.Actor, password, from, func(account reserved) error {
			hash := string(account.hash)
			return bind(account.id, &hash, account.totp, lifetime{})
		})
	}
	switch {
	case errors.Is(err, pgdb.ErrCommitUnknown):
		return Session{}, codes, fmt.Errorf("set up the second factor: %w", err)
	case err != nil:
		return Session{}, nil, fmt.Errorf("set up the second factor: %w", err)
	}
	return fresh, codes, nil
}

// RemoveTOTP gỡ mã hai lớp của by (cách đổi điện thoại), sau khi by gõ lại mật khẩu và một mã (TOTP hay khôi phục);
// người không có mật khẩu chỉ gõ mã, qua đúng các bộ đếm của đăng nhập. Mọi phiên, bước chờ và mã khôi phục chết; by
// nhận một phiên mới CHƯA qua hai lớp, nên quản trị bị ép đăng ký lại ở trang kế.
//
// Lỗi: ErrDenied, ErrClockSkew, ErrNotEnrolled, ErrCannotGrant, ErrEmergency, ErrBusy, *ThrottledError,
// pgdb.ErrCommitUnknown (không biết đã gỡ chưa), hay lỗi của PostgreSQL.
func (a *Authenticator) RemoveTOTP(ctx context.Context, by Principal, password, code logging.Secret, from Origin) (Session, error) {
	switch {
	case !by.Known() || by.KeyID != uuid.Nil || by.MustChangePassword:
		return Session{}, ErrCannotGrant
	case !by.HasTOTP:
		return Session{}, ErrNotEnrolled
	}
	var fresh Session
	remove := func(account reserved) error {
		var (
			sealed []byte
			last   int64
		)
		rows, err := a.db.Query(ctx, "SELECT totp_secret, coalesce(totp_last_step, -1) FROM siem.users WHERE user_id = $1 AND totp_secret IS NOT NULL", account.id)
		if err != nil {
			return fmt.Errorf("read the second factor: %w", err)
		}
		tag, err := pgx.ForEachRow(rows, []any{&sealed, &last}, func() error { return nil })
		if err != nil {
			return fmt.Errorf("read the second factor: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotEnrolled
		}
		second, err := a.checkCode(by.UserID, sealed, last, code)
		if err != nil {
			return err
		}
		until := lifetime{}
		if by.NoPassword {
			until.notAfter = by.expires
		}
		return audit.Do(ctx, a.db, func(tx pgx.Tx) (audit.Entry, error) {
			if err := spend(ctx, tx, by.UserID, sealed, second); err != nil {
				return audit.Entry{}, err
			}
			if err := dropSecondFactor(ctx, tx, by.UserID); err != nil {
				return audit.Entry{}, err
			}
			var batch pgx.Batch
			batch.Queue("DELETE FROM siem.sessions WHERE user_id = $1", account.id)
			fresh, err = addSession(ctx, tx, &batch, account.id, from, noFactor, until)
			if err != nil {
				return audit.Entry{}, err
			}
			return audit.Entry{
				Actor: by.Actor, Action: ActionRemoveTOTP, Object: by.Actor, Result: audit.OK,
				ClientIP: from.ClientIP, RequestID: from.RequestID, Detail: map[string]string{"second_factor": second.kind()},
			}, nil
		})
	}
	var err error
	if by.NoPassword {
		err = a.withAttempt(ctx, ActionRemoveTOTP, by.Actor, from, remove)
	} else {
		err = a.withPassword(ctx, ActionRemoveTOTP, by.Actor, password, from, remove)
	}
	if err != nil {
		return Session{}, fmt.Errorf("remove the second factor: %w", err)
	}
	return fresh, nil
}

// withAttempt là đường đoán mã của người không có mật khẩu: cùng hai bộ đếm với đăng nhập (theo địa chỉ và theo tài
// khoản), tính TRƯỚC khi then kiểm mã; then trả ErrDenied thì lần đó nằm lại trong số đếm và vào kiểm toán dưới action.
// Số đếm của tài khoản chỉ được xoá bởi then khi mã đúng (spend).
func (a *Authenticator) withAttempt(ctx context.Context, action, login string, from Origin, then func(reserved) error) (err error) {
	giveBack, wait := a.addresses.Take(from.ClientIP)
	if wait > 0 {
		return &ThrottledError{Wait: wait}
	}
	var account reserved
	defer func() {
		if errors.Is(err, ErrDenied) {
			a.denied(ctx, action, login, account.exists, from)
			return
		}
		giveBack()
	}()
	account, err = a.reserve(ctx, login, false)
	if err != nil {
		return err
	}
	if account.id == "" { // đang phải chờ
		return ErrDenied
	}
	return then(account)
}

// dropSecondFactor xoá khoá TOTP, mã khôi phục và bước chờ của người userID trong tx. Phiên do người gọi xử lý: gỡ ở
// /me cấp phiên mới, gỡ bằng siemctl thì không. Với tài khoản khẩn cấp database từ chối, và hàm trả ErrEmergency.
func dropSecondFactor(ctx context.Context, tx pgx.Tx, userID uuid.UUID) error {
	var batch pgx.Batch
	batch.Queue("UPDATE siem.users SET totp_secret = NULL, totp_last_step = NULL WHERE user_id = $1", userID)
	batch.Queue("DELETE FROM siem.recovery_codes WHERE user_id = $1", userID)
	batch.Queue("DELETE FROM siem.login_steps WHERE user_id = $1", userID)
	if err := tx.SendBatch(ctx, &batch).Close(); err != nil {
		return fmt.Errorf("remove the second factor: %w", constraintError(err))
	}
	return nil
}
