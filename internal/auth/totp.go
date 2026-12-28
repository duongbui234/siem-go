package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: RFC 6238 và mọi ứng dụng điện thoại dùng HMAC-SHA1; đụng độ của SHA-1 không đụng tới HMAC
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Mã một lần theo giờ (TOTP, RFC 6238) và mã khôi phục (LLD 10 mục 3.1). Mọi hàm ở đây là hàm thuần: giờ là tham số,
// không đọc bảng nào. Việc "mã đã dùng rồi" được giữ ở PostgreSQL (twofactor.go); ở đây chỉ nhận bước đã dùng gần
// nhất để loại nó ra.

// Bộ tham số mà mọi ứng dụng sinh mã trên điện thoại hiểu: SHA-1, 6 số, bước 30 giây. Đổi một trong ba là làm mọi
// người đã đăng ký không vào được.
const (
	totpDigits      = 6
	totpPeriod      = 30 * time.Second
	totpSecretBytes = 20 // đúng cỡ của SHA-1, như RFC 4226 khuyên
	// totpDrift là số bước mỗi phía còn được nhận: điện thoại và máy chủ lệch nhau tới 30 giây là bình thường.
	totpDrift = 1
	// totpSkewSteps là số bước đã qua mà mã còn được nhận ra là "giờ lệch", để nói đúng nguyên nhân thay vì "sai mã".
	totpSkewSteps = 10
)

// Mã khôi phục: thay cho mã của điện thoại khi mất máy. Mỗi mã dùng một lần.
const (
	RecoveryCodes = 10 // số mã cấp mỗi lần đăng ký
	recoveryLen   = 10 // ký tự base32 của một mã, tức 50 bit
)

// base32Text là base32 không đệm, dạng mà địa chỉ otpauth và người gõ tay dùng.
var base32Text = base32.StdEncoding.WithPadding(base32.NoPadding)

// totpStep trả số bước 30 giây của giờ at kể từ 1970. Giờ trước 1970 không xảy ra trong chương trình này.
func totpStep(at time.Time) uint64 {
	return uint64(at.Unix()) / uint64(totpPeriod/time.Second) //nolint:gosec // G115: giờ sau 1970 nên không âm
}

// hotp là mã digits chữ số của bộ đếm counter với khoá secret (RFC 4226 mục 5): HMAC-SHA1 của bộ đếm, rồi lấy 31 bit
// bắt đầu ở vị trí do bốn bit cuối của HMAC chỉ. digits tối đa 8, để luôn vừa trong 31 bit.
func hotp(secret []byte, counter uint64, digits int) string {
	mac := hmac.New(sha1.New, secret)
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], counter)
	_, _ = mac.Write(message[:]) // hash.Hash không bao giờ trả lỗi
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	modulus := uint32(1)
	for range digits {
		modulus *= 10
	}
	code := strconv.FormatUint(uint64(value%modulus), 10)
	return strings.Repeat("0", digits-len(code)) + code
}

// TOTPCode trả mã 6 số của secret ở giờ at, tức đúng con số mà ứng dụng trên điện thoại đang hiện lúc đó. Máy chủ
// không cần nó để đăng nhập (nó so bằng matchTOTP); nó cho siemctl và bài thử đóng vai cái điện thoại.
func TOTPCode(secret []byte, at time.Time) string { return hotp(secret, totpStep(at), totpDigits) }

// matchTOTP so code với khoá secret ở giờ now và trả bước đã khớp. last là bước đã dùng gần nhất, -1 khi chưa dùng
// bước nào: chỉ bước lớn hơn nó mới được nhận, nên một mã không dùng được hai lần.
//
// Lỗi ErrClockSkew khi code là của một bước đã qua quá xa (từ 2 tới 10 bước) mà chưa ai dùng: điện thoại hay máy chủ
// lệch giờ. Cố ý không làm thế cho bước tương lai: nói "lệch giờ" ở đó là báo cho người đoán một mã sẽ dùng được sau
// vài phút. Mọi trường hợp khác là ErrDenied. Hai lỗi đều thoả errors.Is(err, ErrDenied).
func matchTOTP(secret []byte, code string, now time.Time, last int64) (step int64, err error) {
	current := int64(totpStep(now)) //nolint:gosec // G115: số bước của giờ thật còn rất xa mới tràn int64
	matches := func(s int64) bool {
		return s > last && s >= 0 && subtle.ConstantTimeCompare([]byte(code), []byte(hotp(secret, uint64(s), totpDigits))) == 1
	}
	for s := current - totpDrift; s <= current+totpDrift; s++ {
		if matches(s) {
			return s, nil
		}
	}
	for s := current - totpSkewSteps; s < current-totpDrift; s++ {
		if matches(s) {
			return 0, ErrClockSkew
		}
	}
	return 0, ErrDenied
}

// newTOTPSecret sinh một khoá TOTP mới.
func newTOTPSecret() []byte {
	secret := make([]byte, totpSecretBytes)
	_, _ = rand.Read(secret) // từ Go 1.24 không bao giờ trả lỗi: không đọc được ngẫu nhiên thì tiến trình dừng
	return secret
}

// otpauthURL là địa chỉ mà ứng dụng sinh mã đọc (qua mã QR hay dán tay) để thêm tài khoản login với khoá secret. Nó
// chứa khoá, nên ai đọc được nó là sinh được mã.
func otpauthURL(login string, secret []byte) string {
	u := url.URL{Scheme: "otpauth", Host: "totp", Path: "/siem-go:" + login}
	u.RawQuery = url.Values{
		"secret": {base32Text.EncodeToString(secret)}, "issuer": {"siem-go"},
		"algorithm": {"SHA1"}, "digits": {strconv.Itoa(totpDigits)}, "period": {strconv.Itoa(int(totpPeriod / time.Second))},
	}.Encode()
	return u.String()
}

// newRecoveryCodes sinh RecoveryCodes mã khôi phục, mỗi mã viết thành "ABCDE-FGHIJ" cho dễ chép tay. Người gọi hiện
// chúng đúng một lần và chỉ cất băm của dạng không gạch (recoveryCode).
func newRecoveryCodes() []logging.Secret {
	codes := make([]logging.Secret, RecoveryCodes)
	for i := range codes {
		text := rand.Text()[:recoveryLen] // rand.Text viết base32 (A-Z, 2-7)
		codes[i] = logging.Secret(text[:recoveryLen/2] + "-" + text[recoveryLen/2:])
	}
	return codes
}

// recoveryCode đưa chữ người dùng gõ về dạng đem băm: bỏ khoảng trắng và gạch, chữ hoa. ok false khi nó không thể là
// một mã khôi phục, để mã TOTP và chuỗi lạ không bị đem tra trong bảng.
func recoveryCode(typed string) (plain string, ok bool) {
	plain = strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(typed))
	if len(plain) != recoveryLen || strings.Trim(plain, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") != "" {
		return "", false
	}
	return plain, true
}

// recoveryHashes trả băm SHA-256 của các mã do newRecoveryCodes sinh, đúng thứ được cất ở bảng và đem tra lúc đăng
// nhập. Mã là 50 bit ngẫu nhiên của máy, không phải thứ người chọn, nên không cần phép băm chậm.
func recoveryHashes(codes []logging.Secret) [][]byte {
	hashes := make([][]byte, len(codes))
	for i, c := range codes {
		plain, _ := recoveryCode(c.Reveal())
		sum := sha256.Sum256([]byte(plain))
		hashes[i] = sum[:]
	}
	return hashes
}
