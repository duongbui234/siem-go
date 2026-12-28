package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Mật khẩu (LLD 07 mục 3.4, 3.5). Băm bằng Argon2id và lưu cả tham số trong chuỗi băm, nên đổi tham số ở bản sau
// thì mật khẩu cũ vẫn kiểm được.

// Độ dài mật khẩu, tính bằng ký tự sau khi chuẩn hoá. 15 là mức NIST khi chỉ có mật khẩu.
const (
	MinPasswordLen = 15
	MaxPasswordLen = 128
	MinDistinct    = 5 // số ký tự khác nhau tối thiểu: chặn "aaaaaaaaaaaaaaa"
)

// Tham số băm mới, và trần của tham số đọc từ bảng.
const (
	argonMemory  = 19 * 1024 // KiB
	argonTime    = 2
	argonThreads = 1
	saltBytes    = 16
	keyBytes     = 32

	maxArgonMemory  = 64 * 1024 // KiB. Trần để người sửa được một dòng trong bảng không làm cạn RAM của api (T-50)
	maxArgonTime    = 10
	maxArgonThreads = 4
	minHashPart     = 16 // byte tối thiểu của muối và băm; ngắn hơn thì dòng đó không phải do siem-go ghi
	maxHashPart     = 64
)

// Mật khẩu đầu tiên của người mới do máy chủ sinh (LLD 09 mục 3.10).
const (
	// FirstPasswordLen là số ký tự. 20 ký tự trong 32 là 100 bit.
	FirstPasswordLen = 20
	// FirstPasswordLifetime là hạn của nó: chưa đổi trong chừng này thì không đăng nhập được nữa.
	FirstPasswordLifetime = 72 * time.Hour
)

var (
	// ErrBadPassword là mật khẩu mới không đạt luật. Lỗi bọc nó nói thiếu điều gì, không bao giờ chép mật khẩu.
	ErrBadPassword = errors.New("password not accepted")
	// ErrBadHash là chuỗi băm đọc được không đúng dạng, hay đòi nhiều tài nguyên quá trần.
	ErrBadHash = errors.New("password hash not usable")
)

// PasswordHash là chuỗi băm dạng "$argon2id$v=19$m=19456,t=2,p=1$muối$băm". Nó không phải mật khẩu nhưng cho phép
// đoán mật khẩu ngoại tuyến, nên in bằng fmt hay slog thì bị che.
type PasswordHash string

// String che băm khi nó bị in bằng fmt.
func (PasswordHash) String() string { return "[password hash]" }

// GoString che băm khi in bằng %#v.
func (PasswordHash) GoString() string { return "[password hash]" }

// firstPassword sinh mật khẩu đầu tiên cho login: 20 ký tự A-Z và 2-7, không có ký tự dễ nhầm khi đọc cho nhau nghe.
// Máy chủ sinh chứ người tạo không tự đặt, nên không ra mật khẩu yếu. Sinh lại khi trúng luật, ví dụ chứa tên đăng
// nhập hai ký tự.
func firstPassword(login string) logging.Secret { return randomPassword(login, FirstPasswordLen) }

// randomPassword sinh mật khẩu n ký tự (tối đa 26) cho login, cùng bảng chữ và cùng cách sinh lại như firstPassword.
func randomPassword(login string, n int) logging.Secret {
	for {
		password := logging.Secret(rand.Text()[:n])
		if CheckPassword(login, password) == nil {
			return password
		}
	}
}

// canonical đưa mật khẩu về dạng Unicode NFC. Chữ "ậ" gõ ở máy này là một mã, ở máy khác là ba mã ghép lại: không
// chuẩn hoá thì mật khẩu tiếng Việt đúng ở laptop mà sai ở điện thoại. Mọi chỗ nhận mật khẩu đều đi qua đây. Không
// cắt khoảng trắng: khoảng trắng là một phần của mật khẩu.
func canonical(password logging.Secret) []byte {
	return norm.NFC.Bytes([]byte(password))
}

// SamePassword cho biết hai lần gõ có phải cùng một mật khẩu không, so sau khi chuẩn hoá. Không dành để kiểm đăng
// nhập (đó là VerifyPassword).
func SamePassword(a, b logging.Secret) bool {
	return subtle.ConstantTimeCompare(canonical(a), canonical(b)) == 1
}

// CheckPassword cho biết password có đạt luật cho người tên login không, lỗi bọc ErrBadPassword. siemctl gọi nó
// trước khi bắt gõ lại lần hai; HashPassword gọi lại, nên không ai lấy được băm của mật khẩu không đạt.
func CheckPassword(login string, password logging.Secret) error {
	text := canonical(password)
	if !utf8.Valid(text) {
		return fmt.Errorf("%w: it is not valid UTF-8", ErrBadPassword)
	}
	n := utf8.RuneCount(text)
	if n < MinPasswordLen || n > MaxPasswordLen {
		return fmt.Errorf("%w: want %d to %d characters", ErrBadPassword, MinPasswordLen, MaxPasswordLen)
	}
	lower := strings.ToLower(string(text))
	if login != "" && strings.Contains(lower, strings.ToLower(login)) {
		return fmt.Errorf("%w: it contains the login name", ErrBadPassword)
	}
	distinct := map[rune]bool{}
	for _, r := range lower {
		distinct[r] = true
	}
	if len(distinct) < MinDistinct {
		return fmt.Errorf("%w: want at least %d different characters", ErrBadPassword, MinDistinct)
	}
	return nil
}

// HashPassword kiểm password theo luật rồi băm nó với muối ngẫu nhiên mới. Đây là đường duy nhất tạo ra băm để lưu.
// Tốn khoảng 20 ms CPU và 19 MiB RAM; người phục vụ yêu cầu mạng phải tự giới hạn số lời gọi cùng lúc.
func HashPassword(login string, password logging.Secret) (PasswordHash, error) {
	if err := CheckPassword(login, password); err != nil {
		return "", err
	}
	return newHash(canonical(password)), nil
}

// newHash băm text với muối ngẫu nhiên mới và tham số của bản này. Người gọi đã kiểm luật mật khẩu, trừ băm giả của
// Authenticator, vốn không phải mật khẩu của ai.
func newHash(text []byte) PasswordHash {
	salt := make([]byte, saltBytes)
	_, _ = rand.Read(salt) // không bao giờ lỗi: rand.Read dừng tiến trình nếu hệ điều hành không cho số ngẫu nhiên
	key := argon2.IDKey(text, salt, argonTime, argonMemory, argonThreads, keyBytes)
	return PasswordHash(fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime,
		argonThreads, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)))
}

// VerifyPassword cho biết password có khớp hash không. Lỗi ErrBadHash khi chuỗi băm không dùng được; lỗi đó không
// phải "sai mật khẩu". So bằng ConstantTimeCompare để giờ trả lời không nói khớp được bao nhiêu byte. Tốn đúng tài
// nguyên mà tham số trong hash đòi, đã chặn trần. Không kiểm luật mật khẩu: luật đổi thì mật khẩu cũ vẫn dùng được.
func VerifyPassword(hash PasswordHash, password logging.Secret) (bool, error) {
	p, err := parseHash(hash)
	if err != nil {
		return false, err
	}
	got := argon2.IDKey(canonical(password), p.salt, p.time, p.memory, p.threads, uint32(len(p.key))) //nolint:gosec // parseHash giới hạn len(p.key) tối đa 64
	return subtle.ConstantTimeCompare(got, p.key) == 1, nil
}

// hashParams là một chuỗi băm đã tách.
type hashParams struct {
	memory, time uint32
	threads      uint8
	salt, key    []byte
}

// parseHash tách chuỗi băm và kiểm mọi con số trước khi nó tới argon2: IDKey hoảng khi time hay threads bằng 0, và
// xin đúng số RAM được bảo. Chỉ nhận đúng dạng HashPassword viết ra. Lỗi luôn bọc ErrBadHash và không chép chuỗi.
func parseHash(hash PasswordHash) (hashParams, error) {
	parts := strings.Split(string(hash), "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return hashParams{}, fmt.Errorf("%w: not an argon2id hash of version %d", ErrBadHash, argon2.Version)
	}
	fields := strings.Split(parts[3], ",")
	if len(fields) != 3 {
		return hashParams{}, fmt.Errorf("%w: want m, t and p", ErrBadHash)
	}
	var values [3]uint64
	for i, name := range []string{"m=", "t=", "p="} {
		digits, ok := strings.CutPrefix(fields[i], name)
		if !ok {
			return hashParams{}, fmt.Errorf("%w: want m, t and p", ErrBadHash)
		}
		n, err := strconv.ParseUint(digits, 10, 32)
		if err != nil {
			return hashParams{}, fmt.Errorf("%w: %s is not a number", ErrBadHash, name[:1])
		}
		values[i] = n
	}
	m, t, p := values[0], values[1], values[2]
	if t < 1 || t > maxArgonTime || p < 1 || p > maxArgonThreads || m < 8*p || m > maxArgonMemory {
		return hashParams{}, fmt.Errorf("%w: parameters m=%d t=%d p=%d are outside what this version accepts", ErrBadHash, m, t, p)
	}
	salt, errSalt := base64.RawStdEncoding.DecodeString(parts[4])
	key, errKey := base64.RawStdEncoding.DecodeString(parts[5])
	if errSalt != nil || errKey != nil || len(salt) < minHashPart || len(salt) > maxHashPart ||
		len(key) < minHashPart || len(key) > maxHashPart {
		return hashParams{}, fmt.Errorf("%w: salt or hash is not %d to %d bytes of base64", ErrBadHash, minHashPart, maxHashPart)
	}
	return hashParams{memory: uint32(m), time: uint32(t), threads: uint8(p), salt: salt, key: key}, nil
}
