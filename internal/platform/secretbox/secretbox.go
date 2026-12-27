// Package secretbox cất những bí mật nhỏ vào PostgreSQL mà không để PostgreSQL biết chúng: mật khẩu hộp thư, token của bot, địa chỉ webhook (LLD 06 mục 3.7).
//
// Khoá là khoá của bản cài (SIEM_INSTALL_KEY), chỉ nằm trên máy và trên phiếu khôi phục. Ai chỉ đọc được PostgreSQL, hay một bản sao lưu của nó, thì không mở được gì.
//
// Mỗi bí mật còn bị buộc vào chỗ của nó: mã kênh và đích gửi. Ai sửa được bảng mà không có khoá thì không lái được token đang có sang một máy chủ khác: đổi đích là không mở được nữa.
package secretbox

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

const (
	keySize = 32
	// format là byte đầu của mọi hộp, để về sau đổi cách mã hoá mà vẫn đọc được hộp cũ.
	format = 1
	// markSize là số byte dấu vân tay của khoá đứng sau format: nhận ra "sai khoá" khác với "đã bị sửa".
	markSize = 4
)

// ErrWrongKey là lỗi khi hộp được khoá bằng một khoá khác, thường vì PostgreSQL được dựng lại trên máy khác mà không mang khoá theo.
var ErrWrongKey = errors.New("sealed with another install key")

// ErrTampered là lỗi khi hộp đã bị sửa, bị cắt, hay được đem dùng ở chỗ khác chỗ nó được khoá.
var ErrTampered = errors.New("sealed value was changed or moved")

// Key là khoá của bản cài đã sẵn sàng dùng, từ ParseKey. Dùng đồng thời được. In hay log nó thì không ra gì. Giá trị zero không dùng được.
type Key struct {
	aead cipher.AEAD
	mark [markSize]byte
}

// NewKey sinh một khoá mới, 64 ký tự hex.
func NewKey() logging.Secret {
	raw := make([]byte, keySize)
	_, _ = rand.Read(raw) // từ Go 1.24 không bao giờ trả lỗi: không đọc được ngẫu nhiên thì tiến trình dừng
	return logging.Secret(hex.EncodeToString(raw))
}

// ParseKey đọc khoá dạng 64 ký tự hex. Lỗi không chép lại giá trị.
func ParseKey(s logging.Secret) (Key, error) {
	raw, err := decode(s)
	if err != nil {
		return Key{}, err
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return Key{}, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return Key{}, err
	}
	k := Key{aead: aead}
	sum := sha256.Sum256(append([]byte("siem-go install key "), raw...))
	copy(k.mark[:], sum[:])
	return k, nil
}

// Derive sinh một khoá con 32 byte từ khoá bản cài s cho đúng một mục đích purpose, ví dụ ký con trỏ phân trang. Mọi
// tiến trình cầm cùng khoá bản cài ra cùng khoá con, nên bản api nào cũng kiểm được chữ ký của bản kia; biết khoá con
// không lần ra khoá bản cài hay khoá con của mục đích khác (HKDF, RFC 5869). Lỗi không chép lại giá trị.
func Derive(s logging.Secret, purpose string) ([]byte, error) {
	raw, err := decode(s)
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, raw, nil, purpose, keySize)
}

// decode đọc khoá bản cài viết 64 ký tự hex.
func decode(s logging.Secret) ([]byte, error) {
	raw, err := hex.DecodeString(s.Reveal())
	if err != nil || len(raw) != keySize {
		return nil, errors.New("want 64 hexadecimal digits")
	}
	return raw, nil
}

// String để fmt không in ruột của khoá.
func (Key) String() string { return "[redacted]" }

// GoString như String, cho %#v.
func (Key) GoString() string { return "[redacted]" }

// Seal khoá plain lại và buộc nó vào bind, là những gì xác định chỗ của nó, ví dụ mã kênh rồi đích. Open phải nêu đúng những chuỗi đó, đúng thứ tự.
//
// Mỗi hộp mang nonce ngẫu nhiên 96 bit của riêng nó. Một khoá dùng được khoảng bốn tỉ hộp trước khi khả năng trùng nonce đáng lo; bản cài có vài kênh gửi.
func (k Key) Seal(plain []byte, bind ...string) []byte {
	head := append([]byte{format}, k.mark[:]...)
	return k.aead.Seal(head, nil, plain, place(head, bind)) //nolint:gosec // G407: nonce do NewGCMWithRandomNonce tự sinh, nên tham số này phải là nil
}

// Open mở một hộp do Seal tạo với cùng bind. Lỗi là ErrWrongKey hay ErrTampered.
func (k Key) Open(sealed []byte, bind ...string) ([]byte, error) {
	const headSize = 1 + markSize
	if len(sealed) < headSize || sealed[0] != format {
		return nil, ErrTampered
	}
	head, body := sealed[:headSize], sealed[headSize:]
	if !bytes.Equal(head[1:], k.mark[:]) {
		return nil, ErrWrongKey
	}
	plain, err := k.aead.Open(nil, nil, body, place(head, bind))
	if err != nil {
		return nil, ErrTampered
	}
	return plain, nil
}

// place viết phần đầu và bind thành dữ liệu đi kèm của AES-GCM: không bí mật, nhưng sai một byte là không mở được. Mỗi chuỗi có độ dài đứng trước; nối trần thì ("ab", "c") và ("a", "bc") ra cùng một chỗ.
func place(head []byte, bind []string) []byte {
	out := bytes.Clone(head)
	for _, s := range bind {
		out = binary.BigEndian.AppendUint64(out, uint64(len(s)))
		out = append(out, s...)
	}
	return out
}
