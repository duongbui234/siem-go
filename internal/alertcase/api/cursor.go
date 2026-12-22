package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/duongbui234/mini-siem/internal/alertcase/store"
	"github.com/duongbui234/mini-siem/internal/tenant"
)

// cursorTTL là hạn con trỏ (06-3 mục 3.1).
const cursorTTL = time.Hour

// Con trỏ trước base64: hạn (giây Unix, 8 byte) | created_at (micro giây Unix, 8 byte: đúng độ mịn
// của PostgreSQL) | alert_id (32 byte) | HMAC-SHA256 (32 byte). Độ dài cố định nên không có cách
// ghép nào khác ra cùng chuỗi byte.
const (
	payloadLen = 8 + 8 + sha256.Size
	cursorLen  = payloadLen + sha256.Size
)

var errCursor = errors.New("invalid cursor")

// Strict: 80 byte không chia hết cho 3 nên ký tự cuối có 2 bit thừa; bản thường bỏ qua chúng và
// nhận bốn chuỗi khác nhau cho cùng một con trỏ.
var cursorEncoding = base64.RawURLEncoding.Strict()

// cursorCodec ký và kiểm con trỏ phân trang. Ký để client không tự dựng được vị trí tuỳ ý, và
// không mang con trỏ của tenant này sang tenant khác.
type cursorCodec struct{ key []byte }

func (c cursorCodec) mac(t tenant.ID, payload []byte) []byte {
	m := hmac.New(sha256.New, c.key)
	_, _ = m.Write(payload) // hash.Hash.Write không bao giờ trả lỗi
	_, _ = m.Write([]byte(t.String()))
	return m.Sum(nil)
}

func (c cursorCodec) encode(t tenant.ID, p store.Position, now time.Time) (string, error) {
	id, err := hex.DecodeString(p.AlertID)
	if err != nil || len(id) != sha256.Size {
		return "", fmt.Errorf("alert id %q is not a sha-256", p.AlertID)
	}
	b := make([]byte, 0, cursorLen)
	b = binary.BigEndian.AppendUint64(b, uint64(now.Add(cursorTTL).Unix())) //nolint:gosec // G115: giữ nguyên bit, decode đổi ngược lại
	b = binary.BigEndian.AppendUint64(b, uint64(p.CreatedAt.UnixMicro()))   //nolint:gosec // G115: như trên
	b = append(b, id...)
	b = append(b, c.mac(t, b)...)
	return cursorEncoding.EncodeToString(b), nil
}

// decode trả errCursor cho mọi lý do: client chỉ cần biết phải đọc lại từ đầu, còn nói rõ chữ ký
// sai hay hết hạn chỉ giúp người dò.
func (c cursorCodec) decode(t tenant.ID, s string, now time.Time) (store.Position, error) {
	b, err := cursorEncoding.DecodeString(s)
	if err != nil || len(b) != cursorLen {
		return store.Position{}, errCursor
	}
	payload, sum := b[:payloadLen], b[payloadLen:]
	if !hmac.Equal(sum, c.mac(t, payload)) {
		return store.Position{}, errCursor
	}
	if expires := int64(binary.BigEndian.Uint64(payload)); now.Unix() >= expires { //nolint:gosec // G115: do encode ghi, đã kiểm chữ ký
		return store.Position{}, errCursor
	}
	return store.Position{
		CreatedAt: time.UnixMicro(int64(binary.BigEndian.Uint64(payload[8:]))), //nolint:gosec // G115: như trên
		AlertID:   hex.EncodeToString(payload[16:]),
	}, nil
}
