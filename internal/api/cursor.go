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

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/alert"
)

// cursorTTL là hạn con trỏ.
const cursorTTL = time.Hour

// Con trỏ trước base64: hạn (giây Unix, 8 byte) | created_at (micro giây Unix, 8 byte: đúng độ mịn
// của PostgreSQL) | alert_id (32 byte) | HMAC-SHA256 (32 byte). Độ dài cố định nên không có cách
// ghép nào khác ra cùng chuỗi byte. Bộ lọc status không nằm trong con trỏ nhưng nằm trong chữ ký,
// nên con trỏ của bộ lọc này không dùng được với bộ lọc khác.
const (
	payloadLen = 8 + 8 + sha256.Size
	cursorLen  = payloadLen + sha256.Size
)

var errCursor = errors.New("invalid cursor")

// Strict: 80 byte không chia hết cho 3 nên ký tự cuối có 2 bit thừa; bản thường bỏ qua chúng và
// nhận bốn chuỗi khác nhau cho cùng một con trỏ.
var cursorEncoding = base64.RawURLEncoding.Strict()

// cursorCodec ký và kiểm con trỏ phân trang. Ký để client không tự dựng được vị trí tuỳ ý.
type cursorCodec struct{ key []byte }

// mac trả HMAC-SHA256 của payload rồi tới status. payload dài cố định nên ghép thẳng không nhập
// nhằng. An toàn khi gọi đồng thời.
func (c cursorCodec) mac(payload []byte, status alert.Status) []byte {
	m := hmac.New(sha256.New, c.key)
	_, _ = m.Write(payload) // hash.Hash.Write không bao giờ trả lỗi
	_, _ = m.Write([]byte(status))
	return m.Sum(nil)
}

// encode đổi vị trí p của danh sách lọc theo status thành con trỏ có hạn cursorTTL tính từ now.
// Lỗi khi AlertID trong p không phải SHA-256 hex, tức dữ liệu trong kho sai.
func (c cursorCodec) encode(p alert.Position, status alert.Status, now time.Time) (string, error) {
	id, err := hex.DecodeString(p.AlertID)
	if err != nil || len(id) != sha256.Size {
		return "", fmt.Errorf("alert id %q is not a sha-256", p.AlertID)
	}
	b := make([]byte, 0, cursorLen)
	b = binary.BigEndian.AppendUint64(b, uint64(now.Add(cursorTTL).Unix())) //nolint:gosec // G115: giữ nguyên bit, decode đổi ngược lại
	b = binary.BigEndian.AppendUint64(b, uint64(p.CreatedAt.UnixMicro()))   //nolint:gosec // G115: như trên
	b = append(b, id...)
	b = append(b, c.mac(b, status)...)
	return cursorEncoding.EncodeToString(b), nil
}

// decode trả errCursor cho mọi lý do: client chỉ cần biết phải đọc lại từ đầu, còn nói rõ chữ ký
// sai hay hết hạn chỉ giúp người dò.
func (c cursorCodec) decode(s string, status alert.Status, now time.Time) (alert.Position, error) {
	b, err := cursorEncoding.DecodeString(s)
	if err != nil || len(b) != cursorLen {
		return alert.Position{}, errCursor
	}
	payload, sum := b[:payloadLen], b[payloadLen:]
	if !hmac.Equal(sum, c.mac(payload, status)) {
		return alert.Position{}, errCursor
	}
	if expires := int64(binary.BigEndian.Uint64(payload)); now.Unix() >= expires { //nolint:gosec // G115: do encode ghi, đã kiểm chữ ký
		return alert.Position{}, errCursor
	}
	return alert.Position{
		CreatedAt: time.UnixMicro(int64(binary.BigEndian.Uint64(payload[8:]))), //nolint:gosec // G115: như trên
		AlertID:   hex.EncodeToString(payload[16:]),
	}, nil
}

// Con trỏ trang kết quả: hạn (8 byte) | số trang (8 byte) | mã câu tìm (16 byte) | HMAC (32 byte). Nhãn "search" trong
// chữ ký tách nó khỏi con trỏ cảnh báo, và độ dài cũng khác.
const (
	pagePayloadLen = 8 + 8 + 16
	pageCursorLen  = pagePayloadLen + sha256.Size
)

// pageMAC ký payload của một con trỏ trang.
func (c cursorCodec) pageMAC(payload []byte) []byte {
	m := hmac.New(sha256.New, c.key)
	_, _ = m.Write([]byte("search"))
	_, _ = m.Write(payload)
	return m.Sum(nil)
}

// encodePage trả con trỏ tới trang page của câu id, hạn cursorTTL tính từ now.
func (c cursorCodec) encodePage(id uuid.UUID, page int, now time.Time) string {
	b := make([]byte, 0, pageCursorLen)
	b = binary.BigEndian.AppendUint64(b, uint64(now.Add(cursorTTL).Unix())) //nolint:gosec // G115: giữ nguyên bit, decodePage đổi ngược lại
	b = binary.BigEndian.AppendUint64(b, uint64(page))                      //nolint:gosec // G115: số trang không âm
	b = append(b, id[:]...)
	return cursorEncoding.EncodeToString(append(b, c.pageMAC(b)...))
}

// decodePage trả số trang của con trỏ s nếu nó do mình ký, còn hạn và đúng câu id; còn lại là errCursor.
func (c cursorCodec) decodePage(s string, id uuid.UUID, now time.Time) (int, error) {
	b, err := cursorEncoding.DecodeString(s)
	if err != nil || len(b) != pageCursorLen {
		return 0, errCursor
	}
	payload, sum := b[:pagePayloadLen], b[pagePayloadLen:]
	if !hmac.Equal(sum, c.pageMAC(payload)) || uuid.UUID(payload[16:]) != id {
		return 0, errCursor
	}
	expires := int64(binary.BigEndian.Uint64(payload)) //nolint:gosec // G115: do encodePage ghi, đã kiểm chữ ký
	page := binary.BigEndian.Uint64(payload[8:])
	if now.Unix() >= expires || page > 1<<30 {
		return 0, errCursor
	}
	return int(page), nil
}
