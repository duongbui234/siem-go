package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Các kênh qua HTTP. Với mọi kênh này, chính URL là bí mật: token của bot Telegram và địa chỉ của webhook nằm trong đường dẫn. Nên không lỗi nào ở đây được mang URL (T-11), kể cả lỗi dựng yêu cầu.

const (
	telegramAPI = "https://api.telegram.org"
	// SlackHost là máy chủ của mọi webhook Slack, và là đích của mọi kênh Slack.
	SlackHost = "hooks.slack.com"

	// maxTelegram là số đơn vị UTF-16 tối đa của một tin; sendMessage nhận 4.096.
	maxTelegram = 4000
	// maxReply là số byte tối đa đọc của một câu trả lời.
	maxReply = 64 << 10
	// maxWait là quãng chờ dài nhất chịu nghe theo bên nhận: một câu trả lời hỏng không được làm kênh im cả tháng.
	maxWait = time.Hour
	// minSigningKey là độ dài tối thiểu của khoá ký webhook.
	minSigningKey = 16
)

// errBadURL thay cho lỗi của net/url, vốn chép lại cả địa chỉ.
var errBadURL = errors.New("bad address")

// statusError là câu trả lời không phải 2xx. wait là quãng mà bên nhận bảo phải chờ; 0 là không nói gì.
type statusError struct {
	code int
	wait time.Duration
}

// Error chỉ có mã: thân câu trả lời hay chép lại một phần yêu cầu.
func (e *statusError) Error() string { return "the other side answered " + strconv.Itoa(e.code) }

// doer gửi một yêu cầu HTTP ra ngoài; egress.Client cài nó, và bóc URL khỏi mọi lỗi.
type doer interface {
	Do(req *http.Request) (*http.Response, error)
}

// webSender gửi qua HTTP.
type webSender struct {
	http     doer
	telegram string // telegramAPI; test thay bằng máy chủ giả
}

// send gửi m tới kênh c. Trả nil khi và chỉ khi bên nhận trả 2xx.
func (w webSender) send(ctx context.Context, c *Channel, secret logging.Secret, m Message) error {
	// Kiểm lại lúc gửi: dòng trong bảng có thể do một bản khác ghi, và bí mật mở được không có nghĩa là nó đúng dạng.
	k := kinds[c.Kind]
	if k.request == nil || k.checkTarget(c.Target) != nil || k.checkSecret(c.Target, secret) != nil {
		return errBadURL
	}
	address, body := k.request(w.telegram, c.Target, secret, m)
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(raw))
	if err != nil {
		return errBadURL
	}
	req.Header.Set("Content-Type", "application/json")
	if k.headers != nil {
		for name, value := range k.headers(secret, m, time.Now(), raw) {
			req.Header.Set(name, value)
		}
	}
	resp, err := w.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, maxReply)) // đọc hết rồi mới đóng thì kết nối được dùng lại
	if resp.StatusCode/100 != 2 {
		return &statusError{code: resp.StatusCode, wait: askedToWait(k, resp, reply)}
	}
	return nil
}

// webhookBody là thân của webhook chung. Version tăng khi một trường đổi nghĩa hay mất đi; thêm trường thì không.
type webhookBody struct {
	Version int             `json:"version"`
	ID      string          `json:"id"` // gửi lại vẫn là mã này
	Kind    string          `json:"kind"`
	At      time.Time       `json:"at"`
	Subject string          `json:"subject"`
	Text    string          `json:"text"`
	Data    json.RawMessage `json:"data,omitempty"` // nguyên payload của outbox; vắng ở tin gom
}

// sign ký thân của webhook: "t=<giây Unix>,v1=<HMAC-SHA256 của "giây.thân", hex>". Giờ nằm trong phần được ký, nên bên nhận từ chối được một tin cũ ai đó bắt lại rồi gửi lần nữa.
func sign(key logging.Secret, now time.Time, body []byte) string {
	at := strconv.FormatInt(now.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(key.Reveal()))
	_, _ = mac.Write(append([]byte(at+"."), body...)) // hash.Hash không bao giờ trả lỗi
	return "t=" + at + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

// askedToWait đọc quãng chờ mà bên nhận yêu cầu, không quá maxWait: ở Retry-After tính bằng giây, hay trong thân nếu loại kênh có cách đọc.
func askedToWait(k kindSpec, resp *http.Response, reply []byte) time.Duration {
	seconds, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
	if k.waitIn != nil {
		if n := k.waitIn(reply); n > 0 {
			seconds = n
		}
	}
	return min(max(time.Duration(seconds), 0)*time.Second, maxWait)
}

// slackText thoát ba ký tự mà Slack hiểu là điều khiển. Không thoát thì "<!channel>" trong tên một máy gọi cả phòng dậy, và "<https://…|chữ>" thành một liên kết giả (T-04).
func slackText(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// cutUTF16 cắt s còn tối đa limit đơn vị UTF-16, cách Telegram đếm, và nói rằng đã cắt.
func cutUTF16(s string, limit int) string {
	if len(utf16.Encode([]rune(s))) <= limit {
		return s
	}
	room := limit - len(utf16.Encode([]rune(cutMark)))
	for i, r := range s {
		if room -= utf16.RuneLen(r); room < 0 {
			return s[:i] + cutMark
		}
	}
	return s
}
