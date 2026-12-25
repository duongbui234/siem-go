package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Ba kênh qua HTTP. Với hai trong ba, chính URL là bí mật: token của bot Telegram và địa chỉ webhook của Slack nằm trong đường dẫn. Nên không lỗi nào ở đây được mang URL (T-11), kể cả lỗi dựng yêu cầu.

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

var (
	telegramToken = regexp.MustCompile(`^[0-9]{5,20}:[A-Za-z0-9_-]{30,100}$`)
	telegramChat  = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{3,31})$`)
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

// checkWeb kiểm đích của một kênh HTTP.
func checkWeb(kind Kind, target string) error {
	switch kind { //nolint:exhaustive // email có ParseEmailTarget
	case Telegram:
		if !telegramChat.MatchString(target) {
			return errors.New("telegram target: want a chat id like 123456789 or -1001234567890, or a public @channel name")
		}
	case Slack:
		if target != SlackHost {
			return errors.New("slack target: want " + SlackHost + "; the webhook address itself is the secret")
		}
	case Webhook:
		u, err := url.Parse(target)
		if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
			return errors.New("webhook target: want an https address without a user or password")
		}
		// http trần chỉ tới một địa chỉ IP nội bộ viết thẳng, mà địa chỉ đó còn phải có trong egress.allow. Chữ ký giữ cho tin không bị sửa, không giữ cho nó kín.
		addr, err := netip.ParseAddr(u.Hostname())
		inside := err == nil && (addr.IsPrivate() || addr.IsLoopback())
		if u.Scheme != "https" && (u.Scheme != "http" || !inside) {
			return errors.New("webhook target: want https; plain http is only for an internal IP address")
		}
	}
	return nil
}

// checkSecret kiểm bí mật của một kênh HTTP. Câu lỗi không chép lại nó.
func checkSecret(kind Kind, secret logging.Secret) error {
	switch s := secret.Reveal(); kind { //nolint:exhaustive // mật khẩu hộp thư không có dạng nào để kiểm
	case Telegram:
		if !telegramToken.MatchString(s) {
			return errors.New("telegram secret: want the bot token given by BotFather, like 123456789:AA…")
		}
	case Slack:
		if u, err := url.Parse(s); err != nil || u.Scheme != "https" || u.Host != SlackHost || !strings.HasPrefix(u.Path, "/services/") {
			return errors.New("slack secret: want the whole webhook address, starting with https://" + SlackHost + "/services/")
		}
	case Webhook:
		if len(s) < minSigningKey {
			return fmt.Errorf("webhook secret: want a signing key of at least %d characters", minSigningKey)
		}
	}
	return nil
}

// send gửi m tới kênh c. Trả nil khi và chỉ khi bên nhận trả 2xx.
func (w webSender) send(ctx context.Context, c *Channel, secret logging.Secret, m Message) error {
	// Kiểm lại lúc gửi: dòng trong bảng có thể do một bản khác ghi, và bí mật mở được không có nghĩa là nó đúng dạng.
	if checkWeb(c.Kind, c.Target) != nil || checkSecret(c.Kind, secret) != nil {
		return errBadURL
	}
	var (
		address string
		body    any
	)
	switch c.Kind { //nolint:exhaustive // default là webhook; email không tới đây
	case Telegram:
		address = w.telegram + "/bot" + secret.Reveal() + "/sendMessage"
		// Không đặt parse_mode: chữ của tin là chữ thuần, và một dấu * hay _ trong tên máy không làm hỏng hay đổi nghĩa tin (T-04).
		body = map[string]any{"chat_id": c.Target, "text": cutUTF16(m.Subject+"\n\n"+m.Body, maxTelegram), "link_preview_options": map[string]bool{"is_disabled": true}}
	case Slack:
		address = secret.Reveal()
		body = map[string]string{"text": slackText(m.Subject + "\n\n" + m.Body)}
	default:
		address = c.Target
		body = webhookBody{Version: 1, ID: m.ID.String(), Kind: m.Kind, At: m.At.UTC(), Subject: m.Subject, Text: m.Body, Data: m.Payload}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(raw))
	if err != nil {
		return errBadURL
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Kind == Webhook {
		req.Header.Set("Siem-Go-Delivery", m.ID.String())
		req.Header.Set("Siem-Go-Signature", sign(secret, time.Now(), raw))
	}
	resp, err := w.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, maxReply)) // đọc hết rồi mới đóng thì kết nối được dùng lại
	if resp.StatusCode/100 != 2 {
		return &statusError{code: resp.StatusCode, wait: askedToWait(c.Kind, resp, reply)}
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

// askedToWait đọc quãng chờ mà bên nhận yêu cầu, không quá maxWait: Telegram để trong thân JSON, nơi khác để ở Retry-After tính bằng giây.
func askedToWait(kind Kind, resp *http.Response, reply []byte) time.Duration {
	seconds, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
	if kind == Telegram {
		var t struct {
			Parameters struct {
				RetryAfter int `json:"retry_after"`
			} `json:"parameters"`
		}
		if json.Unmarshal(reply, &t) == nil && t.Parameters.RetryAfter > 0 {
			seconds = t.Parameters.RetryAfter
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
