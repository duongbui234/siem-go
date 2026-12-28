package notify

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Tệp này là mọi thứ khác nhau giữa các loại kênh, ở một chỗ. Thêm một loại là thêm một dòng vào kinds, không phải đi tìm các câu switch.

// kindSpec là cách một loại kênh kiểm đích và bí mật, và viết một tin thành yêu cầu HTTP.
type kindSpec struct {
	checkTarget func(target string) error
	// checkSecret kiểm bí mật cho đích target. Câu lỗi không chép lại nó.
	checkSecret func(target string, secret logging.Secret) error
	// request dựng địa chỉ và thân; api là gốc của Bot API Telegram. nil là loại không đi qua HTTP.
	request func(api, target string, secret logging.Secret, m Message) (address string, body any)
	// headers là các tiêu đề phải tính từ thân đã mã hoá; nil là không có.
	headers func(secret logging.Secret, m Message, now time.Time, body []byte) map[string]string
	// waitIn đọc số giây phải chờ trong thân câu trả lời; nil là bên nhận chỉ nói ở Retry-After.
	waitIn func(reply []byte) int
}

// kinds là mọi loại kênh.
var kinds = map[Kind]kindSpec{
	Email: {
		checkTarget: func(target string) error { _, err := ParseEmailTarget(target); return err },
		checkSecret: func(string, logging.Secret) error { return nil }, // mật khẩu hộp thư không có dạng nào để kiểm
	},
	Telegram: {checkTarget: checkChat, checkSecret: checkBotToken, request: telegramRequest, waitIn: telegramWait},
	Slack:    {checkTarget: checkSlackHost, checkSecret: checkSlackHook, request: slackRequest},
	Webhook:  {checkTarget: checkOrigin, checkSecret: checkWebhookSecret, request: webhookRequest, headers: webhookHeaders},
	Teams:    {checkTarget: checkTeamsTarget, checkSecret: checkTeamsSecret, request: teamsRequest},
}

var (
	telegramToken = regexp.MustCompile(`^[0-9]{5,20}:[A-Za-z0-9_-]{30,100}$`)
	telegramChat  = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{3,31})$`)
)

// checkChat kiểm mã cuộc trò chuyện của Telegram.
func checkChat(target string) error {
	if !telegramChat.MatchString(target) {
		return errors.New("telegram target: want a chat id like 123456789 or -1001234567890, or a public @channel name")
	}
	return nil
}

// checkBotToken kiểm dạng token của bot.
func checkBotToken(_ string, secret logging.Secret) error {
	if !telegramToken.MatchString(secret.Reveal()) {
		return errors.New("telegram secret: want the bot token given by BotFather, like 123456789:AA…")
	}
	return nil
}

// telegramRequest gọi sendMessage. Không đặt parse_mode: chữ của tin là chữ thuần, và một dấu * hay _ trong tên máy không làm hỏng hay đổi nghĩa tin (T-04).
func telegramRequest(api, target string, secret logging.Secret, m Message) (address string, body any) {
	return api + "/bot" + secret.Reveal() + "/sendMessage",
		map[string]any{"chat_id": target, "text": cutUTF16(m.Subject+"\n\n"+m.Body, maxTelegram), "link_preview_options": map[string]bool{"is_disabled": true}}
}

// telegramWait đọc parameters.retry_after; 0 khi không có.
func telegramWait(reply []byte) int {
	var t struct {
		Parameters struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	_ = json.Unmarshal(reply, &t) // thân không đọc được là bên nhận không nói gì
	return t.Parameters.RetryAfter
}

// checkSlackHost đòi đúng máy chủ của Slack: địa chỉ webhook là bí mật, nên đích chỉ có thể là tên máy.
func checkSlackHost(target string) error {
	if target != SlackHost {
		return errors.New("slack target: want " + SlackHost + "; the webhook address itself is the secret")
	}
	return nil
}

// checkSlackHook kiểm địa chỉ webhook của Slack.
func checkSlackHook(_ string, secret logging.Secret) error {
	if u, err := url.Parse(secret.Reveal()); err != nil || u.Scheme != "https" || u.Host != SlackHost || !strings.HasPrefix(u.Path, "/services/") {
		return errors.New("slack secret: want the whole webhook address, starting with https://" + SlackHost + "/services/")
	}
	return nil
}

// slackRequest gửi chữ thuần tới địa chỉ webhook.
func slackRequest(_, _ string, secret logging.Secret, m Message) (address string, body any) {
	return secret.Reveal(), map[string]string{"text": slackText(m.Subject + "\n\n" + m.Body)}
}

// Webhook chung có hai bí mật: địa chỉ, vì phần lớn dịch vụ để token ngay trong đường dẫn, và khoá ký. Chúng được khoá chung một dòng, cách nhau một dấu cách (địa chỉ không thể có dấu cách). Đích, thứ hiện ở `siemctl notify list` và nằm trần trong bảng,
// chỉ là phần https://máy.

// WebhookSecret ghép địa chỉ và khoá ký thành bí mật của một kênh webhook, và trả đích đi với nó. Lỗi bọc ErrBadChannel và không chép lại thứ gì vừa đưa vào.
func WebhookSecret(address, key logging.Secret) (target string, secret logging.Secret, err error) {
	if target, err = origin(address.Reveal()); err != nil {
		return "", "", fmt.Errorf("%w: %w", ErrBadChannel, err)
	}
	secret = address + " " + key
	if err := checkWebhookSecret(target, secret); err != nil {
		return "", "", fmt.Errorf("%w: %w", ErrBadChannel, err)
	}
	return target, secret, nil
}

// splitWebhook tách bí mật của webhook thành địa chỉ và khoá ký.
func splitWebhook(secret logging.Secret) (address string, key logging.Secret) {
	address, text, _ := strings.Cut(secret.Reveal(), " ")
	return address, logging.Secret(text)
}

// origin trả phần "giao thức://máy" của một địa chỉ webhook, sau khi kiểm cả địa chỉ.
func origin(address string) (string, error) {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || strings.Contains(address, " ") {
		return "", errors.New("webhook address: want an https address without a user or password")
	}
	// http trần chỉ tới một địa chỉ IP nội bộ viết thẳng, mà địa chỉ đó còn phải có trong egress.allow. Chữ ký giữ cho tin không bị sửa, không giữ cho nó kín.
	addr, err := netip.ParseAddr(u.Hostname())
	inside := err == nil && (addr.IsPrivate() || addr.IsLoopback())
	if u.Scheme != "https" && (u.Scheme != "http" || !inside) {
		return "", errors.New("webhook address: want https; plain http is only for an internal IP address")
	}
	return u.Scheme + "://" + u.Host, nil
}

// checkOrigin đòi đích của webhook chỉ có giao thức và tên máy.
func checkOrigin(target string) error {
	if only, err := origin(target); err != nil {
		return err
	} else if only != target {
		return errors.New("webhook target: want only https://host; the rest of the address is part of the secret")
	}
	return nil
}

// checkWebhookSecret đòi địa chỉ nằm đúng ở đích, và khoá ký đủ dài.
func checkWebhookSecret(target string, secret logging.Secret) error {
	address, key := splitWebhook(secret)
	if at, err := origin(address); err != nil {
		return err
	} else if at != target {
		return errors.New("webhook secret: its address is not on the target of the channel")
	}
	if len(key) < minSigningKey {
		return fmt.Errorf("webhook secret: want a signing key of at least %d characters", minSigningKey)
	}
	return nil
}

// webhookRequest gửi cả tin dưới dạng JSON tới địa chỉ nằm trong bí mật.
func webhookRequest(_, _ string, secret logging.Secret, m Message) (address string, body any) {
	address, _ = splitWebhook(secret)
	return address, webhookBody{Version: 1, ID: m.ID.String(), Kind: m.Kind, At: m.At.UTC(), Subject: m.Subject, Text: m.Body, Data: m.Payload}
}

// webhookHeaders mang mã gửi, để bên nhận bỏ được bản trùng, và chữ ký.
func webhookHeaders(secret logging.Secret, m Message, now time.Time, body []byte) map[string]string {
	_, key := splitWebhook(secret)
	return map[string]string{"Siem-Go-Delivery": m.ID.String(), "Siem-Go-Signature": sign(key, now, body)}
}
