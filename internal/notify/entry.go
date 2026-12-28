package notify

import (
	"cmp"
	"fmt"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Một kênh khai bằng form: từ các ô người vận hành điền ra đích (hiện được) và bí mật (không bao giờ hiện lại).
// siemctl hỏi từng thứ ở terminal; trang quản trị nhận cả một lượt. Phần ghép đích thì chung.

// Entry là những ô người khai một kênh điền vào. Ô nào loại kênh đó không dùng thì bỏ qua.
type Entry struct {
	Target             string         // email: người nhận; telegram: mã cuộc trò chuyện
	Server, User, From string         // chỉ email
	Secret             logging.Secret // mật khẩu hộp thư, token của bot, hay cả địa chỉ của slack, webhook, teams
	SigningKey         logging.Secret // chỉ webhook
}

// Resolve ghép in thành đích và bí mật của một kênh mới loại kind. Lỗi bọc ErrBadChannel và không chép lại bí mật.
// Bí mật và đích còn được kiểm lần nữa ở Add.
func Resolve(kind Kind, in Entry) (target string, secret logging.Secret, err error) {
	switch kind {
	case Email:
		t := EmailTarget{To: in.Target, Server: in.Server, User: cmp.Or(in.User, in.Target), From: in.From}
		return t.String(), in.Secret, nil
	case Telegram:
		return in.Target, in.Secret, nil
	case Slack:
		return SlackHost, in.Secret, nil
	case Webhook:
		return WebhookSecret(in.Secret, in.SigningKey)
	case Teams:
		return TeamsSecret(in.Secret)
	}
	return "", "", fmt.Errorf("%w: kind %q: want email, telegram, slack, webhook or teams", ErrBadChannel, kind)
}

// With trả đích thư t với những phần khác rỗng của change thay vào: đổi người nhận thì máy chủ giữ nguyên.
func (t EmailTarget) With(change EmailTarget) EmailTarget {
	return EmailTarget{
		To: cmp.Or(change.To, t.To), Server: cmp.Or(change.Server, t.Server),
		User: cmp.Or(change.User, t.User), From: cmp.Or(change.From, t.From),
	}
}

// Change trả phần cần sửa của kênh old theo các ô in: ô trống là giữ nguyên. Ngoài MinSeverity, UrgentOnly và Enabled,
// thứ người gọi tự điền. Lỗi bọc ErrBadChannel; đổi đích mà thiếu bí mật thì Update trả ErrSecretNeeded.
func (old Channel) Change(in Entry) (Change, error) {
	var c Change
	if in.Secret != "" {
		c.Secret = &in.Secret
	}
	switch old.Kind {
	case Email:
		current, err := ParseEmailTarget(old.Target)
		if err != nil {
			return Change{}, fmt.Errorf("%w: %w", ErrBadChannel, err)
		}
		if target := current.With(EmailTarget{To: in.Target, Server: in.Server, User: in.User, From: in.From}).String(); target != old.Target {
			c.Target = &target
		}
	case Telegram:
		if in.Target != "" && in.Target != old.Target {
			c.Target = &in.Target
		}
	case Slack: // đích cố định là SlackHost, chỉ bí mật đổi được
	case Webhook, Teams:
		// Đích nằm trong địa chỉ, nên đổi địa chỉ là đổi cả hai; webhook còn đòi nhập lại khoá ký.
		if in.Secret == "" && in.SigningKey == "" {
			return c, nil
		}
		target, secret, err := Resolve(old.Kind, in)
		if err != nil {
			return Change{}, err
		}
		c.Target, c.Secret = &target, &secret
	}
	return c, nil
}
