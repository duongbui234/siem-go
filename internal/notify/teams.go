package notify

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Microsoft Teams qua Workflows (LLD 09 mục 3.10). Người vận hành tạo một luồng "nhận webhook rồi đăng vào kênh" trong
// Teams và đưa cho siem-go địa chỉ của nó. Cả địa chỉ là bí mật: chữ ký của nó nằm ngay trong phần sau dấu hỏi, nên
// đích của kênh, thứ hiện ra được, chỉ là tên máy.
//
// Chữ đi trong khối RichTextBlock, không phải TextBlock: TextBlock diễn giải Markdown, và một tên đăng nhập dạng
// [bấm vào đây](https://…) do người gửi log đặt sẽ thành liên kết thật trong phòng trực (T-04).

const (
	// maxTeams là số byte tối đa của thân gửi đi. Teams từ chối tin quá 28 KB; chừa một chút cho phần nó tự thêm.
	maxTeams = 27 << 10
	// maxTeamsLines là số dòng được đứng thành khối riêng; phần sau dồn vào một khối. Mỗi khối tốn hơn trăm byte khung,
	// nên không có trần thì một thân nhiều dòng ngắn vượt 28 KB dù chữ rất ít. Tin gom dài nhất chưa tới 50 dòng.
	maxTeamsLines = 60
	// minTeamsText là chỗ thôi cắt đôi thân: từng này byte thì dù ký tự nào cũng phình sáu lần, cộng khung của
	// maxTeamsLines khối, vẫn lọt maxTeams.
	minTeamsText = 2 << 10
)

// TeamsSecret kiểm địa chỉ Workflows người vận hành đưa và trả đích (tên máy) đi với nó. Lỗi bọc ErrBadChannel và
// không chép lại địa chỉ.
func TeamsSecret(address logging.Secret) (target string, secret logging.Secret, err error) {
	if target, err = teamsHost(address.Reveal()); err != nil {
		return "", "", fmt.Errorf("%w: %w", ErrBadChannel, err)
	}
	return target, address, nil
}

// teamsHost trả tên máy (kèm cổng nếu địa chỉ viết cổng) của một địa chỉ Workflows. Chỉ https: địa chỉ này là khoá để
// đăng vào kênh. Không buộc đuôi tên máy, vì Microsoft đã đổi dạng địa chỉ của luồng và có thể đổi nữa; địa chỉ nội bộ
// thì egress chặn như mọi kênh.
func teamsHost(address string) (string, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" ||
		strings.Contains(address, " ") || strings.Trim(u.Path, "/") == "" {
		return "", errors.New("teams address: want the whole https:// address that the workflow shows")
	}
	return u.Host, nil
}

// checkTeamsTarget đòi đích của kênh Teams chỉ có tên máy, có thể kèm cổng.
func checkTeamsTarget(target string) error {
	if u, err := url.Parse("https://" + target); err != nil || u.Host != target || u.Hostname() == "" {
		return errors.New("teams target: want only the host name of the workflow address; the address itself is the secret")
	}
	return nil
}

// checkTeamsSecret đòi địa chỉ dùng được và nằm đúng ở đích của kênh.
func checkTeamsSecret(target string, secret logging.Secret) error {
	host, err := teamsHost(secret.Reveal())
	if err != nil {
		return err
	}
	if host != target {
		return errors.New("teams secret: its address is not on the target of the channel")
	}
	return nil
}

// teamsRequest gói tin thành một thẻ Adaptive Card và gửi tới địa chỉ trong bí mật. Thẻ quá lớn thì cắt đôi thân tới khi
// vừa: ký tự như "<" thành sáu byte khi viết thành JSON, nên đo trên thân đã mã hoá chứ không đoán từ độ dài chữ.
func teamsRequest(_, _ string, secret logging.Secret, m Message) (address string, body any) {
	text := m.Body
	for {
		body = teamsCard(m.Subject, text)
		raw, err := json.Marshal(body)
		if (err == nil && len(raw) <= maxTeams) || len(text) <= minTeamsText {
			return secret.Reveal(), body
		}
		text = cut(text, len(text)/2)
	}
}

// teamsCard dựng phong bì mà Workflows nhận: tiêu đề in đậm, rồi mỗi dòng của thân một khối. Mỗi dòng một khối vì
// không chắc Teams xuống dòng theo ký tự "\n" bên trong một khối; dòng trống thành khoảng cách rộng hơn.
func teamsCard(subject, text string) map[string]any {
	blocks := []any{teamsLine(subject, "default", "bolder")}
	spacing := "medium"
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if len(blocks) == maxTeamsLines {
			return teamsMessage(append(blocks, teamsLine(strings.Join(lines[i:], " "), spacing, "default")))
		}
		if strings.TrimSpace(line) == "" {
			spacing = "medium"
			continue
		}
		blocks = append(blocks, teamsLine(line, spacing, "default"))
		spacing = "none"
	}
	return teamsMessage(blocks)
}

// teamsMessage bọc các khối của thẻ trong phong bì.
func teamsMessage(blocks []any) map[string]any {
	return map[string]any{
		"type": "message",
		"attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"contentUrl":  nil,
			"content": map[string]any{
				"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
				"type":    "AdaptiveCard",
				"version": "1.2", // bản đầu có RichTextBlock
				"body":    blocks,
			},
		}},
	}
}

// teamsLine là một khối chữ thuần của thẻ.
func teamsLine(text, spacing, weight string) map[string]any {
	return map[string]any{
		"type":    "RichTextBlock",
		"spacing": spacing,
		"inlines": []any{map[string]any{"type": "TextRun", "text": text, "weight": weight}},
	}
}
