package notify

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

const (
	// maxBody là trần thân một tin, byte (LLD 06 mục 5).
	maxBody = 20 << 10
	// maxSubject là số ký tự tối đa của tiêu đề: đủ cho một dòng trong hộp thư trên điện thoại.
	maxSubject = 120
	// cutMark đứng ở cuối thân đã bị cắt, để không ai tưởng mình đã đọc hết.
	cutMark = "\n[đã cắt]"
)

// Message là một tin sẵn sàng gửi. Mọi loại kênh nhận cùng một Message rồi tự viết theo cách của mình.
type Message struct {
	ID      uuid.UUID // mã gửi; gửi lại vẫn là mã này, để bên nhận bỏ được bản trùng
	Kind    string    // issue, alert, test, hay digest khi là nhiều tin gom lại
	At      time.Time // lúc tin vào hộp chờ
	Payload []byte    // nguyên payload của outbox, cho webhook; nil ở tin gom
	Subject string
	Body    string
}

// Issue là phần payload của một tin về sự cố, do gói monitor ghi vào outbox.
type Issue struct {
	Key    string    `json:"key"`
	Urgent bool      `json:"urgent"`
	Text   string    `json:"text"`
	Opened time.Time `json:"opened_at"`
	Why    string    `json:"why"` // open, urgent hay remind
}

// Alert là phần payload của một tin về cảnh báo, do gói detect ghi vào outbox. Fields và Values đi thành cặp: trường thực thể của luật và giá trị của nó, thứ do người gửi log đặt.
type Alert struct {
	ID       string    `json:"alert_id"`
	RuleID   string    `json:"rule_id"`
	Rule     string    `json:"rule"`
	Severity int       `json:"severity"`
	Fields   []string  `json:"fields"`
	Values   []string  `json:"values"`
	Events   int64     `json:"events"` // lúc cảnh báo được tạo; về sau có thể tăng
	First    time.Time `json:"first_at"`
	Last     time.Time `json:"last_at"`
	Sources  []string  `json:"sources"`
}

// severities là tên của các mức cảnh báo, theo số.
var severities = [...]string{1: "thông tin", 2: "thấp", 3: "vừa", 4: "CAO", 5: "RẤT CAO"}

// maxEntity là số ký tự tối đa của một giá trị thực thể trong tiêu đề: người gửi log đặt nó, và một tên đăng nhập dài nghìn ký tự không được đẩy hết phần còn lại ra ngoài.
const maxEntity = 40

// compose dựng tin từ một dòng của outbox. Payload hỏng, do một bản khác ghi, vẫn ra một tin nói rằng có chuyện: giữ nó lại thì không ai biết gì.
func compose(id uuid.UUID, kind string, payload []byte, at time.Time) Message {
	m := Message{ID: id, Kind: kind, At: at, Payload: payload}
	switch kind {
	case "issue":
		var i Issue
		if json.Unmarshal(payload, &i) == nil && i.Key != "" {
			m.Subject, m.Body = issueText(i)
		}
	case "alert":
		var a Alert
		if json.Unmarshal(payload, &a) == nil && a.ID != "" && len(a.Fields) == len(a.Values) {
			m.Subject, m.Body = alertText(a)
		}
	case "test":
		m.Subject = "[siem-go] Tin thử"
		m.Body = "Kênh này nhận được tin của siem-go."
	}
	if m.Subject == "" {
		m.Subject = "[siem-go] Có chuyện cần xem"
		m.Body = "siem-go có một tin loại " + kind + " mà bản đang chạy không đọc được. Xem siemctl issues."
	}
	m.Body = cut(printable(m.Body)+"\n\nMã gửi: "+id.String(), maxBody)
	m.Subject = oneLine(m.Subject)
	return m
}

// digest gom nhiều tin thành một: tổng số, và digestLines tin đầu, tin gấp đứng trước. Mã là mã của tin cũ nhất, nên gom lại sau khi gửi hỏng vẫn ra cùng một mã.
func digest(all []Message) Message {
	oldest := slices.MinFunc(all, func(a, b Message) int { return a.At.Compare(b.At) })
	lines := slices.Clone(all)
	slices.SortStableFunc(lines, func(a, b Message) int { return cmp.Or(-cmp.Compare(rank(a), rank(b)), a.At.Compare(b.At)) })
	var b strings.Builder
	fmt.Fprintf(&b, "Kênh này còn nợ %d tin, từ %s. Chúng được gom vào đây thay vì gửi từng cái.\n", len(all), oldest.At.UTC().Format(time.RFC3339))
	for _, m := range lines[:min(len(lines), digestLines)] {
		fmt.Fprintf(&b, "\n%s  %s\n  %s", m.At.UTC().Format("02/01 15:04Z"), strings.TrimPrefix(m.Subject, "[siem-go] "), m.ID)
	}
	if more := len(lines) - digestLines; more > 0 {
		fmt.Fprintf(&b, "\n\n… và %d tin nữa.", more)
	}
	b.WriteString("\n\nXem đủ: siemctl issues -all, và danh sách cảnh báo.\n\nMã gửi: " + oldest.ID.String())
	return Message{ID: oldest.ID, Kind: "digest", At: oldest.At, Subject: fmt.Sprintf("[siem-go] %d tin đang chờ", len(all)), Body: cut(b.String(), maxBody)}
}

// digestLines là số tin được kể ra trong một tin gom.
const digestLines = 20

// rank xếp tin trong một tin gom: sự cố gấp trước, rồi cảnh báo theo mức, rồi phần còn lại.
func rank(m Message) int {
	var p struct {
		Urgent   bool `json:"urgent"`
		Severity int  `json:"severity"`
	}
	_ = json.Unmarshal(m.Payload, &p) // payload hỏng thì đứng cuối
	if p.Urgent {
		return 100
	}
	return p.Severity
}

// issueText viết một sự cố cho người đang không ngồi trước máy: tiêu đề nói mức và chuyện gì, thân nói từ bao giờ và xem tiếp ở đâu.
func issueText(i Issue) (subject, body string) {
	level := "Nhẹ"
	if i.Urgent {
		level = "GẤP"
	}
	state := "mới mở"
	switch i.Why {
	case "urgent":
		state = "vừa thành gấp"
	case "remind":
		state = "vẫn chưa hết sau 24 giờ"
	}
	return fmt.Sprintf("[siem-go] %s: %s", level, i.Text),
		fmt.Sprintf("%s\n\nSự cố %s, %s.\nTừ %s.\n\nXem mọi sự cố đang mở: siemctl issues", i.Text, i.Key, state, i.Opened.UTC().Format(time.RFC3339))
}

// alertText viết một cảnh báo: luật nào, mức nào, ai, bao nhiêu lần, lúc nào, từ nguồn nào. Không có dòng log: thư đi qua máy chủ của người khác và nằm lại ở đó (G2-8).
func alertText(a Alert) (subject, body string) {
	level := "mức " + strconv.Itoa(a.Severity)
	if a.Severity > 0 && a.Severity < len(severities) {
		level = severities[a.Severity]
	}
	var who []string
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\nMức: %s\n", a.Rule, level)
	for i, f := range a.Fields {
		v := []rune(oneLine(a.Values[i]))
		fmt.Fprintf(&b, "%s: %s\n", f, string(v))
		if len(v) > maxEntity {
			v = append(v[:maxEntity-1], '…')
		}
		who = append(who, string(v))
	}
	fmt.Fprintf(&b, "Số sự kiện: %d, từ %s tới %s\nNguồn: %s\n\nLuật: %s\nMã cảnh báo: %s",
		a.Events, a.First.UTC().Format(time.RFC3339), a.Last.UTC().Format(time.RFC3339), strings.Join(a.Sources, ", "), a.RuleID, a.ID)
	return fmt.Sprintf("[siem-go] Cảnh báo %s: %s (%s)", level, a.Rule, strings.Join(who, ", ")), b.String()
}

// unsafe báo một ký tự điều khiển: xuống dòng, thoát terminal, hay ký tự vô hình đổi chiều chữ (T-04).
func unsafe(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}

// oneLine biến s thành đúng một dòng không quá maxSubject ký tự.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unsafe(r) {
			return ' '
		}
		return r
	}, s)), " ")
	if utf8.RuneCountInString(s) > maxSubject {
		s = string([]rune(s)[:maxSubject-1]) + "…"
	}
	return s
}

// printable bỏ mọi ký tự điều khiển trừ xuống dòng.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unsafe(r) && r != '\n' {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}

// cut cắt s còn tối đa limit byte, không cắt giữa một ký tự, và nói rằng đã cắt.
func cut(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	end := limit - len(cutMark)
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end] + cutMark
}
