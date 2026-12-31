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
	// Credit là tác giả của luật ở tin cảnh báo, rỗng ở tin khác. Tin gom chỉ chép tiêu đề của từng tin, nên nó cần
	// trường này để vẫn ghi công (DRL 1.1).
	Credit string
}

// severities là tên của các mức cảnh báo, theo số.
var severities = [...]string{1: "thông tin", 2: "thấp", 3: "vừa", 4: "CAO", 5: "RẤT CAO"}

// maxEntity là số ký tự tối đa của một giá trị thực thể trong tiêu đề: người gửi log đặt nó, và một tên đăng nhập dài nghìn ký tự không được đẩy hết phần còn lại ra ngoài.
const maxEntity = 40

// compose dựng tin từ một dòng của outbox, giờ viết theo clk. Payload hỏng, do một bản khác ghi, vẫn ra một tin nói rằng có chuyện: giữ nó lại thì không ai biết gì.
func compose(id uuid.UUID, kind string, payload []byte, at time.Time, clk clock) Message {
	m := Message{ID: id, Kind: kind, At: at, Payload: payload}
	switch kind {
	case kindIssue:
		var i Issue
		if json.Unmarshal(payload, &i) == nil && i.Key != "" {
			m.Subject, m.Body = issueText(i, clk)
		}
	case kindAlert:
		var a Alert
		if json.Unmarshal(payload, &a) == nil && a.ID != "" && len(a.Fields) == len(a.Values) {
			m.Subject, m.Body = alertText(a, clk)
			m.Credit = inline(a.Author)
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
func digest(all []Message, clk clock) Message {
	oldest := slices.MinFunc(all, func(a, b Message) int { return a.At.Compare(b.At) })
	lines := slices.Clone(all)
	slices.SortStableFunc(lines, func(a, b Message) int { return cmp.Or(-cmp.Compare(rank(a), rank(b)), a.At.Compare(b.At)) })
	var b strings.Builder
	fmt.Fprintf(&b, "Kênh này còn nợ %d tin, từ %s. Chúng được gom vào đây thay vì gửi từng cái.\n", len(all), clk.full(oldest.At))
	for _, m := range lines[:min(len(lines), digestLines)] {
		fmt.Fprintf(&b, "\n%s  %s\n  %s", clk.brief(m.At), strings.TrimPrefix(m.Subject, "[siem-go] "), m.ID)
		if m.Credit != "" {
			fmt.Fprintf(&b, "\n  Tác giả luật: %s", m.Credit)
		}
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
func issueText(i Issue, clk clock) (subject, body string) {
	level := "Nhẹ"
	if i.Urgent {
		level = "GẤP"
	}
	state := "mới mở"
	switch i.Why {
	case WhyUrgent:
		state = "vừa thành gấp"
	case WhyRemind:
		state = "vẫn chưa hết sau 24 giờ"
	}
	text := clk.prose(i.Text)
	if i.Why == WhyEvent { // không có sự cố nào đang mở để mà xem; chỗ tra lại là sổ kiểm toán
		unexpected := "coi như tài khoản đã lộ: khoá nó bằng siemctl user disable."
		if i.Key == KeyAuditRestored {
			unexpected = "có người đang che dấu vết trong nhật ký kiểm toán: xem những dòng đã mất bằng siemctl audit verify."
		}
		return fmt.Sprintf("[siem-go] %s: %s", level, text),
			fmt.Sprintf("%s\n\nXảy ra lúc %s.\nNếu không ai trong nhóm vừa làm việc này, %s\nXem sổ kiểm toán: siemctl audit list", text, clk.full(i.Opened), unexpected)
	}
	return fmt.Sprintf("[siem-go] %s: %s", level, text),
		fmt.Sprintf("%s\n\nSự cố %s, %s.\nTừ %s.\n\nXem mọi sự cố đang mở: siemctl issues", text, i.Key, state, clk.full(i.Opened))
}

// alertText viết một cảnh báo: luật nào, mức nào, ai, bao nhiêu lần, lúc nào, từ nguồn nào. Tin "quay về mới" nói ngay ở
// đầu nguồn nào vừa thêm và ai đã nhận. Không có dòng log: thư đi qua máy chủ của người khác và nằm lại ở đó (G2-8).
func alertText(a Alert, clk clock) (subject, body string) {
	level := "mức " + strconv.Itoa(a.Severity)
	if a.Severity > 0 && a.Severity < len(severities) {
		level = severities[a.Severity]
	}
	var who []string
	var b strings.Builder
	head := "Cảnh báo " + level
	// Người nhận phải biết ngay từ dòng đầu rằng đây là chuyện đã qua: giờ sự kiện có thể cách đây hàng tuần, và việc cần
	// làm là xem máy đó đã làm gì từ đó tới nay chứ không phải chặn một kết nối đang mở.
	if a.RunKind == Backmatch {
		head = "Phát hiện muộn, cảnh báo " + level
		b.WriteString("Phát hiện muộn: tìm thấy khi dò lại log đã lưu theo danh sách mới.\n")
	}
	fmt.Fprintf(&b, "%s\n\n", a.Rule)
	if len(a.Added) > 0 {
		head += " quay về mới"
		fmt.Fprintf(&b, "Thêm nguồn %s, trước đó %s đã nhận.\n", strings.Join(a.Added, ", "), a.AcknowledgedBy)
	}
	fmt.Fprintf(&b, "Mức: %s\n", level)
	for i, f := range a.Fields {
		v := []rune(oneLine(a.Values[i]))
		fmt.Fprintf(&b, "%s: %s\n", f, string(v))
		if len(v) > maxEntity {
			v = append(v[:maxEntity-1], '…')
		}
		who = append(who, string(v))
	}
	fmt.Fprintf(&b, "Số sự kiện: %d, từ %s tới %s\n", a.Events, clk.full(a.First), clk.full(a.Last))
	if a.CountIncomplete {
		b.WriteString("Số sự kiện có thể thiếu: luật chạm trần tín hiệu.\n")
	}
	fmt.Fprintf(&b, "Nguồn: %s\n\nLuật: %s\n", strings.Join(a.Sources, ", "), a.RuleID)
	if a.Author != "" {
		fmt.Fprintf(&b, "Tác giả luật: %s\n", inline(a.Author))
	}
	if a.Reference != "" {
		fmt.Fprintf(&b, "Bản gốc của luật: %s\n", inline(a.Reference))
	}
	fmt.Fprintf(&b, "Mã cảnh báo: %s", a.ID)
	return fmt.Sprintf("[siem-go] %s: %s (%s)", head, a.Rule, strings.Join(who, ", ")), b.String()
}

// unsafe báo một ký tự điều khiển: xuống dòng, thoát terminal, hay ký tự vô hình đổi chiều chữ (T-04).
func unsafe(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}

// inline đổi mọi ký tự điều khiển và vô hình của s thành dấu cách mà không cắt: dùng cho chữ phải giữ đủ, như tên tác
// giả luật, khi nó đứng trên một dòng của tin.
func inline(s string) string {
	return strings.Map(func(r rune) rune {
		if unsafe(r) {
			return ' '
		}
		return r
	}, s)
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
