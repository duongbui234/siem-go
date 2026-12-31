package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Issue là một tin về sự cố của chính siem-go. Các trường có tên JSON là payload của nó trong hộp thư chờ.
type Issue struct {
	ID     uuid.UUID `json:"-"` // mã sự cố, nằm trong khoá của tin
	Key    string    `json:"key"`
	Urgent bool      `json:"urgent"`
	Text   string    `json:"text"`
	Opened time.Time `json:"opened_at"`
	Why    string    `json:"why"` // WhyOpen, WhyUrgent, WhyRemind hay WhyEvent
}

// Vì sao có tin về một sự cố. Mỗi sự cố có tối đa một tin cho mỗi lý do ở mỗi kênh.
const (
	WhyOpen   = "open"   // mới mở
	WhyUrgent = "urgent" // mở từ trước, vừa thành gấp
	WhyRemind = "remind" // vẫn mở sau 24 giờ
	// WhyEvent là chuyện xảy ra một lần, không phải một sự cố đang mở trong siem.health_issues: mỗi lần xảy ra là một tin
	// với ID mới. Đăng nhập bằng tài khoản khẩn cấp đi đường này.
	WhyEvent = "event"
)

// KeyAuditRestored là khoá của tin "có người khai đã khôi phục PostgreSQL từ bản sao lưu" (T-66).
const KeyAuditRestored = "audit-restored"

// Alert là một tin về cảnh báo của luật; cả kiểu là payload. Fields và Values đi thành cặp: trường thực thể của luật và giá trị của nó, thứ do người gửi log đặt.
type Alert struct {
	ID     string `json:"alert_id"`
	RuleID string `json:"rule_id"`
	Rule   string `json:"rule"`
	// Author, Reference ghi công tác giả luật: giấy phép của luật SigmaHQ (DRL 1.1) đòi tin sinh từ luật mang tên tác giả
	// (ADR-0058). omitempty để thân webhook của luật không khai không đổi một byte.
	Author    string    `json:"rule_author,omitempty"`
	Reference string    `json:"rule_reference,omitempty"`
	Severity  int       `json:"severity"`
	Fields    []string  `json:"fields"`
	Values    []string  `json:"values"`
	Events    int64     `json:"events"` // lúc cảnh báo được tạo; về sau có thể tăng
	First     time.Time `json:"first_at"`
	Last      time.Time `json:"last_at"`
	Sources   []string  `json:"sources"`
	// CountIncomplete: lúc xếp tin, cảnh báo đã mang dấu "số sự kiện có thể thiếu" (ADR-0055). Dấu tới sau lúc đó thì tin
	// đã xếp không đổi. omitempty để thân webhook của cảnh báo thường không đổi một byte.
	CountIncomplete bool `json:"count_incomplete,omitempty"`
	// RunKind là "backmatch" ở cảnh báo phát hiện muộn (ADR-0062) và rỗng ở cảnh báo thường, nên vắng nghĩa là "live".
	// omitempty cùng lẽ như trên: thân webhook của cảnh báo thường không đổi một byte.
	RunKind string `json:"run_kind,omitempty"`
	// Added khác rỗng là tin "quay về mới": cảnh báo đã có người nhận vừa thêm các nguồn này (ADR-0047), và
	// AcknowledgedBy là người đã nhận nó.
	Added          []string `json:"added_sources,omitempty"`
	AcknowledgedBy string   `json:"acknowledged_by,omitempty"`
}

// Backmatch là giá trị của Alert.RunKind ở cảnh báo phát hiện muộn, cùng chữ với cột run_kind của siem.alerts.
const Backmatch = "backmatch"

// Hai loại tin, cùng chữ với cột kind của siem.outbox.
const (
	kindIssue = "issue"
	kindAlert = "alert"
)

// note là một chuyện cần nói, trước khi biết nói với kênh nào.
type note struct {
	Ref      string `json:"ref"` // với kind thì thành khoá: một kênh không bao giờ nhận hai tin cùng khoá
	Urgent   bool   `json:"urgent"`
	Severity *int   `json:"severity,omitempty"` // chỉ cảnh báo mới có
	Payload  any    `json:"payload"`
}

// Kênh c, hay kênh đỏ red, có tự chọn nhận tin n không: sự cố theo urgent_only, cảnh báo theo min_severity.
const (
	channelWants = `CASE WHEN n.severity IS NULL THEN n.urgent OR NOT c.urgent_only ELSE n.severity >= c.min_severity END`
	redWants     = `CASE WHEN n.severity IS NULL THEN n.urgent OR NOT red.urgent_only ELSE n.severity >= red.min_severity END`

	// tellAll ghi một dòng cho mỗi kênh phải nhận mỗi tin. Có kênh đang đỏ (hỏng từ $3 lần liền) mà đáng lẽ nhận tin này thì mọi kênh khác nhận thay, dù tin thấp hơn mức chúng chọn; trừ khi kênh đỏ đã gửi xong tin đó từ trước lúc hỏng: người gọi được
	// phép kể lại một chuyện cũ, và chuyện cũ không được bay sang điện thoại chỉ vì hôm nay hộp thư hỏng.
	tellAll = `INSERT INTO siem.outbox (channel_id, kind, ref_id, payload)
SELECT c.id, $1, n.ref, n.payload
FROM jsonb_to_recordset($2::text::jsonb) AS n(ref text, urgent boolean, severity integer, payload jsonb) CROSS JOIN siem.notify_channels AS c
WHERE c.enabled AND (` + channelWants + ` OR EXISTS (
    SELECT FROM siem.notify_channels AS red WHERE red.enabled AND red.failures >= $3 AND ` + redWants + `
        AND NOT EXISTS (SELECT FROM siem.outbox AS o WHERE o.channel_id = red.id AND o.kind = $1 AND o.ref_id = n.ref AND (o.sent_at IS NOT NULL OR o.dropped_at IS NOT NULL))))
ON CONFLICT DO NOTHING`
)

// TellIssues đưa tin về các sự cố vào hộp thư chờ của mọi kênh phải nhận, trong giao dịch tx của người gọi: sự cố và tin của nó cùng có hoặc cùng không. Gọi lại với cùng sự cố và cùng lý do thì không thêm gì, nên người gọi suy ra tin từ trạng thái
// hiện tại ở mỗi lượt được, thay vì phải nhớ lượt nào vừa đổi.
func TellIssues(ctx context.Context, tx pgx.Tx, issues []Issue) error {
	notes := make([]note, len(issues))
	for i, s := range issues {
		notes[i] = note{Ref: s.ID.String() + ":" + s.Why, Urgent: s.Urgent, Payload: s}
	}
	return tell(ctx, tx, kindIssue, notes)
}

// TellAlerts như TellIssues, cho cảnh báo của luật. Mỗi cảnh báo có một tin lúc tạo, và thêm nhiều nhất một tin cho mỗi
// nguồn làm nó quay về "mới": khoá của tin sau mang tên các nguồn đó, nên báo lại cùng chuyện thì không thêm gì.
func TellAlerts(ctx context.Context, tx pgx.Tx, alerts []Alert) error {
	notes := make([]note, len(alerts))
	for i, a := range alerts {
		ref := a.ID
		if len(a.Added) > 0 {
			ref += ":src:" + strings.Join(a.Added, ",")
		}
		notes[i] = note{Ref: ref, Severity: &a.Severity, Payload: a}
	}
	return tell(ctx, tx, kindAlert, notes)
}

// tell là thân chung. Chữ trong payload phải lấy từ một cột text của PostgreSQL: ở đó đã không thể có byte NUL, thứ mà jsonb từ chối.
func tell(ctx context.Context, tx pgx.Tx, kind string, notes []note) error {
	if len(notes) == 0 {
		return nil
	}
	list, err := json.Marshal(notes)
	if err != nil {
		return fmt.Errorf("encode messages: %w", err)
	}
	if _, err := tx.Exec(ctx, tellAll, kind, string(list), redAfter); err != nil {
		return fmt.Errorf("queue messages: %w", err)
	}
	return nil
}
