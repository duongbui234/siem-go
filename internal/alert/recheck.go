package alert

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/ids"
)

// Tệp này là phần của luật "ít hơn N" (LLD 09 mục 3.3): cảnh báo đã kêu vì một cửa sổ "quá ít", rồi log tới muộn làm nó
// hết ít. Cảnh báo giữ nguyên, chỉ ghi thêm số tính lại.

// Standing là cảnh báo đang có của một cửa sổ mà luật vừa xét lại.
type Standing struct {
	AlertID string
	// Entity là giá trị đã lưu, không phải giá trị gốc. Hai thứ chỉ khác nhau ở byte bị làm sạch; khi đó đếm lại không
	// tìm ra thực thể và cảnh báo không được ghi thêm gì.
	Entity      []ids.EntityField
	WindowStart time.Time
	WindowEnd   time.Time
	Recount     int64 // số tính lại đang ghi; 0 là chưa có
}

// Recheck là số cần ghi vào một cảnh báo sau khi xét lại: Events lớn hơn 0 là số sự kiện mà cửa sổ của nó tính lại ra khi
// không còn khớp; 0 là xoá số cũ vì nó khớp trở lại.
type Recheck struct {
	AlertID string
	Events  int64
}

// Cảnh báo có giá trị thực thể bị cắt không được trả: giá trị còn lại không tìm lại được nhóm của nó.
const standing = `
SELECT alert_id, entity_fields, entity_values, window_start, window_end, coalesce(recount, 0)
FROM siem.alerts
WHERE rule_id = $1 AND rule_query = $2 AND window_start = ANY ($3) AND NOT entity_truncated
ORDER BY window_start, alert_id`

// Standing trả cảnh báo mà luật ruleID đã tạo cho các cửa sổ bắt đầu ở starts, bằng đúng câu ruleQuery. Cảnh báo của câu
// cũ không được trả: tính nó bằng câu mới ra một con số không nói gì về lý do nó kêu. Không khoá dòng nào. starts rỗng
// thì không trả gì.
func (s *Store) Standing(ctx context.Context, ruleID, ruleQuery string, starts []time.Time) ([]Standing, error) {
	rows, err := s.db.Query(ctx, standing, ruleID, ruleQuery, starts)
	if err != nil {
		return nil, fmt.Errorf("read alerts of closed windows: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Standing, error) {
		var (
			a              Standing
			fields, values []string
		)
		err := row.Scan(&a.AlertID, &fields, &values, &a.WindowStart, &a.WindowEnd, &a.Recount)
		a.Entity = make([]ids.EntityField, min(len(fields), len(values)))
		for i := range a.Entity {
			a.Entity[i] = ids.EntityField{Name: fields[i], Value: values[i]}
		}
		return a, err
	})
	if err != nil {
		return nil, fmt.Errorf("read alerts of closed windows: %w", err)
	}
	return out, nil
}

// updated_at chỉ đổi khi số đổi: lần chạy nào cũng xét lại cửa sổ trong phần lùi 2 phút.
const setRecount = `
UPDATE siem.alerts SET recount = nullif($2::bigint, 0), updated_at = now()
WHERE alert_id = $1 AND recount IS DISTINCT FROM nullif($2::bigint, 0)
RETURNING alert_id`

// SetRecount ghi c vào cảnh báo của nó. Ghi lại cùng số, hay cảnh báo không còn, thì không đổi gì và không lỗi. Người
// gọi xếp hàng các lần ghi của một luật như với Record.
func (s *Store) SetRecount(ctx context.Context, c Recheck) error {
	var id string
	err := s.db.QueryRow(ctx, setRecount, c.AlertID, c.Events).Scan(&id)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("record recount of alert: %w", err)
	}
	return nil
}
