package notify

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Hộp thư chờ nhìn từ người vận hành: tin nào đã đi, tin nào chưa, và dọn tin cũ (TD-40).

// Sent là một tin trong hộp thư, đã đi hay chưa. Subject là tiêu đề đúng như kênh nhận, nên mang giá trị lấy từ log:
// nơi hiện nó phải thoát chữ như mọi dữ liệu của người lạ (T-04).
type Sent struct {
	ID       uuid.UUID
	Channel  string
	Kind     string // issue, alert, test
	Subject  string
	Created  time.Time
	SentAt   *time.Time // nil là chưa đi
	Dropped  *time.Time // khác nil là đã bỏ hay đã giao cho kênh khác; khi đó nó không đi nữa
	Attempts int
	// LastError là loại lỗi của lần gửi hỏng gần nhất của chính tin này; rỗng khi chưa hỏng hay đã gửi được.
	LastError string
}

const recentMessages = `SELECT o.id, c.name, c.kind, o.kind, o.payload, o.created_at, o.sent_at, o.dropped_at, o.attempts,
    coalesce(o.last_error, ''), coalesce((SELECT time_zone FROM siem.install), '')
FROM siem.outbox AS o JOIN siem.notify_channels AS c ON c.id = o.channel_id
ORDER BY o.created_at DESC, o.id LIMIT $1`

// Recent trả tối đa limit tin mới nhất của mọi kênh. Tiêu đề dựng bằng đúng hàm mà lúc gửi dùng, theo múi giờ của bản
// cài, nên người xem thấy điều người nhận thấy.
func Recent(ctx context.Context, db DB, limit int) ([]Sent, error) {
	rows, err := db.Query(ctx, recentMessages, limit)
	if err != nil {
		return nil, fmt.Errorf("read messages: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (s Sent, err error) {
		var (
			channel Kind
			payload []byte
			zone    string
		)
		if err = row.Scan(&s.ID, &s.Channel, &channel, &s.Kind, &payload, &s.Created, &s.SentAt, &s.Dropped,
			&s.Attempts, &s.LastError, &zone); err != nil {
			return s, err
		}
		s.Subject = compose(s.ID, s.Kind, payload, s.Created, clockFor(channel, zone)).Subject
		return s, nil
	})
	if err != nil {
		return nil, fmt.Errorf("read messages: %w", err)
	}
	return out, nil
}

const (
	// keepFor là tuổi mà sau đó một tin đã xong được xoá. Cảnh báo không sinh lại được tin sau chừng đó: cửa sổ cũ hơn
	// 96 giờ không được tính lại.
	keepFor = 90 * 24 * time.Hour
	// cleanupBatch là số dòng tối đa một câu DELETE xoá. Mỗi câu là một giao dịch riêng, nên hộp thư lớn không giữ
	// khoá lâu và jobs vẫn gửi được trong lúc dọn.
	cleanupBatch = 5000

	// cleanupOld xoá tối đa $2 tin đã gửi hay đã bỏ, cũ hơn $1. Hai thứ được giữ lại vì còn phải chống gửi trùng: tin
	// của sự cố CÒN MỞ (jobs suy tin từ trạng thái ở mỗi lượt, mất dòng là gửi lại), và tin mà một kênh khác còn đang
	// nợ (chuyển tin giữa các kênh dựa vào khoá duy nhất).
	cleanupOld = `DELETE FROM siem.outbox WHERE id IN (
    SELECT o.id FROM siem.outbox AS o
    WHERE o.created_at < now() - $1::interval AND (o.sent_at IS NOT NULL OR o.dropped_at IS NOT NULL)
        AND NOT EXISTS (SELECT FROM siem.health_issues AS i
            WHERE o.kind = 'issue' AND i.closed_at IS NULL AND i.id::text = split_part(o.ref_id, ':', 1))
        AND NOT EXISTS (SELECT FROM siem.outbox AS w
            WHERE w.kind = o.kind AND w.ref_id = o.ref_id AND w.sent_at IS NULL AND w.dropped_at IS NULL)
    LIMIT $2)`
)

// Cleanup xoá mọi tin đã xong quá keepFor, từng lô cleanupBatch, và trả số dòng đã xoá, kể cả khi dừng giữa chừng vì
// lỗi. Cần tài khoản quản trị: jobs cố ý không xoá được dòng nào, để ai chiếm được nó không xoá được dấu vết. siemctl
// migrate up gọi hàm này. db không được đang ở trong một giao dịch, không thì các lô gộp thành một.
func Cleanup(ctx context.Context, db DB) (deleted int64, err error) {
	for {
		tag, err := db.Exec(ctx, cleanupOld, keepFor, cleanupBatch)
		if err != nil {
			return deleted, fmt.Errorf("delete old messages: %w", err)
		}
		deleted += tag.RowsAffected()
		if tag.RowsAffected() < cleanupBatch {
			return deleted, nil
		}
	}
}
