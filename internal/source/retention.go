package source

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/retention"
)

// Hạn giữ log của từng lớp (LLD 05 mục 3.13). Đổi hạn đi cùng đường với đổi nguồn: ghi bảng và tăng số
// phiên bản trong một giao dịch, để normalizer nhận nó qua bản chụp trong 10 giây.

// Hai đầu của hạn giữ, tính bằng ngày; bảng siem.storage_classes có cùng ràng buộc. Dưới 7 ngày thì
// Kafka và đối soát không còn chỗ đứng: log có thể hết hạn trong kho trước khi được kiểm và xuất.
const (
	MinRetentionDays = 7
	MaxRetentionDays = 10000
)

// Lỗi canh gác của phần hạn giữ; người gọi hỏi bằng errors.Is.
var (
	// ErrBadRetention: số ngày nằm ngoài MinRetentionDays tới MaxRetentionDays.
	ErrBadRetention = errors.New("bad retention")
	// ErrRetentionChanged: hạn trong bảng không còn là số mà người gọi đã đọc.
	ErrRetentionChanged = errors.New("retention changed meanwhile")
)

// Retention trả hạn của mọi lớp đã khai, khoá là lớp.
func (s *Store) Retention(ctx context.Context) (map[int]retention.Declared, error) {
	rows, err := s.db.Query(ctx, "SELECT class, retention_days, changed_at FROM siem.storage_classes")
	if err != nil {
		return nil, fmt.Errorf("read retention: %w", err)
	}
	out := map[int]retention.Declared{}
	var class int
	var d retention.Declared
	if _, err := pgx.ForEachRow(rows, []any{&class, &d.Days, &d.ChangedAt}, func() error {
		out[class] = d
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read retention: %w", err)
	}
	return out, nil
}

// SetRetention đổi hạn của lớp class từ from sang days ngày, và tăng số phiên bản nguồn trong cùng giao
// dịch. from là số người gọi vừa đọc bằng Retention và đã cho người vận hành xem; 0 nghĩa là lớp chưa
// khai, và khi đó lệnh này khai nó. Bảng không còn đúng như from thì trả ErrRetentionChanged và không
// ghi gì: người vận hành đã xác nhận "từ 90 xuống 30" thì không được áp lên một con số khác.
//
// Lỗi khác: ErrUnknownClass (lớp ngoài 0 tới 7), ErrBadRetention, ErrCommitUnknown.
func (s *Store) SetRetention(ctx context.Context, class, from, days int) error {
	if err := CheckRetention(class, days); err != nil {
		return err
	}
	err := s.write(ctx, func(tx pgx.Tx) error {
		sql, args := "UPDATE siem.storage_classes SET retention_days = $2, changed_at = now() WHERE class = $1 AND retention_days = $3", []any{class, days, from}
		if from == 0 {
			sql, args = "INSERT INTO siem.storage_classes (class, retention_days) VALUES ($1, $2) ON CONFLICT DO NOTHING", []any{class, days}
		}
		tag, err := tx.Exec(ctx, sql, args...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrRetentionChanged
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("set retention of class %d: %w", class, err)
	}
	return nil
}

// CheckRetention từ chối lớp và số ngày mà bảng không nhận, không cần nối tới kho: ErrUnknownClass hay
// ErrBadRetention. siemctl gọi nó trước khi hỏi người vận hành, để không bắt gõ lại một số sẽ bị từ chối.
func CheckRetention(class, days int) error {
	if class < 0 || class > 7 {
		return fmt.Errorf("%w: %d, want 0 to 7", ErrUnknownClass, class)
	}
	if days < MinRetentionDays || days > MaxRetentionDays {
		return fmt.Errorf("%w: %d days, want %d to %d", ErrBadRetention, days, MinRetentionDays, MaxRetentionDays)
	}
	return nil
}
