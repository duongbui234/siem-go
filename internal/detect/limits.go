package detect

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// Tệp này giữ ba trần số luật (LLD 12 mục 6) và dùng chung cho mọi đường ghi: thư mục luật, gieo, tạo, sửa, đổi chế độ
// và rule sync. Một lần ghi chỉ bị từ chối khi nó làm TĂNG một số đang vượt trần: bảng lỡ lố (hai người ghi cùng lúc)
// thì vẫn sửa, tạm dừng hay gỡ bớt được.

// maxRealtimeRows là số luật tức thời nhiều nhất kể cả nháp và tạm dừng. MaxRuleRows tính theo nó.
const maxRealtimeRows = 2 * MaxRealtimeRules

// ErrTooManyRules là một trần số luật bị chạm; lỗi cụ thể bọc nó và nói trần nào.
var ErrTooManyRules = errors.New("too many rules")

// ruleCounts là số luật chưa gỡ theo từng trần: theo lịch, tức thời đang bật, và mọi luật tức thời.
type ruleCounts struct{ scheduled, live, realtime int }

// add cộng n luật (âm là bớt) thuộc loại realtime và chế độ mode.
func (c *ruleCounts) add(realtime bool, mode Mode, n int) {
	if !realtime {
		c.scheduled += n
		return
	}
	c.realtime += n
	if mode.Runs() {
		c.live += n
	}
}

// exceeds trả lỗi khi c vượt một trần mà before chưa lớn bằng, tức lần ghi từ before sang c làm vượt thêm.
func (c ruleCounts) exceeds(before ruleCounts) error {
	for _, l := range []struct {
		what               string
		now, before, limit int
	}{
		{"scheduled rules", c.scheduled, before.scheduled, maxRules},
		{"enabled realtime rules", c.live, before.live, MaxRealtimeRules},
		{"realtime rules, drafts and paused ones included", c.realtime, before.realtime, maxRealtimeRows},
	} {
		if l.now > l.limit && l.now > l.before {
			return fmt.Errorf("%w: that would make %d %s, the limit is %d", ErrTooManyRules, l.now, l.what, l.limit)
		}
	}
	return nil
}

// countByKind đếm luật chưa gỡ trong giao dịch tx. Gọi trước và sau một lần ghi rồi so bằng exceeds. Hai giao dịch ghi
// đúng lúc bảng gần đầy có thể cùng lọt và lố một: trần này canh bộ nhớ và CPU, không phải một lời hứa với người dùng.
func countByKind(ctx context.Context, tx pgx.Tx) (ruleCounts, error) {
	var c ruleCounts
	err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE NOT realtime), count(*) FILTER (WHERE realtime AND mode IN ('record', 'alert')),
    count(*) FILTER (WHERE realtime) FROM siem.rules WHERE removed_at IS NULL`).Scan(&c.scheduled, &c.live, &c.realtime)
	if err != nil {
		return ruleCounts{}, fmt.Errorf("count rules: %w", err)
	}
	return c, nil
}
