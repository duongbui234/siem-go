package alert

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Tệp này là dấu "đếm thiếu" của cảnh báo (ADR-0055, LLD 12 mục 3.7): luật tức thời chạm trần tín hiệu thì một phần sự
// kiện khớp không tới đây, và cảnh báo lẽ ra đã đếm chúng phải nói ra (INV-06, INV-10). matcher không giữ thực thể của
// phần đã bỏ, nên mọi cảnh báo của luật mà quãng phủ giao với quãng giờ sự kiện của phần bỏ đều mang dấu: đánh dấu thừa
// thì chấp nhận được, sót dấu thì không.
//
// Quãng phủ của một cảnh báo là những giờ sự kiện mà lần khớp ở đó có thể đã gộp vào nó, tức theo đúng Decide: cửa sổ W
// cùng thực thể gộp vào khi W bắt đầu trước quiet_until và W kết thúc cộng thời gian nguội vượt window_start. Cửa sổ canh
// theo epoch, nên đó là cửa sổ của cảnh báo nới thêm thời gian nguội, làm tròn lên số nguyên cửa sổ, về cả hai phía:
// [window_start - e, window_end + e). Phía sớm cần vì log tới muộn mở ra cửa sổ sớm hơn cảnh báo đã có, hay vì chính
// cửa sổ đầu tiên bị trần cắt mất và cảnh báo được dựng ở cửa sổ sau. Chỉ so cửa sổ tạo cảnh báo thì sót mọi cửa sổ đã
// gộp. first_event_time và last_event_time nới thêm cho cảnh báo đã nhận sự kiện ngoài quãng tính được (luật bị sửa cửa
// sổ hay thời gian nguội). Dấu chỉ bật, không có câu nào tắt nó.
//
// Cảnh báo phát hiện muộn (run_kind = 'backmatch') không bao giờ mang dấu này: dò lùi đọc thẳng kho sự kiện, không qua
// matcher, nên trần tín hiệu của matcher không bỏ mất gì của nó. Quãng phủ của nó dài hàng chục ngày, không loại ra thì
// một lần chạm trần hôm nào đó trong quãng ấy cũng đánh dấu nó.
const (
	// extension là e ở trên. quiet_until trống là dòng tạo trước khi có cột đó, coi như không nguội. window_end >
	// window_start là ràng buộc của bảng, nên phép chia không chia cho 0.
	extension = `((a.window_end - a.window_start) * ceil(extract(epoch FROM coalesce(a.quiet_until, a.window_end) - a.window_end)
    / extract(epoch FROM a.window_end - a.window_start)))`
	// reach là quãng phủ, nửa mở [đầu, cuối). Cộng một micro giây, độ mịn của timestamptz, để sự kiện cuối nằm trong quãng.
	reach = `tstzrange(least(a.window_start - ` + extension + `, a.first_event_time),
    greatest(a.window_end + ` + extension + `, a.last_event_time + interval '1 microsecond'))`

	// Quãng bị bỏ [$2, $3] kín hai đầu. Câu xét mọi cảnh báo chưa mang dấu của luật, đo được khoảng 3 micro giây mỗi dòng.
	markRange = `UPDATE siem.alerts AS a SET count_incomplete = true, updated_at = now()
WHERE a.rule_id = $1 AND a.run_kind = 'live' AND NOT a.count_incomplete AND tstzrange($2::timestamptz, $3::timestamptz, '[]') && ` + reach + `
RETURNING a.alert_id`

	// Mọi quãng bị bỏ của một luật gộp thành một multirange một lần cho cả câu, rồi mỗi cảnh báo so một lần. So từng
	// cảnh báo với từng dòng rule_gaps (EXISTS) đo được 6 đến 13 giây cho 500 cảnh báo và 10.000 khoảng hở, lâu hơn hạn
	// của một giao dịch ở đây; cách này mất dưới 100 ms, và chỉ mục (rule_id, event_to) không giúp câu EXISTS.
	markFromGaps = `WITH gaps AS MATERIALIZED (
    SELECT g.rule_id, range_agg(tstzrange(g.event_from, g.event_to, '[]')) AS dropped FROM siem.rule_gaps AS g
    WHERE g.event_from IS NOT NULL AND g.rule_id IN (SELECT rule_id FROM siem.alerts WHERE alert_id = ANY ($1))
    GROUP BY g.rule_id)
UPDATE siem.alerts AS a SET count_incomplete = true, updated_at = now() FROM gaps
WHERE a.alert_id = ANY ($1) AND a.run_kind = 'live' AND a.rule_id = gaps.rule_id AND NOT a.count_incomplete AND gaps.dropped && ` + reach + `
RETURNING a.alert_id`
)

// MarkIncomplete bật dấu "đếm thiếu" cho mọi cảnh báo của luật ruleID có quãng phủ giao với [from, to], giờ sự kiện của
// những sự kiện matcher đã bỏ vì trần, và trả mã những cảnh báo vừa bật. Đây là phía "bản tin tới sau cảnh báo"; phía
// kia là MarkFromGaps. Người gọi phải giữ khoá dòng rule_state của luật trong cùng giao dịch đã cất khoảng hở, nếu không
// thì một lần ghi cảnh báo chạy song song không thấy khoảng hở mà câu này cũng không thấy cảnh báo, và dấu bị sót.
func (s *Store) MarkIncomplete(ctx context.Context, ruleID string, from, to time.Time) ([]string, error) {
	return s.mark(ctx, markRange, ruleID, from, to)
}

// MarkFromGaps bật dấu cho những cảnh báo trong list mà một khoảng hở "bị cắt" đã cất của luật của nó có quãng giờ sự
// kiện giao với quãng phủ, và trả mã những cảnh báo vừa bật. Người gọi đưa mọi cảnh báo vừa mở hay vừa gộp, ngay trong
// giao dịch ghi chúng và trước khi đọc lại để báo tin, để tin cũng mang dấu. Cùng điều kiện khoá như MarkIncomplete. list
// rỗng thì không đổi gì.
func (s *Store) MarkFromGaps(ctx context.Context, list []string) ([]string, error) {
	if len(list) == 0 {
		return nil, nil
	}
	return s.mark(ctx, markFromGaps, list)
}

// mark chạy một trong hai câu đánh dấu và gom mã trả về.
func (s *Store) mark(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := s.db.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("mark alerts with an incomplete count: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("mark alerts with an incomplete count: %w", err)
	}
	return ids, nil
}
