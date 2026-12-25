package lease

import (
	"context"
	"fmt"
	"time"
)

// Tệp này là mọi câu SQL lên bảng siem.run_spans (LLD 06 mục 3.2): siem-go đã chạy vào những lúc nào. Mọi điều kiện kiểu "quá lâu chưa…" xét bằng thời gian chạy, không bằng giờ tường: laptop tắt
// qua đêm không phải là tám giờ không ai sao lưu.
//
// Trừ khoảng nghỉ ra chứ không đếm lại từ 0 mỗi lần bật: đếm lại thì một jobs cứ năm phút sập một lần sẽ không bao giờ đủ tuổi để báo điều gì.

const (
	// tick nối dài khoảng gần nhất nếu nhịp cuối của nó còn trong 2 phút, không thì mở khoảng mới. greatest: đồng hồ bị chỉnh lùi thì nhịp cuối đứng yên thay vì lùi theo.
	tick = `WITH extended AS (
    UPDATE siem.run_spans SET last_tick_at = greatest(last_tick_at, now())
    WHERE started_at = (SELECT max(started_at) FROM siem.run_spans) AND last_tick_at > now() - interval '2 minutes'
    RETURNING 1
)
INSERT INTO siem.run_spans (started_at, last_tick_at) SELECT now(), now() WHERE NOT EXISTS (SELECT FROM extended)
ON CONFLICT (started_at) DO NOTHING`

	// uptime cộng phần giao của mỗi khoảng với quãng đang xét.
	uptime = `SELECT coalesce(sum(upper(o) - lower(o)), interval '0')
FROM (SELECT tstzrange(started_at, last_tick_at) * tstzrange(now() - $1::interval, now()) AS o
      FROM siem.run_spans WHERE last_tick_at > now() - $1::interval) AS s
WHERE NOT isempty(o)`
)

// Tick ghi rằng siem-go đang chạy. Việc issues gọi nó ở mỗi nhịp, 30 giây một lần; lỡ bốn nhịp thì thành một khoảng nghỉ.
func Tick(ctx context.Context, db DB) error {
	if _, err := db.Exec(ctx, tick); err != nil {
		return fmt.Errorf("record that siem-go is running: %w", err)
	}
	return nil
}

// Uptime trả siem-go đã chạy bao lâu trong quãng within vừa qua, theo đồng hồ của PostgreSQL. Vừa bật máy mà chưa có nhịp nào thì phần từ lúc bật chưa được tính: con số chỉ có thể thiếu, và khi đó báo muộn một nhịp.
func Uptime(ctx context.Context, db DB, within time.Duration) (up time.Duration, err error) {
	if err := db.QueryRow(ctx, uptime, within).Scan(&up); err != nil {
		return 0, fmt.Errorf("read how long siem-go has been running: %w", err)
	}
	return up, nil
}
