package storage

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// arrivedSQL tìm trong năm phút gần nhất: chỉ sự kiện thử vừa gửi được hỏi, nên idx_ingest_time loại phần cũ của kho trước khi đọc.
const arrivedSQL = `SELECT lower(hex(event_id)), min(ingest_time) FROM events
WHERE ingest_time > now64(3) - INTERVAL 5 MINUTE
  AND event_id IN (SELECT toFixedString(unhex(arrayJoin(splitByChar(',', {ids:String}))), 16))
GROUP BY event_id`

// Arrived tìm các sự kiện vừa gửi theo mã, và trả giờ kho nhận từng cái. Sự kiện chưa có thì vắng trong kết quả. Dùng cho sự kiện thử (LLD 06 mục 3.3).
func (e *Events) Arrived(ctx context.Context, events []ids.EventID) (map[ids.EventID]time.Time, error) {
	out := map[ids.EventID]time.Time{}
	if len(events) == 0 {
		return out, nil
	}
	want := make([]string, len(events))
	for i, id := range events {
		want[i] = id.String()
	}
	params := new(chquery.Params)
	params.String("ids", strings.Join(want, ","))
	var (
		id string
		at time.Time
	)
	if err := e.each(ctx, arrivedSQL, params, []any{&id, &at}, func() {
		var key ids.EventID
		if n, err := hex.Decode(key[:], []byte(id)); err == nil && n == len(key) {
			out[key] = at
		}
	}); err != nil {
		return nil, fmt.Errorf("look for recent events: %w", err)
	}
	return out, nil
}
