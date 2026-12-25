package storage

import (
	"context"
	"errors"
	"strings"

	"github.com/duongbui234/siem-go/internal/retention"
)

// errNoEvents là kho không có bảng events, tức chưa chạy `siemctl migrate up`.
var errNoEvents = errors.New("table events not found in the event store")

// Kept hỏi kho hạn giữ đang áp dụng: `siemctl retention show` in nó, việc retention-check so nó với số
// đã khai (LLD 05 mục 3.13). Rẻ dù bảng lớn: giờ nhận lớn nhất lấy từ chỉ mục min-max của phân vùng, rồi
// chỉ đọc các part chứa nó. Nhiều dòng cùng giờ nhận thì lấy hạn ngắn nhất, vì giữ thiếu là ca mất log.
// Lỗi của kho như của Scan.
func (e *Events) Kept(ctx context.Context) (retention.Kept, error) {
	out := retention.Kept{Newest: map[int]retention.Row{}}

	var engine string
	found := false
	if err := e.each(ctx, "SELECT engine_full FROM system.tables WHERE database = currentDatabase() AND name = 'events'", nil,
		[]any{&engine}, func() { found = true }); err != nil {
		return retention.Kept{}, err
	}
	if !found {
		return retention.Kept{}, errNoEvents
	}
	out.TTL = tableTTL(engine)

	var class uint8
	var row retention.Row
	err := e.each(ctx, `SELECT storage_class, received_at, min(expires_at) FROM events
		WHERE (storage_class, received_at) IN (SELECT storage_class, max(received_at) FROM events GROUP BY storage_class)
		GROUP BY storage_class, received_at`,
		nil, []any{&class, &row.ReceivedAt, &row.ExpiresAt}, func() { out.Newest[int(class)] = row })
	if err != nil {
		return retention.Kept{}, err
	}
	return out, nil
}

// tableTTL cắt biểu thức TTL ra khỏi engine_full, chuỗi mà ClickHouse in lại từ DDL của bảng theo thứ
// tự cố định "… ORDER BY … TTL … SETTINGS …". Không có TTL thì trả rỗng.
func tableTTL(engine string) string {
	_, rest, _ := strings.Cut(engine, " TTL ")
	ttl, _, _ := strings.Cut(rest, " SETTINGS ")
	return ttl
}
