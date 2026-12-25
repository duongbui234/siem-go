package storage

import (
	"context"
	"errors"
	"strings"
	"time"
)

// ExpiresTTL là biểu thức TTL mà bảng events phải mang: mỗi dòng hết hạn đúng lúc ghi trong nó
// (LLD 02 mục 4.1). Khác nó thì hạn đã khai không còn là hạn thật.
const ExpiresTTL = "expires_at"

// errNoEvents là kho không có bảng events, tức chưa chạy `siemctl migrate up`.
var errNoEvents = errors.New("table events not found in the event store")

// Kept là hạn giữ mà kho đang thật sự áp dụng, đọc từ chính dữ liệu và lược đồ, không từ cấu hình.
type Kept struct {
	// TTL là biểu thức TTL của bảng, bỏ chữ DELETE mà ClickHouse tự bỏ; rỗng khi bảng không có TTL.
	TTL string
	// Newest là dòng nhận sau cùng của từng lớp; lớp chưa có dòng nào thì không có mặt.
	Newest map[int]NewestRow
}

// NewestRow là hai mốc của dòng nhận sau cùng trong một lớp.
type NewestRow struct {
	ReceivedAt time.Time
	ExpiresAt  time.Time
}

// Kept hỏi kho hạn giữ đang áp dụng: `siemctl retention show` in nó, việc retention-check so nó với số
// đã khai (LLD 05 mục 3.13). Rẻ dù bảng lớn: giờ nhận lớn nhất lấy từ chỉ mục min-max của phân vùng, rồi
// chỉ đọc các part chứa nó. Nhiều dòng cùng giờ nhận thì lấy hạn ngắn nhất, vì giữ thiếu là ca mất log.
// Lỗi của kho như của Scan.
func (e *Events) Kept(ctx context.Context) (Kept, error) {
	out := Kept{Newest: map[int]NewestRow{}}

	var engine string
	found := false
	if err := e.each(ctx, "SELECT engine_full FROM system.tables WHERE database = currentDatabase() AND name = 'events'", nil,
		[]any{&engine}, func() { found = true }); err != nil {
		return Kept{}, err
	}
	if !found {
		return Kept{}, errNoEvents
	}
	out.TTL = tableTTL(engine)

	var class uint8
	var row NewestRow
	err := e.each(ctx, `SELECT storage_class, received_at, min(expires_at) FROM events
		WHERE (storage_class, received_at) IN (SELECT storage_class, max(received_at) FROM events GROUP BY storage_class)
		GROUP BY storage_class, received_at`,
		nil, []any{&class, &row.ReceivedAt, &row.ExpiresAt}, func() { out.Newest[int(class)] = row })
	if err != nil {
		return Kept{}, err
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
