package search

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/query"
)

// Đọc một sự kiện (LLD 08 mục 3.10) không phải là một câu tìm chạy nền: nó nhỏ, có ngay và không lưu gì. Nó nằm ở gói
// này vì quyền đọc sự kiện phải được tính ở đúng một chỗ: cùng scopeOf với câu tìm, kể cả quy tắc về nguồn kiểm toán.

// ErrNoEvent là không có sự kiện mang mã và giờ đó trong những nguồn người hỏi được đọc. Không có và ngoài phạm vi trả
// như nhau, để không ai dò được sự kiện của nguồn mình không được xem.
var ErrNoEvent = errors.New("no such event")

// Lookup đọc một sự kiện theo giờ và mã trong các nguồn được đọc; found = false khi không có. *storage.Events cài nó.
type Lookup interface {
	Event(ctx context.Context, at time.Time, id string, sources query.Sources) (record query.Record, found bool, err error)
}

// Event trả sự kiện mã id, giờ at, nếu by được đọc nguồn của nó. Lỗi là ErrNoEvent hay lỗi của kho. Người gọi đã kiểm
// quyền events.search (route làm), và đưa ctx có hạn.
//
// Nguồn được lọc trong câu gửi kho rồi kiểm lại ở đây, như mọi dòng câu tìm đọc (INV-08): một lỗi ở bộ dịch không được
// thành lộ dữ liệu.
func (s *Service) Event(ctx context.Context, by auth.Principal, at time.Time, id string) (query.Record, error) {
	sources, _, _ := scopeOf(by)
	rec, found, err := s.cfg.Lookup.Event(ctx, at, id, sources)
	if err != nil {
		return query.Record{}, fmt.Errorf("read the event: %w", err)
	}
	if !found || !sources.Allows(rec.Row.Values[query.FieldSourceID], rec.Row.Origin) {
		return query.Record{}, ErrNoEvent
	}
	return rec, nil
}
