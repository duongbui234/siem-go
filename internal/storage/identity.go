package storage

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// installIDs đọc mã bản cài mà kho đang giữ. Bảng install chỉ có một dòng ở kho đúng; lấy tới ba để thấy được kho bị
// hai bản cài cùng ghi mà không đọc cả một bảng bị ai đó làm phình.
const installIDs = `SELECT DISTINCT install_id FROM install ORDER BY install_id LIMIT 3`

// InstallIDs trả mọi mã bản cài kho đang giữ, cho bước kiểm "có nối đúng kho không" của api và jobs (LLD 11b mục 3.12);
// event-sink kiểm bằng đường của riêng nó, cùng với cấu hình bảng sự kiện. found = false khi máy chủ trả lời rằng
// database hay bảng install không có, tức kho trống hay sai; mọi lỗi khác (mạng, mật khẩu, quyền) trả về nguyên,
// vì chúng không nói gì về kho. Chặn tới khi có câu trả lời, ctx huỷ hay hết hạn của một câu; dùng đồng thời được.
func (e *Events) InstallIDs(ctx context.Context) (ids []uuid.UUID, found bool, err error) {
	var id uuid.UUID
	err = e.each(ctx, installIDs, nil, []any{&id}, func() { ids = append(ids, id) })
	switch {
	case chquery.Missing(err):
		return nil, false, nil
	case err != nil:
		return nil, false, fmt.Errorf("read the install id of the event store: %w", err)
	}
	return ids, true, nil
}
