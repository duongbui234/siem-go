package storage

import (
	"context"
	"fmt"

	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// auditCopies đọc thẳng, không ORDER BY và không bỏ trùng: người đọc cần thấy cả hai bản khi có người ghi thêm một bản
// khác nội dung dưới cùng mã.
//
// class_uid không lọc bớt gì (normalize.BuildAudit chỉ ra hai lớp này); nó ở đây vì khoá sắp xếp là (giờ, class_uid,
// source_id, …), nên thiếu nó thì kho phải đọc cột source_id của cả 90 ngày. max_result_rows của hồ sơ tài khoản là
// 200.000, ít hơn số dòng một bản cài lớn để lại.
const auditCopies = `SELECT raw_data FROM events WHERE class_uid IN (3002, 6003) AND source_id = {source:String} SETTINGS max_result_rows = 0`

// AuditCopies đưa cho visit nội dung gốc của từng dòng mà nhật ký kiểm toán đã chép vào kho, theo thứ tự bất kỳ, kể cả
// dòng trùng. visit không được giữ raw sau khi trả về. Đọc dở mà hỏng thì trả lỗi, và những gì visit đã nhận là thiếu.
func (e *Events) AuditCopies(ctx context.Context, visit func(raw []byte)) error {
	params := new(chquery.Params)
	params.String("source", contract.AuditSource)
	var raw []byte
	if err := e.each(ctx, auditCopies, params, []any{&raw}, func() { visit(raw) }); err != nil {
		return fmt.Errorf("read the copy of the audit log: %w", err)
	}
	return nil
}
