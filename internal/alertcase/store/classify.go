package store

import (
	"context"
	"errors"
	"io"
	"net"

	"github.com/jackc/pgx/v5/pgconn"
)

// Class là nhóm lỗi quyết định thử lại, bỏ qua hay dừng (quy-tac-code mục 3).
type Class int

const (
	// Bug là mọi lỗi không thuộc hai nhóm kia: thiếu bảng, thiếu quyền, bất biến bị vi phạm. Là
	// giá trị zero để lỗi lạ rơi vào đây, vì thử lại mãi một lỗi lập trình thì che mất lỗi đó.
	Bug Class = iota
	// Transient là kho tạm thời không dùng được; thử lại cùng dữ liệu thì có thể thành công.
	Transient
	// Data là PostgreSQL từ chối chính giá trị của bản ghi; thử lại luôn lỗi y hệt.
	Data
)

// Classify xếp lỗi của Store vào nhóm, theo kiểu lỗi chứ không theo thông điệp. Bản tạm của
// errclass.Of (ticket 07 thêm internal/platform/errclass, làm song song với gói này): khi cả hai
// đã gộp thì thay bằng errclass và xoá tệp này.
func Classify(err error) Class {
	if pg, ok := errors.AsType[*pgconn.PgError](err); ok && len(pg.Code) == 5 {
		// Máy chủ đã trả lời thì mã của nó quyết định, kể cả khi lỗi bọc trong lỗi kết nối
		// (sai mật khẩu 28P01 đến qua ConnectError nhưng thử lại vô ích).
		switch pg.Code[:2] {
		case "08", "40", "53", "57", "58":
			return Transient
		case "22", "54":
			return Data
		default:
			return Bug
		}
	}
	if _, ok := errors.AsType[net.Error](err); ok {
		return Transient
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, context.DeadlineExceeded) ||
		pgconn.SafeToRetry(err) {
		return Transient
	}
	return Bug
}
