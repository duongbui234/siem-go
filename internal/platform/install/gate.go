package install

import (
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"
)

// ErrMalformed là bản ghi không mang mã bản cài 16 byte: dữ liệu hỏng, bên đọc đưa vào topic lỗi
// và đi tiếp.
var ErrMalformed = errors.New("record has no valid install_id")

// MismatchError là bản ghi của một bản cài khác. Đây là cấu hình sai, không phải dữ liệu hỏng, nên
// bên đọc dừng và không commit (ADR-0036 mục 8). Kiểu này không tự khai nhóm, nên errclass xếp nó
// là Bug như mọi lỗi không nhận ra.
type MismatchError struct{ Got, Want uuid.UUID }

// Error nêu cả hai mã, để người vận hành biết bên ghi hay bên đọc cấu hình sai.
func (e *MismatchError) Error() string {
	return fmt.Sprintf("record carries install_id %s, this installation is %s", e.Got, e.Want)
}

// Counter là bộ đếm bản ghi được cho qua; prometheus.Counter thoả nó.
type Counter interface{ Inc() }

// Gate kiểm mã bản cài của từng bản ghi đọc từ Kafka. Bên đọc nào cũng dùng nó: normalizer,
// event-sink, alert-case. Không đổi sau khi tạo, nên dùng chung giữa nhiều goroutine được.
type Gate struct {
	id       uuid.UUID
	accept   []uuid.UUID
	accepted Counter
}

// NewGate tạo cửa kiểm của bản cài id. accept là install.accept_ids: mã lạ mà người vận hành cho
// qua, mỗi bản ghi như vậy cộng vào accepted (nil thì không đếm).
func NewGate(id uuid.UUID, accept []uuid.UUID, accepted Counter) *Gate {
	return &Gate{id: id, accept: slices.Clone(accept), accepted: accepted}
}

// ID trả mã bản cài 16 byte để ghi vào bản ghi mà bên đọc tự tạo, ví dụ thư ở topic lỗi.
func (g *Gate) ID() []byte { return slices.Clone(g.id[:]) }

// Check so mã của một bản ghi với mã của bản cài: nil khi trùng hoặc nằm trong accept_ids,
// ErrMalformed khi mã không đủ 16 byte, *MismatchError khi là mã lạ. Bên đọc kiểm cả lô trước khi
// ghi bản ghi nào: ghi nửa lô rồi mới dừng thì mỗi lần khởi động lại thêm một loạt dòng trùng.
func (g *Gate) Check(id []byte) error {
	got, err := uuid.FromBytes(id)
	if err != nil {
		return ErrMalformed
	}
	switch {
	case got == g.id:
		return nil
	case slices.Contains(g.accept, got):
		if g.accepted != nil {
			g.accepted.Inc()
		}
		return nil
	default:
		return &MismatchError{Got: got, Want: g.id}
	}
}
