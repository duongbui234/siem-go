package search

import (
	"context"
	"errors"
	"time"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/query"
)

// Reader là đường đọc kho sự kiện thay cho một người: câu đã biên dịch, tập nguồn theo quyền của người đó, trần của câu
// tìm. Ô tìm kiếm (Service) và trang dashboard cùng đi qua nó, nên quyền, trần và cờ "chưa đủ" của hai bên không thể
// lệch nhau (LLD 11b mục 2.4). Không giữ trạng thái; nhiều goroutine dùng chung được.
type Reader struct {
	Store  query.Store // kho sự kiện, tài khoản siem_search
	Limits Limits      // dùng Timeout và Query
}

// ReadError là một lần Read hỏng. Code và Detail là mã và câu nói cho người xem, không mang dữ liệu nào của kho; Err là
// lỗi gốc, cho log và errors.Is.
type ReadError struct {
	Code, Detail string
	Err          error
}

// Error ghép mã với lỗi gốc, cho log.
func (e *ReadError) Error() string { return "read events: " + e.Code + ": " + e.Err.Error() }

// Unwrap trả lỗi gốc, để errors.Is nhận ra context đã huỷ hay kho bận.
func (e *ReadError) Unwrap() error { return e.Err }

// errNoAccess là Read gọi cho người không được tìm sự kiện. Đường web đã kiểm quyền này; kiểm lại ở đây vì đây là chỗ
// cuối cùng trước kho.
var errNoAccess = errors.New("search: the caller may not search events")

// ScopeKey là dấu của những gì p đọc được: hai người cùng dấu thì cùng một câu, cùng khoảng, cho cùng kết quả. Dùng làm
// một phần khoá khi dùng chung kết quả. Dựng từ đúng tập nguồn mà Read đưa cho kho.
func ScopeKey(p auth.Principal) string {
	sources, _, _ := scopeOf(p)
	return sources.Key()
}

// Read chạy plan trên khoảng r ngay, không qua hàng chờ và không ghi gì: người gọi lo kiểm toán. Chặn tới khi xong,
// nhiều nhất Limits.Timeout. plan phải đã qua At nếu câu dùng giờ hay múi giờ. Lỗi luôn là *ReadError.
func (r Reader) Read(ctx context.Context, by auth.Principal, plan *query.Plan, tr query.TimeRange) (query.Table, error) {
	if !by.Allows(auth.EventsSearch) {
		return query.Table{}, &ReadError{Code: CodeAccessLost, Detail: "You may no longer search events", Err: errNoAccess}
	}
	sources, _, _ := scopeOf(by)
	qctx, cancel := context.WithTimeout(ctx, r.Limits.Timeout)
	defer cancel()
	table, err := r.run(qctx, plan, tr, sources)
	if err != nil {
		code, detail := classify(qctx, err)
		return query.Table{}, &ReadError{Code: code, Detail: detail, Err: err}
	}
	return table, nil
}

// run chạy câu, gửi lại sau busyWait khi kho đang chạy quá số câu của tài khoản, tới khi ctx hết hạn.
func (r Reader) run(ctx context.Context, plan *query.Plan, tr query.TimeRange, sources query.Sources) (query.Table, error) {
	for {
		t, err := query.Run(ctx, r.Store, plan, tr, sources, r.Limits.Query)
		if !errors.Is(err, query.ErrBusy) {
			return t, err
		}
		timer := time.NewTimer(busyWait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return query.Table{}, err
		case <-timer.C:
		}
	}
}
