package pgdb

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrCommitUnknown là lỗi mất liên lạc với PostgreSQL đúng lúc COMMIT, nên giao dịch có thể đã được ghi hoặc
// chưa. Người gọi phải nói điều đó ra thay vì báo hỏng như mọi lỗi khác: lệnh đã in ra một token, hay đã đóng
// một cảnh báo, mà không biết chắc thì người dùng phải đi xem lại.
var ErrCommitUnknown = errors.New("commit outcome unknown")

// Beginner mở được giao dịch: *pgxpool.Pool, *pgx.Conn, hay chính một pgx.Tx (khi đó là savepoint).
type Beginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Transact chạy fn trong một giao dịch trên db: fn trả lỗi thì huỷ, trả nil thì COMMIT. Đây là chỗ duy nhất
// phân biệt "chưa ghi gì" với "không biết" sau một COMMIT hỏng, và bọc trường hợp sau bằng ErrCommitUnknown.
// Viết tay thay cho pgx.BeginFunc vì BeginFunc trộn lỗi của fn với lỗi của COMMIT.
//
// db là một pgx.Tx thì Begin mở savepoint và COMMIT chỉ thả savepoint: chưa gì bền cả cho tới COMMIT của
// giao dịch ngoài, nên lỗi ở đây không bao giờ là "không biết". Nhờ vậy một gói tự mở giao dịch (như
// source.Store) chạy được bên trong giao dịch của người gọi, cùng dòng kiểm toán.
//
// Chặn tới khi xong hay ctx huỷ. Dùng đồng thời được khi db dùng đồng thời được (pool thì được).
func Transact(ctx context.Context, db Beginner, fn func(pgx.Tx) error) error {
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	// Sau COMMIT thì Rollback không làm gì. Lỗi của nó không thêm được gì cho lỗi đang trả.
	defer func() { _ = tx.Rollback(ctx) }()

	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		if _, nested := db.(pgx.Tx); nested || rolledBack(err) {
			return err
		}
		return fmt.Errorf("%w: %w", ErrCommitUnknown, err)
	}
	return nil
}

// rolledBack báo lỗi của COMMIT có chắc nghĩa là chưa ghi gì không. Chắc khi PostgreSQL trả lời bằng lỗi
// thường (mức ERROR), khi nó đổi COMMIT thành ROLLBACK, hay khi câu lệnh chưa rời máy này. Mọi trường hợp
// khác (đứt kết nối, hết hạn, lỗi FATAL) coi là không biết: nói "không biết" về một lần ghi đã hỏng vô hại
// hơn là nói "hỏng" về một lần đã ghi.
func rolledBack(err error) bool {
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
		return pgErr.SeverityUnlocalized == "ERROR"
	}
	return errors.Is(err, pgx.ErrTxCommitRollback) || pgconn.SafeToRetry(err)
}
