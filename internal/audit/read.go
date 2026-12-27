package audit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/jackc/pgx/v5"
)

// Querier là phần của pgx mà việc đọc cần; kết nối, pool và giao dịch đều thoả.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

const selectRows = `SELECT seq, at, actor, action, object, result, client_ip, request_id, detail, prev_hash, hash
FROM siem.audit_log`

// List trả last dòng mới nhất, xếp theo số thứ tự tăng dần. Cho `siemctl audit list`.
func List(ctx context.Context, db Querier, last int) ([]Row, error) {
	rows, err := db.Query(ctx, selectRows+" ORDER BY seq DESC LIMIT $1", last)
	if err != nil {
		return nil, fmt.Errorf("read the audit log: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Row, error) {
		row, _, _, err := scanRow(r)
		return row, err
	})
	if err != nil {
		return nil, fmt.Errorf("read the audit log: %w", err)
	}
	slices.Reverse(out)
	return out, nil
}

// Reader hỏi bảng kiểm toán những câu mà một trang cần. Dùng đồng thời được khi db dùng đồng thời được.
type Reader struct{ db Querier }

// NewReader trả Reader đọc qua db.
func NewReader(db Querier) Reader { return Reader{db: db} }

// actorOf lấy dòng mới nhất khớp. Bảng không có chỉ mục theo object, nên PostgreSQL đọc cả bảng: đo ngày 28/12/2026
// trên 500.000 dòng là 93 ms. Chấp nhận được cho câu chỉ chạy khi có người mở một cảnh báo đã đóng.
const actorOf = `SELECT actor FROM siem.audit_log
WHERE object = $1 AND action = $2 AND result = 'ok'
ORDER BY seq DESC LIMIT 1`

// ActorOf trả người của dòng mới nhất ghi action thành công lên object, hay chuỗi rỗng khi không có dòng nào (thao tác
// có từ trước khi bảng này có). Trang cảnh báo dùng để nói ai đã đóng.
func (r Reader) ActorOf(ctx context.Context, action, object string) (string, error) {
	rows, err := r.db.Query(ctx, actorOf, object, action)
	if err != nil {
		return "", fmt.Errorf("read the audit log: %w", err)
	}
	actor, err := pgx.CollectOneRow(rows, pgx.RowTo[string])
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read the audit log: %w", err)
	}
	return actor, nil
}

// Report là kết quả của một lần kiểm chuỗi.
type Report struct {
	Rows   int64  // số dòng đã kiểm và đúng, tính từ đầu
	Broken int64  // số thứ tự đầu tiên bị gãy; 0 là cả chuỗi liền
	Reason string // gãy thế nào, cho người đọc
}

// Verify đọc cả bảng theo số thứ tự và tính lại từng mã băm, dừng ở chỗ gãy đầu tiên. Một câu SELECT nên
// thấy một ảnh chụp: bên khác đang ghi không làm nó báo sai. Dòng được đọc lần lượt, không gom hết vào bộ nhớ.
// Lỗi trả về là không đọc được bảng, khác với chuỗi gãy (Report.Broken).
func Verify(ctx context.Context, db Querier) (Report, error) {
	rows, err := db.Query(ctx, selectRows+" ORDER BY seq")
	if err != nil {
		return Report{}, fmt.Errorf("read the audit log: %w", err)
	}
	defer rows.Close()

	var rep Report
	prev := make([]byte, hashSize)
	for rows.Next() {
		row, stored, hash, err := scanRow(rows)
		if err != nil {
			return rep, fmt.Errorf("read the audit log after row %d: %w", rep.Rows, err)
		}
		want := rep.Rows + 1
		sum := rowHash(row, stored)
		switch {
		case row.Seq != want:
			rep.Broken, rep.Reason = want, "the row is missing"
		case !bytes.Equal(stored, prev):
			rep.Broken, rep.Reason = row.Seq, "it does not follow the row before it"
		case !bytes.Equal(sum[:], hash):
			rep.Broken, rep.Reason = row.Seq, "its content no longer matches its hash"
		}
		if rep.Broken != 0 {
			return rep, nil
		}
		rep.Rows, prev = want, hash
	}
	if err := rows.Err(); err != nil {
		return rep, fmt.Errorf("read the audit log after row %d: %w", rep.Rows, err)
	}
	return rep, nil
}

// scanRow đọc một dòng của selectRows: nội dung, mã của dòng trước như đã lưu, và mã của chính nó.
func scanRow(r pgx.CollectableRow) (row Row, prev, hash []byte, err error) {
	var ip *netip.Prefix // inet; NULL là nil
	var result string
	err = r.Scan(&row.Seq, &row.At, &row.Actor, &row.Action, &row.Object, &result, &ip, &row.RequestID, &row.Detail, &prev, &hash)
	row.Result = Result(result)
	// Append chỉ ghi địa chỉ đơn. Ai sửa nó thành một dải thì chữ khác đi, nên mã băm không còn khớp.
	switch {
	case ip == nil:
	case ip.IsSingleIP():
		row.ClientIP = ip.Addr().String()
	default:
		row.ClientIP = ip.String()
	}
	return row, prev, hash, err
}
