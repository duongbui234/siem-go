package audit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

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

// Filter chọn dòng cho trang kiểm toán; trường để trống thì không lọc theo nó.
type Filter struct {
	Actor, Action string
	From, To      time.Time // [From, To)
	Before        int64     // chỉ dòng có số nhỏ hơn, để đi tiếp về dòng cũ; 0 là từ dòng mới nhất
	Limit         int
}

// searchRows lọc theo Filter. Bảng chỉ có khoá chính theo seq, nên lọc theo người, việc hay giờ là đi ngược bảng tới
// khi đủ dòng; chấp nhận được cho trang chỉ quản trị mở.
const searchRows = selectRows + `
WHERE ($1 = '' OR actor = $1) AND ($2 = '' OR action = $2)
    AND ($3::timestamptz IS NULL OR at >= $3) AND ($4::timestamptz IS NULL OR at < $4)
    AND ($5::bigint = 0 OR seq < $5)
ORDER BY seq DESC LIMIT $6`

// Search trả tối đa f.Limit dòng khớp f, mới nhất trước. Cho trang kiểm toán.
func (r Reader) Search(ctx context.Context, f Filter) ([]Row, error) {
	var from, to *time.Time
	if !f.From.IsZero() {
		from = &f.From
	}
	if !f.To.IsZero() {
		to = &f.To
	}
	rows, err := r.db.Query(ctx, searchRows, f.Actor, f.Action, from, to, f.Before, f.Limit)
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
	return out, nil
}

// Checker kiểm chuỗi cho trang kiểm toán và giữ kết quả một lúc: mỗi lần kiểm đọc cả bảng, mà bảng chỉ lớn lên, nên
// mở trang hay bấm lọc liên tiếp không được đọc lại cả bảng mỗi lần. Đổi lại, chỗ gãy mới có thể hiện chậm tối đa một
// quãng đó. Dùng đồng thời được; người đến sau chờ lần kiểm đang chạy hay bỏ đi theo ctx.
type Checker struct {
	db    Querier
	every time.Duration
	turn  chan struct{} // giữ quyền đọc và ghi hai trường dưới
	at    time.Time     // lúc kiểm xong; zero là chưa kiểm
	last  Report
}

// NewChecker trả Checker đọc qua db, kiểm lại khi kết quả đã cũ hơn every.
func NewChecker(db Querier, every time.Duration) *Checker {
	return &Checker{db: db, every: every, turn: make(chan struct{}, 1)}
}

// Check trả kết quả kiểm chuỗi và lúc nó được kiểm. Lỗi là không đọc được bảng, và không được giữ lại.
func (c *Checker) Check(ctx context.Context) (Report, time.Time, error) {
	select {
	case c.turn <- struct{}{}:
		defer func() { <-c.turn }()
	case <-ctx.Done():
		return Report{}, time.Time{}, ctx.Err()
	}
	if !c.at.IsZero() && time.Since(c.at) < c.every {
		return c.last, c.at, nil
	}
	rep, err := Verify(ctx, c.db)
	if err != nil {
		return Report{}, time.Time{}, err
	}
	c.at, c.last = time.Now(), rep
	return c.last, c.at, nil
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
