package chquery

import (
	"context"
	"errors"

	"github.com/ClickHouse/ch-go/proto"
	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/google/uuid"
)

// StoreInfo là thứ bên ghi cần biết về kho trước khi ghi dòng đầu tiên (LLD 02 mục 3.3).
type StoreInfo struct {
	// Engine là engine_full của bảng được hỏi; rỗng khi không có database, không có bảng, hay
	// tài khoản không được thấy nó.
	Engine string
	// Installs là các mã trong bảng install, tối đa 3 và khác nhau; rỗng khi không có bảng hay
	// bảng trống. Đúng ra chỉ có một mã.
	Installs []uuid.UUID
}

// Inspect hỏi kho về bảng table và mã bản cài, bằng chính tài khoản ghi: nó thấy được engine_full
// của bảng nó INSERT được và đọc được bảng install, không cần quyền nào khác. Database hay bảng
// chưa có không phải lỗi mà là StoreInfo rỗng, để người gọi nói rõ đó là kho trống; kho không trả
// lời là lỗi Transient theo errclass.Of, sai tài khoản là Bug. ctx phải có hạn.
func (i *Inserter) Inspect(ctx context.Context, table string) (StoreInfo, error) {
	var out StoreInfo
	qctx := clickhouse.Context(ctx, clickhouse.WithParameters(clickhouse.Parameters{"t": table}))
	found, err := i.strings(qctx, "SELECT engine_full FROM system.tables WHERE database = currentDatabase() AND name = {t:String}")
	if err != nil || len(found) == 0 {
		return out, ignoreMissing(err)
	}
	out.Engine = found[0]
	ids, err := i.strings(ctx, "SELECT DISTINCT toString(install_id) FROM install ORDER BY 1 LIMIT 3")
	if err != nil {
		return out, ignoreMissing(err)
	}
	for _, s := range ids {
		id, err := uuid.Parse(s)
		if err != nil {
			return out, clientError(err)
		}
		out.Installs = append(out.Installs, id)
	}
	return out, nil
}

// strings chạy một câu đọc một cột chuỗi và trả mọi giá trị; lỗi đã được phân loại như của Insert.
func (i *Inserter) strings(ctx context.Context, sql string) ([]string, error) {
	rows, err := i.conn.Query(ctx, sql)
	if err != nil {
		return nil, clientError(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, clientError(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, clientError(err)
	}
	return out, nil
}

// Missing báo err là câu trả lời "không có database" hay "không có bảng" của máy chủ: kho đang chạy và nói được,
// nhưng thứ được hỏi không có ở đó. Bên kiểm kho cần tách nó khỏi mọi lỗi khác (mạng, sai mật khẩu, thiếu quyền),
// vì chỉ câu này chứng tỏ đang nối vào kho sai hay trống. Đọc được từ nhiều goroutine; không chặn.
func Missing(err error) bool {
	e, ok := errors.AsType[*Error](err)
	if !ok {
		return false
	}
	c := proto.Error(e.Code)
	return c == proto.ErrUnknownDatabase || c == proto.ErrUnknownTable
}

// ignoreMissing đổi lỗi "không có database" và "không có bảng" thành nil: với bên kiểm kho, đó là
// kho trống chứ không phải một sự cố.
func ignoreMissing(err error) error {
	if Missing(err) {
		return nil
	}
	return err
}
