package chquery

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"sync/atomic"

	"github.com/ClickHouse/ch-go/proto"
	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/storage/chquery/internal/chconn"
)

// Column là một cột của lô ghi. Values là slice, một phần tử mỗi dòng; mọi cột cùng độ dài.
type Column struct {
	Name   string
	Values any
}

// Inserter ghi lô theo cột vào ClickHouse. An toàn khi dùng đồng thời.
type Inserter struct{ conn driver.Conn }

// OpenInserter tạo pool mà chưa kết nối, để Event Sink khởi động được khi kho đang dừng: lỗi kết
// nối hiện ra ở Insert đầu tiên và được thử lại như mọi lỗi tạm thời.
func OpenInserter(cfg Config) (*Inserter, error) {
	conn, err := chconn.Open(chconn.Options(cfg))
	if err != nil {
		return nil, err
	}
	return &Inserter{conn: conn}, nil
}

// Close đóng pool kết nối.
func (i *Inserter) Close() error { return i.conn.Close() }

// ident chặn tên bảng, tên cột mang SQL: chúng được ghép vào câu INSERT vì ClickHouse không nhận
// tham số ở vị trí định danh.
var ident = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// Exec chạy một câu DDL do chính gói gọi dựng, ví dụ tạo dictionary của bảng tra. Không đưa giá trị của người dùng qua
// đây: câu không có tham số phía máy chủ. Lỗi đã phân nhóm và không mang thông điệp của máy chủ, nên mật khẩu trong DDL
// không ra log.
func (i *Inserter) Exec(ctx context.Context, sql string) error {
	return clientError(i.conn.Exec(ctx, sql))
}

// InsertSelect chạy một câu INSERT … SELECT do chính gói gọi dựng, với tham số phía máy chủ như Client.Query, và trả số
// dòng máy chủ báo đã ghi. dedupToken là insert_deduplication_token của câu: người gọi đưa một token mới cho mỗi lần
// chạy khi muốn mọi lần đều ghi, vì không có token thì máy chủ bỏ khối trùng nội dung đã ghi trước đó, kể cả khi dòng cũ
// đã bị xoá khỏi bảng.
//
// Chỉ trả nil khi máy chủ đã nhận xong. ctx có hạn thì câu bị huỷ khi hết hạn; hạn đó không thành max_execution_time,
// nên hồ sơ có max_execution_time CONST vẫn chạy được. Lỗi như của Insert.
func (i *Inserter) InsertSelect(ctx context.Context, sql string, p *Params, dedupToken string) (written uint64, err error) {
	var values clickhouse.Parameters
	if p != nil {
		values = p.values
	}
	// Tiến độ của một câu ghi mang số dòng đã ghi, mỗi gói một phần tăng thêm, trên goroutine đang đọc trả lời.
	var rows atomic.Uint64
	ctx = clickhouse.Context(ctx,
		clickhouse.WithParameters(values),
		clickhouse.WithSettings(clickhouse.Settings{"insert_deduplication_token": dedupToken}),
		clickhouse.WithProgress(func(p *clickhouse.Progress) { rows.Add(p.WroteRows) }),
	)
	if err := i.conn.Exec(ctx, sql); err != nil {
		return 0, clientError(err)
	}
	return rows.Load(), nil
}

// Insert ghi mọi dòng của cols vào table bằng đúng một câu INSERT, và chỉ trả nil khi máy chủ đã
// nhận xong (async_insert tắt trong profile của siem_writer). dedupToken là
// insert_deduplication_token: lần ghi thứ hai cùng token không thêm dòng nào.
//
// Lỗi trả về phân loại được bằng errclass.Of. ctx phải có hạn: kho treo thì Insert chờ tới hạn đó.
func (i *Inserter) Insert(ctx context.Context, table, dedupToken string, cols []Column) error {
	sql, err := insertSQL(table, dedupToken, cols)
	if err != nil {
		return err
	}
	ctx = clickhouse.Context(ctx, clickhouse.WithSettings(clickhouse.Settings{"insert_deduplication_token": dedupToken}))
	batch, err := i.conn.PrepareBatch(ctx, sql)
	if err != nil {
		return clientError(err)
	}
	for n, c := range cols {
		if err := batch.Column(n).Append(c.Values); err != nil {
			_ = batch.Abort() // kết nối bị bỏ; lỗi cần báo là lỗi Append
			return &Error{class: errclass.Bug, text: "column " + c.Name + " rejected by driver (" + reflect.TypeOf(err).String() + ")"}
		}
	}
	if err := batch.Send(); err != nil {
		return clientError(err)
	}
	return nil
}

// insertSQL kiểm cách gọi và dựng câu INSERT.
func insertSQL(table, dedupToken string, cols []Column) (string, error) {
	if !ident.MatchString(table) {
		return "", errors.New("clickhouse insert: invalid table name")
	}
	if dedupToken == "" {
		// Không token thì ClickHouse khử trùng theo nội dung khối, hoặc không khử: im lặng mất
		// bảo đảm không trùng khi ghi lại.
		return "", errors.New("clickhouse insert: deduplication token required")
	}
	if len(cols) == 0 {
		return "", errors.New("clickhouse insert: no columns")
	}
	names, rows := make([]string, len(cols)), -1
	for n, c := range cols {
		if !ident.MatchString(c.Name) {
			return "", fmt.Errorf("clickhouse insert: invalid name of column %d", n)
		}
		v := reflect.ValueOf(c.Values)
		if v.Kind() != reflect.Slice || v.Len() == 0 {
			return "", fmt.Errorf("clickhouse insert: column %s must be a non-empty slice", c.Name)
		}
		if rows >= 0 && v.Len() != rows {
			return "", fmt.Errorf("clickhouse insert: column %s has %d rows, want %d", c.Name, v.Len(), rows)
		}
		names[n], rows = c.Name, v.Len()
	}
	return "INSERT INTO " + table + " (" + strings.Join(names, ", ") + ")", nil
}

// Error là lỗi của một lần gọi ClickHouse. Nó không bao giờ mang thông điệp của máy chủ: thông điệp loại
// VIOLATED_CONSTRAINT chứa giá trị của dòng, tức nội dung log (T-17).
type Error struct {
	Code  int32  // mã lỗi ClickHouse; 0 khi lỗi ở phía client
	Name  string // tên mã, ví dụ TOO_MANY_PARTS; rỗng khi Code là 0 hoặc mã lạ
	class errclass.Class
	kind  string
	text  string
	cause error // chỉ với lỗi mạng, timeout: văn bản của chúng chỉ có địa chỉ và thời hạn
	// missingDictionary: máy chủ báo câu gọi một dictionary không có.
	missingDictionary bool
}

var _ errclass.Classifier = (*Error)(nil)

// Error trả tên và mã lỗi, hoặc mô tả lỗi phía client.
func (e *Error) Error() string { return "clickhouse: " + e.text }

// Unwrap trả lỗi mạng hoặc timeout gốc, nếu có.
func (e *Error) Unwrap() error { return e.cause }

// Class trả nhóm lỗi đã xếp lúc nhận lỗi từ ClickHouse, cho errclass.Of: người gọi nhờ đó biết nên thử lại hay dừng.
func (e *Error) Class() errclass.Class { return e.class }

// Limit là trần của máy chủ mà một câu đọc chạm phải.
type Limit uint8

// Các trần. LimitNone: lỗi không phải do chạm trần.
const (
	LimitNone Limit = iota
	LimitRows
	LimitTime
	LimitMemory
)

// Busy cho biết máy chủ từ chối câu vì đang chạy quá số câu cho phép (tài khoản hay cả máy chủ): chờ rồi gửi lại.
func (e *Error) Busy() bool { return proto.Error(e.Code) == proto.ErrTooManySimultaneousQueries }

// Limit cho biết lỗi có phải do câu chạm một trần của hồ sơ tài khoản đọc hay không: chạy lại y câu
// đó thì vẫn thế, người gọi phải thu hẹp câu.
func (e *Error) Limit() Limit { return limits[proto.Error(e.Code)] }

// limits là mã lỗi của từng trần (158, 396, 159, 241); mã ngoài bảng là LimitNone.
var limits = map[proto.Error]Limit{
	proto.ErrTooManyRows:         LimitRows,
	proto.ErrTooManyRowsOrBytes:  LimitRows,
	proto.ErrTimeoutExceeded:     LimitTime,
	proto.ErrMemoryLimitExceeded: LimitMemory,
}

// Kind trả nhãn metric của lỗi: tên mã viết thường của bảng, "network", "timeout" hoặc "other".
// Tập đóng, để nhãn không tăng theo mã lạ.
func (e *Error) Kind() string {
	if e.kind == "" {
		return "other"
	}
	return e.kind
}
