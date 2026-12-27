// Package chquery là cửa duy nhất tới ClickHouse (LLD 02 mục 3.10): chỉ cây gói này được import
// clickhouse-go (depguard F-02). Đọc đi qua Query với tham số phía máy chủ {name:Type}, nên giá trị
// người dùng nhập không bao giờ được ghép vào câu SQL; ghi đi qua Inserter theo cột.
//
// Mỗi bản cài phục vụ một tổ chức (ADR-0036), nên đọc không nhận định danh tổ chức: cả database
// là của tổ chức đó. Quyền của tài khoản đọc (chỉ SELECT, readonly, trần thời gian) do ClickHouse
// giữ.
package chquery

import (
	"context"
	"errors"
	"net"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/storage/chquery/internal/chconn"
)

// ErrNoAddr là lỗi mở client khi cấu hình không có địa chỉ.
var ErrNoAddr = chconn.ErrNoAddr

// Config là cấu hình kết nối của một target tới ClickHouse.
type Config struct {
	Addr     []string       // host:port giao thức native
	Database string         // database của bảng, thường là siem
	Username string         // siem_writer hay siem_reader (LLD 02 mục 4.1)
	Password logging.Secret // không bao giờ in ra
	MaxConns int            // số kết nối tối đa trong pool; 0: mặc định của clickhouse-go
	// Dial thay cách mở kết nối TCP tới kho; nil là mặc định. Chỉ test đặt (app.WithClickHouseDial).
	// Phải dùng được từ nhiều goroutine.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Rows là kết quả của Query. Là interface của chquery để gói gọi không phải import clickhouse-go.
type Rows interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
	Close() error
}

// Client là kết nối ClickHouse dùng chung của một target, an toàn khi dùng đồng thời.
type Client struct {
	conn   driver.Conn
	report func(up bool) // nil: không ai nghe; đặt ở Reporting và không đổi nữa
}

// Reporting trả một Client dùng chung pool với c, mà mỗi câu thật đều báo cho report biết kho có dùng
// được không: target đưa nó vào siem_dependency_up mà không phải tự hỏi thăm kho. Đóng một trong hai là
// đóng cả hai. report được gọi từ nhiều goroutine và phải về ngay.
//
// Câu chạm trần hay viết sai vẫn là "kho sống": máy chủ đã trả lời. Câu bị chính người gọi huỷ thì không
// nói lên điều gì về kho, nên không báo.
func (c *Client) Reporting(report func(up bool)) *Client {
	return &Client{conn: c.conn, report: report}
}

// used báo kết quả một câu cho report, nếu có người nghe. err đã qua clientError.
func (c *Client) used(err error) {
	if c.report == nil {
		return
	}
	if up, known := storeUp(err); known {
		c.report(up)
	}
}

// storeUp đổi lỗi của một câu thành "kho dùng được không". known = false khi lỗi không nói lên điều đó:
// người gọi huỷ câu, hay driver từ chối kiểu dữ liệu.
func storeUp(err error) (up, known bool) {
	e, ok := errors.AsType[*Error](err)
	switch {
	case err == nil:
		return true, true
	case !ok || errors.Is(err, context.Canceled):
		return false, false
	case e.Code == 0:
		return false, e.Class() == errclass.Transient // mạng đứt hay hết giờ; lỗi của driver là Bug
	default:
		return e.Limit() != LimitNone || e.Class() != errclass.Transient, true
	}
}

// Open mở pool kết nối và ping một lần trong hạn (5 s); lỗi thì trả lỗi, không treo.
// Người gọi đóng Client bằng Close khi target tắt.
func Open(ctx context.Context, cfg Config) (*Client, error) {
	conn, err := chconn.Dial(ctx, chconn.Options(cfg))
	if err != nil {
		return nil, err
	}
	return &Client{conn: conn}, nil
}

// OpenLazy tạo pool mà chưa kết nối, cho target phải khởi động được khi ClickHouse đang chết: lỗi
// kết nối hiện ra ở câu đầu tiên, phân nhóm tạm thời như mọi câu. Người gọi đóng Client bằng Close.
func OpenLazy(cfg Config) (*Client, error) {
	conn, err := chconn.Open(chconn.Options(cfg))
	if err != nil {
		return nil, err
	}
	return &Client{conn: conn}, nil
}

// WithProgress trả context mà mọi Query chạy bằng nó báo tiến độ: fn nhận phần TĂNG THÊM của số dòng đã đọc và số
// dòng sẽ đọc mỗi lần máy chủ gửi. fn được gọi trên goroutine đang đọc kết quả và phải về ngay.
func WithProgress(ctx context.Context, fn func(rows, total uint64)) context.Context {
	return clickhouse.Context(ctx, clickhouse.WithProgress(func(p *clickhouse.Progress) { fn(p.Rows, p.TotalRows) }))
}

// Query chạy một câu SQL đọc. Mọi giá trị đi qua tham số {name:Type} trong p (nil: không có tham
// số), do máy chủ gắn vào; ctx huỷ thì câu đang chạy bị huỷ. Người gọi đóng Rows. Lỗi, kể cả lỗi của
// Rows, là *Error đã phân nhóm và không mang giá trị của dòng nào.
func (c *Client) Query(ctx context.Context, sql string, p *Params) (Rows, error) {
	var values clickhouse.Parameters
	if p != nil {
		values = p.values
	}
	rows, err := c.conn.Query(clickhouse.Context(ctx, clickhouse.WithParameters(values)), sql)
	err = clientError(err)
	c.used(err)
	if err != nil {
		return nil, err
	}
	return result{rows, c}, nil
}

// result bọc Rows của driver để mọi lỗi đi ra đều đã phân nhóm.
type result struct {
	rows   driver.Rows
	client *Client
}

// Next đọc dòng kế; false khi hết hay lỗi, hỏi Err để phân biệt.
func (r result) Next() bool { return r.rows.Next() }

// Scan chép dòng hiện tại vào dest.
func (r result) Scan(dest ...any) error { return clientError(r.rows.Scan(dest...)) }

// Err trả lỗi đã làm Next dừng. Đường đứt giữa lúc đọc chỉ hiện ra ở đây, nên lỗi cũng được báo cho
// Reporting; hết dòng mà không lỗi thì thôi, vì Query đã báo rồi.
func (r result) Err() error {
	err := clientError(r.rows.Err())
	if err != nil {
		r.client.used(err)
	}
	return err
}

// Close trả kết nối. Huỷ ctx của câu trước khi Close thì phần chưa đọc bị bỏ thay vì đọc cho hết.
func (r result) Close() error { return clientError(r.rows.Close()) }

// Close đóng pool kết nối.
func (c *Client) Close() error { return c.conn.Close() }
