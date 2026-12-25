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
	"net"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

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
	conn driver.Conn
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

// Query chạy một câu SQL đọc. Mọi giá trị đi qua tham số {name:Type} trong p (nil: không có tham
// số), do máy chủ gắn vào; ctx huỷ thì câu đang chạy bị huỷ. Người gọi đóng Rows. Lỗi, kể cả lỗi của
// Rows, là *Error đã phân nhóm và không mang giá trị của dòng nào.
func (c *Client) Query(ctx context.Context, sql string, p *Params) (Rows, error) {
	var values clickhouse.Parameters
	if p != nil {
		values = p.values
	}
	rows, err := c.conn.Query(clickhouse.Context(ctx, clickhouse.WithParameters(values)), sql)
	if err != nil {
		return nil, clientError(err)
	}
	return result{rows}, nil
}

// result bọc Rows của driver để mọi lỗi đi ra đều đã phân nhóm.
type result struct{ rows driver.Rows }

// Next đọc dòng kế; false khi hết hay lỗi, hỏi Err để phân biệt.
func (r result) Next() bool { return r.rows.Next() }

// Scan chép dòng hiện tại vào dest.
func (r result) Scan(dest ...any) error { return clientError(r.rows.Scan(dest...)) }

// Err trả lỗi đã làm Next dừng.
func (r result) Err() error { return clientError(r.rows.Err()) }

// Close trả kết nối. Huỷ ctx của câu trước khi Close thì phần chưa đọc bị bỏ thay vì đọc cho hết.
func (r result) Close() error { return clientError(r.rows.Close()) }

// Close đóng pool kết nối.
func (c *Client) Close() error { return c.conn.Close() }
