// Package chquery là cửa duy nhất tới ClickHouse (HLD mục 12, LLD 06-13): chỉ cây gói này được
// import clickhouse-go (depguard F-02). Mọi hàm đọc nhận tenant.ID ngay sau ctx, chỉ nhận SQL có
// tham số phía máy chủ {name:Type}, và tự đặt SQL_siem_tenants của phiên để row policy trên bảng
// local lọc thêm một lớp khi câu SQL quên điều kiện tenant (T-02).
package chquery

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/duongbui234/mini-siem/internal/platform/logging"
	"github.com/duongbui234/mini-siem/internal/storage/chquery/internal/chconn"
	"github.com/duongbui234/mini-siem/internal/tenant"
)

// TenantParam là tham số mà mọi câu SQL đọc phải dùng để lọc tenant; chquery tự gắn giá trị.
const TenantParam = "{tenant:String}"

// tenantSetting là custom setting mà row policy tenant_scope đọc (06-1 mục 6.4).
const tenantSetting = "SQL_siem_tenants"

var (
	// ErrNoTenant là lỗi khi tenant.ID rỗng; không có truy vấn nào được gửi.
	ErrNoTenant = errors.New("chquery: tenant required")
	// ErrNoTenantParam là lỗi khi SQL không chứa {tenant:String}: câu đọc không lọc tenant.
	ErrNoTenantParam = errors.New("chquery: sql must filter by {tenant:String}")
	// ErrReservedParam là lỗi khi người gọi tự đặt tham số tenant, tức ghi đè tenant của danh tính.
	ErrReservedParam = errors.New(`chquery: parameter "tenant" is reserved`)
	// ErrNoAddr là lỗi mở client khi cấu hình không có địa chỉ.
	ErrNoAddr = chconn.ErrNoAddr
)

// Config là cấu hình kết nối của một target tới ClickHouse.
type Config struct {
	Addr     []string       // host:port giao thức native
	Database string         // database của bảng, thường là siem
	Username string         // siem_search, siem_detect, siem_sink… (06-1 mục 6.4)
	Password logging.Secret // không bao giờ in ra
}

// Params là giá trị của các tham số {name:Type} trong SQL, ở dạng văn bản ClickHouse
// (ví dụ DateTime64 là "2026-12-13 08:00:00.000"). Khoá "tenant" dành cho chquery.
type Params map[string]string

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

// Query chạy một câu SQL đọc trong phạm vi tenant t. sql phải lọc bằng {tenant:String}; chquery
// gắn giá trị của t vào tham số đó và vào setting SQL_siem_tenants của phiên. Lỗi kiểm tra
// (ErrNoTenant, ErrNoTenantParam, ErrReservedParam) trả về trước khi gửi gì tới máy chủ.
// Người gọi đóng Rows.
func (c *Client) Query(ctx context.Context, t tenant.ID, sql string, p Params) (Rows, error) {
	qctx, err := scope(ctx, t, sql, p)
	if err != nil {
		return nil, err
	}
	rows, err := c.conn.Query(qctx, sql)
	if err != nil {
		return nil, fmt.Errorf("clickhouse query: %w", err)
	}
	return rows, nil
}

// Close đóng pool kết nối.
func (c *Client) Close() error { return c.conn.Close() }

// scope kiểm luật tenant của Query và trả ctx mang tham số, setting của phiên.
func scope(ctx context.Context, t tenant.ID, sql string, p Params) (context.Context, error) {
	if t.IsZero() {
		return nil, ErrNoTenant
	}
	if !strings.Contains(sql, TenantParam) {
		return nil, ErrNoTenantParam
	}
	if _, ok := p["tenant"]; ok {
		return nil, ErrReservedParam
	}
	params := make(clickhouse.Parameters, len(p)+1)
	maps.Copy(params, p)
	params["tenant"] = t.String()
	return clickhouse.Context(ctx,
		clickhouse.WithParameters(params),
		// Custom setting gửi dạng CustomSetting: clickhouse-go đánh dấu nó không "quan trọng",
		// nên máy chủ nhận dù không có trong danh sách setting dựng sẵn (tiền tố SQL_, 06-1 mục 6.1).
		clickhouse.WithSettings(clickhouse.Settings{tenantSetting: clickhouse.CustomSetting{Value: t.String()}}),
	), nil
}
