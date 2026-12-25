// Package chconn mở kết nối clickhouse-go thô cho cây chquery. Nằm dưới internal/ để chỉ chquery
// và chmigrate gọi được: kết nối thô chạy được SQL bất kỳ, không đi qua tham số đặt tên hay ghi
// theo cột của chquery, nên gói ngoài không được cầm nó (F-02).
package chconn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// DialTimeout là hạn mở kết nối và ping: ClickHouse chết thì báo lỗi sau chừng này, không treo.
const DialTimeout = 5 * time.Second

// ErrNoAddr là lỗi khi cấu hình không có địa chỉ.
var ErrNoAddr = errors.New("clickhouse address not configured")

// Options là phần cấu hình kết nối dùng chung của chquery và chmigrate.
type Options struct {
	Addr     []string
	Database string // rỗng: database default của tài khoản
	Username string
	Password logging.Secret
	MaxConns int // 0: mặc định của driver
	// Dial thay cách mở kết nối TCP; nil là mặc định của driver. Chỉ test đặt.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Open tạo pool mà chưa kết nối: kho không tới được thì lỗi hiện ra ở lệnh đầu tiên.
func Open(o Options) (driver.Conn, error) {
	if len(o.Addr) == 0 {
		return nil, ErrNoAddr
	}
	opts := &clickhouse.Options{
		Addr: o.Addr,
		Auth: clickhouse.Auth{
			Database: o.Database,
			Username: o.Username,
			Password: o.Password.Reveal(),
		},
		DialTimeout:  DialTimeout,
		MaxOpenConns: o.MaxConns, // 0 để driver tự đặt
		MaxIdleConns: o.MaxConns,
	}
	if dial := o.Dial; dial != nil {
		opts.DialContext = func(ctx context.Context, addr string) (net.Conn, error) { return dial(ctx, "tcp", addr) }
	}
	conn, err := clickhouse.Open(opts)
	if err != nil {
		return nil, fmt.Errorf("open clickhouse: %w", err)
	}
	return conn, nil
}

// Dial mở pool và ping một lần trong hạn; lỗi thì đóng pool và trả lỗi.
func Dial(ctx context.Context, o Options) (driver.Conn, error) {
	conn, err := Open(o)
	if err != nil {
		return nil, err
	}
	pingCtx, cancel := context.WithTimeout(ctx, DialTimeout)
	defer cancel()
	if err := conn.Ping(pingCtx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ping clickhouse %s: %w", strings.Join(o.Addr, ","), err)
	}
	return conn, nil
}
