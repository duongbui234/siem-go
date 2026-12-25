// Package pgdb mở pool PostgreSQL (pgx v5) cho target dùng kho điều khiển (ADR-0004,
// ADR-0010, LLD 06-12 mục 3). Tên gói là pgdb, không phải pgx, vì mọi gói gọi cũng import
// github.com/jackc/pgx/v5 (pgx.Rows, pgx.ErrNoRows).
package pgdb

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// connectTimeout là hạn mỗi lần mở kết nối mới khi ctx không có hạn sớm hơn: PostgreSQL chết
// thì target báo lỗi sau chừng này, không treo lúc khởi động (LLD 06-12 mục 5).
const connectTimeout = 5 * time.Second

// ErrNoDSN là lỗi mở pool khi cấu hình không có DSN.
var ErrNoDSN = errors.New("postgres dsn not configured")

// Open tạo pool và ping một lần trong hạn; lỗi thì đóng pool và trả lỗi. Cho người gọi cần
// PostgreSQL ngay, như siemctl. Người gọi đóng pool bằng Close.
func Open(ctx context.Context, dsn logging.Secret) (*pgxpool.Pool, error) {
	pool, err := NewPool(ctx, dsn)
	if err != nil {
		return nil, err
	}
	pingCtx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		cc := pool.Config().ConnConfig
		pool.Close()
		return nil, fmt.Errorf("ping postgres %s:%d: %w", cc.Host, cc.Port, err)
	}
	return pool, nil
}

// Option chỉnh pool trước khi tạo.
type Option func(*pgxpool.Config)

// MaxConns giới hạn số kết nối của pool, cho bên chỉ được chiếm vài kết nối của PostgreSQL. n từ 1.
func MaxConns(n int32) Option { return func(c *pgxpool.Config) { c.MaxConns = n } }

// Dialer thay cách mở kết nối TCP của pool; nil là giữ mặc định của pgx. Chỉ test đặt, để cắt đường
// tới PostgreSQL của đúng một tiến trình (app.WithPostgresDial). f được gọi từ nhiều goroutine, với
// địa chỉ pgx đã phân giải từ DSN.
func Dialer(f func(ctx context.Context, network, addr string) (net.Conn, error)) Option {
	return func(c *pgxpool.Config) {
		if f != nil {
			c.ConnConfig.DialFunc = f
		}
	}
}

// NewPool tạo pool mà chưa kết nối: cho target phải khởi động được khi PostgreSQL đang chết và tự
// chờ nó (LLD 02 mục 3.11). Lỗi chỉ khi DSN thiếu hay hỏng. Người gọi đóng pool bằng Close.
func NewPool(ctx context.Context, dsn logging.Secret, opts ...Option) (*pgxpool.Pool, error) {
	if dsn == "" {
		return nil, ErrNoDSN
	}
	cfg, err := pgxpool.ParseConfig(dsn.Reveal())
	if err != nil {
		// pgx thay mật khẩu bằng "xxxxx" trong lỗi phân tích (kiểm 12/12/2026, pgx v5.13);
		// TestOpenRejectsMalformedDSNWithoutLeaking_T17 đỏ nếu bản sau thôi che.
		return nil, fmt.Errorf("parse postgres dsn: %w", err)
	}
	cfg.ConnConfig.ConnectTimeout = connectTimeout
	for _, o := range opts {
		o(cfg)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("create postgres pool: %w", err)
	}
	return pool, nil
}
