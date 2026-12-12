// Package pgdb mở pool PostgreSQL (pgx v5) cho target dùng kho điều khiển (ADR-0004,
// ADR-0010, LLD 06-12 mục 3). Tên gói là pgdb, không phải pgx, vì mọi gói gọi cũng import
// github.com/jackc/pgx/v5 (pgx.Rows, pgx.ErrNoRows).
package pgdb

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/mini-siem/internal/platform/logging"
)

// connectTimeout là hạn mỗi lần mở kết nối mới khi ctx không có hạn sớm hơn: PostgreSQL chết
// thì target báo lỗi sau chừng này, không treo lúc khởi động (LLD 06-12 mục 5).
const connectTimeout = 5 * time.Second

// ErrNoDSN là lỗi mở pool khi cấu hình không có DSN.
var ErrNoDSN = errors.New("postgres dsn not configured")

// Open tạo pool và ping một lần trong hạn; lỗi thì đóng pool và trả lỗi.
// Người gọi đóng pool bằng Close khi target tắt.
func Open(ctx context.Context, dsn logging.Secret) (*pgxpool.Pool, error) {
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
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("create postgres pool: %w", err)
	}
	pingCtx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres %s:%d: %w", cfg.ConnConfig.Host, cfg.ConnConfig.Port, err)
	}
	return pool, nil
}
