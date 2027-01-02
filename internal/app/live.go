package app

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/live"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// liveCount là phần đếm bản đang sống của một tiến trình cùng pool riêng của nó (LLD 15b mục 3.1).
type liveCount struct {
	*live.Counter
	pool *pgxpool.Pool
}

// openLive dựng phần đếm cho các target được đếm trong ts; nil khi không có target nào như vậy. Đọc tệp trong state_dir nhưng
// không kết nối PostgreSQL, nên PostgreSQL chết không chặn khởi động. Chưa khai postgres.dsn cũng trả nil: mọi target được đếm
// đều đòi khoá đó, và chính chúng báo nó cùng các khoá khác còn thiếu. Người gọi gọi close sau khi Run của Counter đã về.
func openLive(ctx context.Context, ts []Target, d Deps, instance uuid.UUID, log *slog.Logger, reg prometheus.Registerer) (*liveCount, error) {
	var counted []live.Target
	for _, t := range ts {
		if t.Counted != "" {
			counted = append(counted, t.Counted)
		}
	}
	if len(counted) == 0 || d.Config.Postgres.DSN == "" {
		return nil, nil
	}
	// Pool riêng một kết nối: mượn pool của bản chụp thì một lượt đọc trọn bảng nguồn, tới 4 giây, làm trễ một nhịp.
	pool, err := pgdb.NewPool(ctx, d.Config.Postgres.DSN, pgdb.MaxConns(1), pgdb.Dialer(d.PostgresDial))
	if err != nil {
		return nil, &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
	}
	counter, err := live.New(live.Config{
		Install: d.Config.Install.UUID(), Dir: d.Config.StateDir, ID: instance, Name: lease.Owner(d.Config.Instance), Targets: counted,
	}, pool, log, reg)
	if err != nil {
		closePool(pool)
		return nil, err
	}
	return &liveCount{Counter: counter, pool: pool}, nil
}

// close đóng pool, chờ nhiều nhất closeGrace.
func (l *liveCount) close() { closePool(l.pool) }

// writers trả hàm đếm các bản đang sống của ts, cho kafkax.FillConfig. Tiến trình không có phần đếm (bài thử dựng thẳng một
// target) thì coi như mỗi target một bản, đúng bằng sàn của Live.
func (d Deps) writers(ts ...live.Target) func() int {
	return func() int {
		if d.live == nil {
			return len(ts)
		}
		return d.live.Live(ts...)
	}
}
