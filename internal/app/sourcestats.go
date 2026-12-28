package app

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/ingest"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/source"
)

const (
	// statsEvery là nhịp ghi số lô của ingest vào PostgreSQL; tiến trình chết thì mất nhiều nhất chừng ấy số đếm.
	statsEvery = time.Minute
	// statsDrain là hạn ghi nốt lúc tắt. Ngắn: số để hiển thị không đáng giữ tiến trình lại.
	statsDrain = 2 * time.Second
)

// batchSource là phần của ingest mà vòng ghi số lô dùng.
type batchSource interface {
	TakeBatches() map[string]ingest.BatchCount
	ReturnBatches(map[string]ingest.BatchCount)
}

// countedIngest là target ingest kèm vòng ghi số lô (ingest không nói chuyện với PostgreSQL, F-20). PostgreSQL chết thì
// cổng nhận vẫn chạy, số đếm nằm chờ trong bộ nhớ.
type countedIngest struct {
	*ingest.Gateway
	db  *pgxpool.Pool // pool siem_app riêng, một kết nối
	log *slog.Logger
}

// Run cài Service: chạy cổng nhận, ghi số lô theo nhịp, và ghi nốt khi cổng đã tắt hẳn.
func (c countedIngest) Run(ctx context.Context, p *health.Probe) error {
	// Vòng ghi có vòng đời riêng: nó chỉ dừng sau khi cổng đã trả về, để lô cuối cùng cũng được đếm.
	loop, stop := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(statsEvery)
		defer ticker.Stop()
		for {
			select {
			case <-loop.Done():
				return
			case <-ticker.C:
				flushBatches(loop, c.Gateway, source.NewStore(c.db, nil), c.log)
			}
		}
	}()
	err := c.Gateway.Run(ctx, p)
	stop()
	<-done
	last, cancel := context.WithTimeout(context.WithoutCancel(ctx), statsDrain)
	defer cancel()
	flushBatches(last, c.Gateway, source.NewStore(c.db, nil), c.log)
	return err
}

// Close cài Service: đóng cổng nhận rồi đóng pool.
func (c countedIngest) Close(ctx context.Context) error {
	err := c.Gateway.Close(ctx)
	closed := make(chan struct{})
	go func() {
		c.db.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(closeGrace):
	}
	return err
}

// flushBatches lấy số lô đã đếm và cộng vào kho. Ghi hỏng thì trả số lại cho from, để nhịp sau ghi.
func flushBatches(ctx context.Context, from batchSource, store *source.Store, log *slog.Logger) {
	taken := from.TakeBatches()
	counts := make(map[string]source.BatchCount, len(taken))
	for id, c := range taken {
		counts[id] = source.BatchCount(c)
	}
	if err := store.AddBatches(ctx, counts); err != nil {
		from.ReturnBatches(taken)
		log.WarnContext(ctx, "batch counts per source were not saved; they are kept for the next round", logging.KeyError, err)
	}
}
