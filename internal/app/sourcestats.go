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
	// statsEvery là nhịp ghi số lô, địa chỉ lạ và số gói UDP của ingest vào PostgreSQL; tiến trình chết thì mất nhiều nhất chừng ấy số đếm.
	statsEvery = time.Minute
	// statsDrain là hạn ghi nốt lúc tắt. Ngắn: số để hiển thị không đáng giữ tiến trình lại.
	statsDrain = 2 * time.Second
)

// batchSource là phần của ingest mà vòng ghi số lô dùng.
type batchSource interface {
	TakeBatches() map[string]ingest.BatchCount
	ReturnBatches(map[string]ingest.BatchCount)
}

// senderSource là phần của ingest mà vòng ghi địa chỉ lạ dùng.
type senderSource interface {
	TakeUndeclared() []ingest.UndeclaredSender
	ReturnUndeclared([]ingest.UndeclaredSender)
}

// udpSource là phần của ingest mà vòng ghi số gói UDP dùng.
type udpSource interface {
	GatewayID() string
	TakeUDPCounts() []ingest.UDPMinute
	ReturnUDPCounts([]ingest.UDPMinute)
}

// countedIngest là target ingest kèm phần ghi PostgreSQL thay cho nó (ingest không nói chuyện với PostgreSQL, F-20): số
// lô theo nguồn, địa chỉ lạ, số gói UDP và chứng chỉ đang đưa. PostgreSQL chết thì cổng nhận vẫn chạy, số đếm nằm chờ
// trong bộ nhớ.
type countedIngest struct {
	*ingest.Gateway
	db       *pgxpool.Pool // pool siem_app riêng, một kết nối
	instance string        // tên tiến trình trong siem.cert_status
	log      *slog.Logger
}

// Run cài Service: chạy cổng nhận, ghi số lô, địa chỉ lạ, số gói UDP và tình trạng chứng chỉ theo nhịp, và ghi nốt
// các số đếm khi cổng đã tắt hẳn.
func (c countedIngest) Run(ctx context.Context, p *health.Probe) error {
	// Vòng ghi có vòng đời riêng: nó chỉ dừng sau khi cổng đã trả về, để lô cuối cùng cũng được đếm.
	loop, stop := context.WithCancel(context.WithoutCancel(ctx))
	done, reported := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(reported)
		reportCerts(loop, c.db, c.instance, c.CertStatus, c.log)
	}()
	go func() {
		defer close(done)
		ticker := time.NewTicker(statsEvery)
		defer ticker.Stop()
		for {
			select {
			case <-loop.Done():
				return
			case <-ticker.C:
				c.flush(loop)
			}
		}
	}()
	err := c.Gateway.Run(ctx, p)
	stop()
	<-done
	<-reported
	last, cancel := context.WithTimeout(context.WithoutCancel(ctx), statsDrain)
	defer cancel()
	c.flush(last)
	return err
}

// flush ghi mọi thứ cổng nhận đang đếm trong bộ nhớ. Các việc ghi độc lập: cái này hỏng không giữ cái kia lại.
func (c countedIngest) flush(ctx context.Context) {
	store := source.NewStore(c.db, nil)
	flushBatches(ctx, c.Gateway, store, c.log)
	flushUndeclared(ctx, c.Gateway, store, c.log)
	flushUDP(ctx, c.Gateway, store, c.log)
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

// flushUndeclared lấy các địa chỉ lạ đã thấy và ghi vào kho cho trang nguồn (T-35). Không có địa chỉ nào thì không chạm
// kho. Ghi hỏng thì trả lại cho from, để nhịp sau ghi.
func flushUndeclared(ctx context.Context, from senderSource, store *source.Store, log *slog.Logger) {
	taken := from.TakeUndeclared()
	senders := make([]source.Undeclared, len(taken))
	for i, s := range taken {
		senders[i] = source.Undeclared{
			Channel: sourceChannel(s.Channel), Address: s.Address, LastSeen: s.LastSeen, Dropped: s.Dropped,
		}
	}
	if err := store.AddUndeclared(ctx, senders); err != nil {
		from.ReturnUndeclared(taken)
		log.WarnContext(ctx, "undeclared sender addresses were not saved; they are kept for the next round", logging.KeyError, err)
	}
}

// flushUDP lấy số gói UDP theo phút và cộng vào siem.udp_counts, nơi việc nền xét tỉ lệ mất. Không có phút nào thì không
// chạm kho. Ghi hỏng thì trả lại cho from, để nhịp sau ghi.
func flushUDP(ctx context.Context, from udpSource, store *source.Store, log *slog.Logger) {
	taken := from.TakeUDPCounts()
	counts := make([]source.UDPCount, len(taken))
	for i, m := range taken {
		counts[i] = source.UDPCount(m)
	}
	if err := store.AddUDPCounts(ctx, from.GatewayID(), counts); err != nil {
		from.ReturnUDPCounts(taken)
		log.WarnContext(ctx, "syslog udp datagram counts were not saved; they are kept for the next round", logging.KeyError, err)
	}
}
