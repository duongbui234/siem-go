package app

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/ingest"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/source"
)

const (
	// statsEvery là nhịp ghi số lô, địa chỉ lạ và số gói UDP của ingest vào PostgreSQL; tiến trình chết thì mất nhiều nhất chừng ấy số đếm.
	statsEvery = time.Minute
	// hitsEvery là nhịp ghi số lần chạm hạn mức: dày hơn vì sự cố quota:<nguồn> chờ số này (LLD 15b mục 3.9).
	hitsEvery = 15 * time.Second
	// flushTimeout là hạn một lần ghi theo nhịp: PostgreSQL treo mà không đóng kết nối thì vòng ghi không kẹt ở đó tới hết
	// hạn của TCP, và ghi được ngay khi nó sống lại.
	flushTimeout = 10 * time.Second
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

// hitSource là phần của ingest mà vòng ghi số lần chạm hạn mức dùng.
type hitSource interface {
	GatewayID() string
	TakeQuotaHits() []ingest.QuotaHit
	ReturnQuotaHits([]ingest.QuotaHit)
}

// countedIngest là target ingest kèm phần ghi PostgreSQL thay cho nó (ingest không nói chuyện với PostgreSQL, F-20): số
// lô theo nguồn, địa chỉ lạ, số gói UDP, số lần chạm hạn mức và chứng chỉ đang đưa. PostgreSQL chết thì cổng nhận vẫn chạy, số đếm nằm chờ
// trong bộ nhớ.
type countedIngest struct {
	*ingest.Gateway
	db       *pgxpool.Pool // pool siem_app riêng, một kết nối
	instance string        // tên tiến trình trong siem.cert_status
	log      *slog.Logger
}

// Run cài Service: chạy cổng nhận, ghi các số đếm và tình trạng chứng chỉ theo nhịp, và ghi nốt
// các số đếm khi cổng đã tắt hẳn.
func (c countedIngest) Run(ctx context.Context, p *health.Probe) error {
	certs, stop := context.WithCancel(context.WithoutCancel(ctx))
	reported := make(chan struct{})
	go func() {
		defer close(reported)
		reportCerts(certs, c.db, c.instance, c.CertStatus, c.log)
	}()
	defer func() {
		stop()
		<-reported
	}()
	return runFlushing(ctx, func() error { return c.Gateway.Run(ctx, p) },
		beat{statsEvery, c.flush},
		beat{hitsEvery, func(ctx context.Context) { flushQuotaHits(ctx, c.Gateway, source.NewStore(c.db, nil), c.log) }})
}

// beat là một việc ghi theo nhịp của runFlushing.
type beat struct {
	every time.Duration
	flush func(context.Context)
}

// runFlushing chạy run, gọi flush của từng beat theo nhịp của nó trong lúc đó (mỗi lần có hạn flushTimeout), và gọi mỗi
// cái lần cuối (hạn chung statsDrain) sau khi run đã trả về, để việc của lô cuối cùng cũng được đếm. Mỗi beat một goroutine,
// có vòng đời riêng: ctx huỷ thì run còn đang tắt. Trả lỗi của run.
func runFlushing(ctx context.Context, run func() error, beats ...beat) error {
	loop, stop := context.WithCancel(context.WithoutCancel(ctx))
	var wg sync.WaitGroup
	for _, b := range beats {
		wg.Go(func() {
			ticker := time.NewTicker(b.every)
			defer ticker.Stop()
			for {
				select {
				case <-loop.Done():
					return
				case <-ticker.C:
					once, cancel := context.WithTimeout(loop, flushTimeout)
					b.flush(once)
					cancel()
				}
			}
		})
	}
	err := run()
	stop()
	wg.Wait()
	last, cancel := context.WithTimeout(context.WithoutCancel(ctx), statsDrain)
	defer cancel()
	for _, b := range beats {
		b.flush(last)
	}
	return err
}

// flush ghi những số cổng nhận đang đếm trong bộ nhớ, trừ số lần chạm hạn mức có nhịp riêng. Các việc ghi độc lập: cái này hỏng không giữ cái kia lại.
func (c countedIngest) flush(ctx context.Context) {
	store := source.NewStore(c.db, nil)
	flushBatches(ctx, c.Gateway, store, c.log)
	flushUndeclared(ctx, c.Gateway, store, c.log)
	flushUDP(ctx, c.Gateway, store, c.log)
}

// Close cài Service: đóng cổng nhận rồi đóng pool.
func (c countedIngest) Close(ctx context.Context) error {
	err := c.Gateway.Close(ctx)
	closePool(c.db)
	return err
}

// closePool đóng pool, chờ nhiều nhất closeGrace: một kết nối đang chết dở vì PostgreSQL treo không giữ tiến trình lại.
func closePool(db *pgxpool.Pool) {
	closed := make(chan struct{})
	go func() {
		db.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(closeGrace):
	}
}

// skipSource là phần của normalizer mà vòng ghi số dòng bỏ dùng.
type skipSource interface {
	TakeSkips() map[string]normalize.SkipCount
	ReturnSkips(map[string]normalize.SkipCount)
}

// countedNormalizer là target normalizer kèm phần ghi PostgreSQL thay cho nó: số dòng parser cố ý không giữ, theo nguồn,
// và tình trạng tệp GeoIP. PostgreSQL chết thì chuẩn hoá vẫn chạy, số đếm nằm chờ trong bộ nhớ.
type countedNormalizer struct {
	*normalize.Service
	db       *pgxpool.Pool // pool siem_app riêng, một kết nối
	geo      geoIP
	instance string // tên tiến trình trong siem.geoip_status
	log      *slog.Logger
}

// Run cài Service: chạy normalizer cùng các vòng GeoIP, ghi số dòng bỏ theo nhịp, và ghi nốt khi nó đã tắt hẳn.
func (c countedNormalizer) Run(ctx context.Context, p *health.Probe) error {
	stop := c.geo.start(ctx, c.db, c.instance, c.log)
	defer stop()
	store := source.NewStore(c.db, nil)
	return runFlushing(ctx, func() error { return c.Service.Run(ctx, p) }, beat{statsEvery, func(ctx context.Context) {
		flushSkips(ctx, c.Service, store, c.log)
	}})
}

// Close cài Service: đóng normalizer rồi đóng pool.
func (c countedNormalizer) Close(ctx context.Context) error {
	err := c.Service.Close(ctx)
	closePool(c.db)
	return err
}

// flushSkips lấy số dòng bỏ đã đếm và cộng vào kho. Ghi hỏng thì trả số lại cho from, để nhịp sau ghi.
func flushSkips(ctx context.Context, from skipSource, store *source.Store, log *slog.Logger) {
	taken := from.TakeSkips()
	counts := make(map[string]source.SkipCount, len(taken))
	for id, c := range taken {
		counts[id] = source.SkipCount(c)
	}
	if err := store.AddSkips(ctx, counts); err != nil {
		from.ReturnSkips(taken)
		log.WarnContext(ctx, "dropped line counts per source were not saved; they are kept for the next round", logging.KeyError, err)
	}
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

// flushQuotaHits lấy số lần chạm hạn mức và cộng vào siem.quota_hits, nơi việc quota-check và trang nguồn đọc. Không có gì
// thì không chạm kho. Ghi hỏng thì trả lại cho from, để nhịp sau ghi: lần chạm trong lúc PostgreSQL chết vẫn được báo khi
// nó sống lại.
func flushQuotaHits(ctx context.Context, from hitSource, store *source.Store, log *slog.Logger) {
	taken := from.TakeQuotaHits()
	hits := make([]source.QuotaHit, len(taken))
	for i, h := range taken {
		hits[i] = source.QuotaHit(h)
	}
	if err := store.AddQuotaHits(ctx, from.GatewayID(), hits); err != nil {
		from.ReturnQuotaHits(taken)
		log.WarnContext(ctx, "quota hits were not saved; they are kept for the next round", logging.KeyError, err)
	}
}
