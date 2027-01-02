// Package live biết mỗi loại tiến trình đang có mấy bản sống (ADR-0068, LLD 15b mục 3.1 và 3.2). Mỗi ingest, normalizer,
// jobs ghi nhịp vào siem.instances mỗi 5 giây; ai cũng đếm các dòng có nhịp trong 15 giây gần nhất.
//
// Hai nơi dùng con số: hạn mức của một nguồn chia cho số ingest, và mức đầy của hàng đợi khi mất số đo Kafka nhân với số bên
// cùng ghi. Chỉ internal/app import gói này rồi trao cho target một hàm trả số, nên đường nhận log không biết PostgreSQL
// (F-20, INV-15): PostgreSQL chết thì con số đứng yên.
package live

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Target là loại tiến trình được đếm, cùng tên với -target.
type Target string

// Ba loại được đếm. api và event-sink không có: chưa ai cần số của chúng, và event-sink không nối PostgreSQL.
const (
	Ingest     Target = "ingest"
	Normalizer Target = "normalizer"
	Jobs       Target = "jobs"
)

// targets là số loại; order là thứ tự của chúng trong mọi mảng của gói, khớp với index.
const targets = 3

var order = [targets]Target{Ingest, Normalizer, Jobs}

const (
	// beatEvery là nhịp ghi và đếm. beatTimeout ngắn hơn nó, để một nhịp treo không lấn sang nhịp sau.
	beatEvery   = 5 * time.Second
	beatTimeout = 4 * time.Second
	// expiry là tuổi mà một nhịp không còn được đếm: ba nhịp, nên một nhịp lỡ không làm ai biến mất.
	expiry = 15 * time.Second
	// leaveTimeout là hạn xoá dòng của mình lúc tắt. Không kịp thì dòng tự hết hạn sau expiry.
	leaveTimeout = time.Second
)

// Config nói tiến trình này là ai.
type Config struct {
	Install uuid.UUID // để không đọc nhầm tệp, hay ghi nhầm database, của bản cài khác
	Dir     string    // state_dir, nơi giữ các số qua lần khởi động lại; rỗng là không giữ
	ID      uuid.UUID // sinh lại mỗi lần chạy
	Name    string    // tên cho người đọc (lease.Owner); lần chạy mới xoá dòng của lần chạy trước cùng tên
	Targets []Target  // những target tiến trình này chạy, ít nhất một
}

// Counter ghi nhịp của tiến trình này và giữ số bản đang sống của từng target. Live và Leave gọi được từ mọi goroutine; Run
// chỉ gọi một lần.
type Counter struct {
	cfg   Config
	me    row
	board board
	log   *slog.Logger

	n      [targets]atomic.Int64 // bản mà Live đọc; chỉ Run ghi, từ tally
	read   atomic.Int64          // lúc của nhịp thành công cuối, hay lúc tạo Counter: thời gian từ born, nanô giây
	born   time.Time
	leave  func()        // đóng leaving, một lần
	leaves chan struct{} // đóng khi tiến trình bắt đầu tắt

	// Các trường dưới chỉ goroutine của Run đụng tới.
	tally   tally
	joined  bool // đã có nhịp thành công đầu tiên
	failing bool // đã log PostgreSQL không trả lời
	unsaved bool // đã log lần ghi tệp hỏng
}

// New dựng Counter và đọc ngay tệp của lần chạy trước, nên Live có số dùng được trước khi Run chạy; chưa có tệp thì mọi số
// là 1. Không hỏi PostgreSQL: db chỉ được dùng từ Run, cần role siem_app, và vẫn thuộc về người gọi. db nên là pool riêng một
// kết nối, vì chờ kết nối sau một câu đọc dài là trễ nhịp, mà trễ nhịp là các bản kia đếm sai. Lỗi khi Config thiếu hay
// trùng số đo.
func New(cfg Config, db *pgxpool.Pool, log *slog.Logger, reg prometheus.Registerer) (*Counter, error) {
	return newCounter(cfg, postgres{pool: db, install: cfg.Install}, log, reg)
}

// newCounter là New nhận board, để test đưa vào một bảng giả.
func newCounter(cfg Config, b board, log *slog.Logger, reg prometheus.Registerer) (*Counter, error) {
	if len(cfg.Targets) == 0 || cfg.Name == "" {
		return nil, errors.New("live instance counter needs a name and at least one target")
	}
	c := &Counter{cfg: cfg, me: row{id: cfg.ID, name: cfg.Name}, board: b, log: log, born: time.Now(), leaves: make(chan struct{})}
	c.leave = sync.OnceFunc(func() { close(c.leaves) })
	for _, t := range cfg.Targets {
		if index(t) < 0 {
			return nil, fmt.Errorf("target %q is not counted", t)
		}
		c.me.targets = append(c.me.targets, string(t))
	}
	var err error
	if c.tally.n, err = loadCounts(cfg.Dir, cfg.Install); err != nil {
		log.Warn("live instance counts on disk are not usable, assuming one of each", logging.KeyError, err)
	}
	c.publish()
	return c, c.register(reg)
}

// register đăng ký hai số đo. Cả hai tính lúc Prometheus hỏi, nên siem_live_instances luôn đúng số mà Live đang trả.
func (c *Counter) register(reg prometheus.Registerer) error {
	collectors := []prometheus.Collector{prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "siem_live_read_age_seconds",
		Help: "Seconds since PostgreSQL last answered the heartbeat of this process; since start if it never did.",
	}, func() float64 { return (time.Since(c.born) - time.Duration(c.read.Load())).Seconds() })}
	for i, t := range order {
		collectors = append(collectors, prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name:        "siem_live_instances",
			Help:        "Running instances of a target, as this process counts them; quotas and queue limits use this number.",
			ConstLabels: prometheus.Labels{"target": string(t)},
		}, func() float64 { return float64(c.n[i].Load()) }))
	}
	for _, m := range collectors {
		if err := reg.Register(m); err != nil {
			return fmt.Errorf("register live instance metrics: %w", err)
		}
	}
	return nil
}

// index trả chỗ của t trong order, -1 khi t không được đếm. Là switch để Live không phải tra map ở mỗi yêu cầu.
func index(t Target) int {
	switch t {
	case Ingest:
		return 0
	case Normalizer:
		return 1
	case Jobs:
		return 2
	}
	return -1
}

// Live trả tổng số bản đang sống của các target ts, mỗi target ít nhất là 1 (target lạ cũng vậy). Chỉ đọc atomic: không chặn,
// không cấp phát, nên gọi được ở mỗi yêu cầu và khi đang giữ khoá khác.
func (c *Counter) Live(ts ...Target) int {
	sum := 0
	for _, t := range ts {
		n := 1
		if i := index(t); i >= 0 {
			n = int(c.n[i].Load())
		}
		sum += n
	}
	return sum
}

// Leave báo tiến trình bắt đầu tắt: Run bỏ nhịp đang dở, xoá dòng của mình rồi trả về, để các bản kia biết sớm hơn 15 giây.
// Live vẫn trả số cuối cùng. Không chặn, gọi nhiều lần được, kể cả trước Run.
func (c *Counter) Leave() { c.leave() }

// Run ghi nhịp và đếm ngay, rồi lại mỗi 5 giây, tới khi ctx huỷ hay Leave được gọi; trước khi trả về nó xoá dòng của mình,
// lâu nhất một giây. Luôn trả nil: PostgreSQL chết không được làm tiến trình chết. Chặn suốt đời tiến trình.
func (c *Counter) Run(ctx context.Context) error {
	beats, stop := context.WithCancel(ctx)
	watching := make(chan struct{})
	go func() { // Leave phải cắt được cả nhịp đang treo, không thì dòng chỉ bị xoá sau khi nhịp đó hết hạn
		defer close(watching)
		select {
		case <-c.leaves:
			stop()
		case <-beats.Done():
		}
	}()
	defer func() {
		stop()
		<-watching
	}()
	t := time.NewTicker(beatEvery)
	defer t.Stop()
	for {
		c.beat(beats)
		select {
		case <-beats.Done():
			c.depart(ctx)
			return nil
		case <-t.C:
		}
	}
}

// beat làm một nhịp: ghi, đếm, rồi đưa số mới cho Live. Nhịp hỏng thì số cũ giữ nguyên. Log một dòng khi PostgreSQL thôi trả
// lời và một dòng khi nó trả lời lại, không log từng nhịp. Nhịp bị cắt vì đang tắt thì không tính là hỏng.
func (c *Counter) beat(ctx context.Context) {
	beatCtx, cancel := context.WithTimeout(ctx, beatTimeout)
	defer cancel()
	now, counts, err := c.board.beat(beatCtx, c.me, !c.joined)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		c.tally.fail()
		if !c.failing {
			c.log.WarnContext(ctx, "cannot count running instances, keeping the last numbers", logging.KeyError, err)
		}
		c.failing = true
		return
	}
	if c.failing {
		c.log.InfoContext(ctx, "counting running instances again")
	}
	c.failing, c.joined = false, true
	c.read.Store(int64(time.Since(c.born)))
	old := c.tally.n
	c.tally.observe(now, counts)
	if c.tally.n == old {
		return
	}
	c.publish()
	for i, t := range order {
		if c.tally.n[i] != old[i] {
			c.log.InfoContext(ctx, "number of running instances changed",
				logging.KeyTarget, t, logging.KeyPrevious, old[i], logging.KeyCount, c.tally.n[i])
		}
	}
	c.save(ctx)
}

// publish đưa số của tally ra chỗ Live đọc.
func (c *Counter) publish() {
	for i, n := range c.tally.n {
		c.n[i].Store(int64(n))
	}
}

// save ghi các số xuống đĩa. Ghi hỏng chỉ log một lần: cái mất là lần bật sau, nếu đúng lúc PostgreSQL chết, phải đoán.
func (c *Counter) save(ctx context.Context) {
	err := saveCounts(c.cfg.Dir, c.cfg.Install, c.tally.n)
	if err != nil && !c.unsaved {
		c.log.WarnContext(ctx, "cannot save live instance counts", logging.KeyError, err)
	}
	c.unsaved = err != nil
}

// depart xoá dòng của tiến trình lúc tắt, với hạn riêng vì ctx có thể đã huỷ. Hỏng thì thôi: dòng tự hết hạn.
func (c *Counter) depart(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), leaveTimeout)
	defer cancel()
	if err := c.board.leave(ctx, c.me.id); err != nil && !c.failing {
		c.log.InfoContext(ctx, "could not remove the heartbeat, it expires by itself", logging.KeyError, err)
	}
}
