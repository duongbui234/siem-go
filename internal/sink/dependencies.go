package sink

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/duongbui234/mini-siem/internal/platform/errclass"
	"github.com/duongbui234/mini-siem/internal/platform/health"
	"github.com/duongbui234/mini-siem/internal/platform/logging"
	"github.com/duongbui234/mini-siem/internal/sink/writer"
)

// dependencies đổi lỗi tạm thời của ClickHouse và Kafka thành log theo sự cố (quy-tac-code mục 4)
// và trạng thái /readyz: sẵn sàng khi không phụ thuộc nào đang lỗi.
type dependencies struct {
	log      *slog.Logger
	trackers map[writer.Dependency]*errclass.OutageTracker

	// mu bảo vệ các trường dưới.
	mu    sync.Mutex
	probe *health.Probe
	down  map[writer.Dependency]bool
}

func newDependencies(log *slog.Logger) *dependencies {
	return &dependencies{
		log: log,
		trackers: map[writer.Dependency]*errclass.OutageTracker{
			writer.ClickHouse: errclass.NewOutageTracker(outageAfter),
			writer.Kafka:      errclass.NewOutageTracker(outageAfter),
		},
		down: map[writer.Dependency]bool{},
	}
}

// bind gắn probe của target và báo sẵn sàng: chưa biết phụ thuộc nào lỗi.
func (d *dependencies) bind(p *health.Probe) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.probe = p
	p.SetReady(true)
}

func (d *dependencies) set(dep writer.Dependency, down bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.down[dep] = down
	if d.probe != nil {
		d.probe.SetReady(!d.down[writer.ClickHouse] && !d.down[writer.Kafka])
	}
}

// failed ghi nhận một lần lỗi sẽ được thử lại sau retryIn.
func (d *dependencies) failed(ctx context.Context, dep writer.Dependency, err error, retryIn time.Duration) {
	o := d.trackers[dep].Failed(time.Now())
	d.set(dep, true)
	attrs := []any{
		logging.KeyDependency, string(dep), logging.KeyError, err,
		logging.KeyCount, o.Failures, logging.KeyDuration, o.Duration, logging.KeyRetryIn, retryIn,
	}
	if o.Prolonged {
		d.log.ErrorContext(ctx, "dependency unavailable for too long", attrs...)
		return
	}
	d.log.WarnContext(ctx, "dependency unavailable, retrying", attrs...)
}

// succeeded ghi nhận một lần gọi thành công; chỉ log khi nó kết thúc một sự cố.
func (d *dependencies) succeeded(ctx context.Context, dep writer.Dependency) {
	o, was := d.trackers[dep].Recovered(time.Now())
	if !was {
		return
	}
	d.set(dep, false)
	d.log.InfoContext(ctx, "dependency recovered", logging.KeyDependency, string(dep),
		logging.KeyCount, o.Failures, logging.KeyDuration, o.Duration)
}
