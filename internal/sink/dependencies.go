package sink

import (
	"context"
	"log/slog"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/sink/writer"
)

// dependencies đổi lỗi tạm thời của ClickHouse và Kafka thành log theo sự cố (quy-tac-code mục 4)
// và trạng thái của từng hệ trong /readyz. Không đụng tới mã của /readyz: sink đang chờ kho vẫn
// đang làm đúng việc của nó.
type dependencies struct {
	log      *slog.Logger
	trackers map[writer.Dependency]*errclass.OutageTracker
	// probe đặt một lần ở bind, trước khi goroutine nào gọi failed hay succeeded.
	probe *health.Probe
}

// newDependencies tạo bộ theo dõi chưa gắn probe.
func newDependencies(log *slog.Logger) *dependencies {
	return &dependencies{
		log: log,
		trackers: map[writer.Dependency]*errclass.OutageTracker{
			writer.ClickHouse: errclass.NewOutageTracker(outageAfter),
			writer.Kafka:      errclass.NewOutageTracker(outageAfter),
		},
	}
}

// bind gắn probe của target và báo đã khởi động: kho chưa trả lời cũng là đã khởi động.
func (d *dependencies) bind(p *health.Probe) {
	d.probe = p
	p.SetReady(true)
}

// set ghi trạng thái của một hệ; chưa bind (test của riêng một hàm) thì không làm gì.
func (d *dependencies) set(dep writer.Dependency, up bool) {
	if d.probe != nil {
		d.probe.SetDependency(string(dep), up)
	}
}

// failed ghi nhận một lần lỗi sẽ được thử lại sau retryIn.
func (d *dependencies) failed(ctx context.Context, dep writer.Dependency, err error, retryIn time.Duration) {
	o := d.trackers[dep].Failed(time.Now())
	d.set(dep, false)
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
	d.set(dep, true) // cả lần đầu: hệ chỉ hiện trong /readyz sau khi được dùng
	o, was := d.trackers[dep].Recovered(time.Now())
	if !was {
		return
	}
	d.log.InfoContext(ctx, "dependency recovered", logging.KeyDependency, string(dep),
		logging.KeyCount, o.Failures, logging.KeyDuration, o.Duration)
}
