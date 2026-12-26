package notify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Chuông canh ở ngoài (LLD 06 mục 3.9). Mọi thứ khác trong gói này nói "có chuyện". Nhịp chuông nói điều ngược lại, "tôi còn báo được", và một dịch vụ ở ngoài lên tiếng khi không nghe thấy nó nữa: mất điện, máy treo, PostgreSQL chết, hay
// mọi kênh gửi cùng kẹt.

const (
	beatEvery = time.Minute
	// beatWatch là tuổi tối đa của lượt canh sự cố gần nhất: nó chạy 30 giây một lần, nên quá hai phút là nó đã dừng, hay PostgreSQL không ghi được.
	beatWatch = 2 * time.Minute
	// beatStuck là quãng một kênh hỏng được phép nợ tin trước khi bị coi là không còn báo được cho ai.
	beatStuck = 15 * time.Minute
)

// anyOpen hỏi còn kênh nào thông không: đang bật, và chưa hỏng hay chưa nợ tin nào già hơn $1. Chưa khai kênh nào thì không tính là kẹt: đó là lựa chọn của người vận hành, không phải chuyện vừa hỏng.
const anyOpen = `SELECT NOT EXISTS (SELECT FROM siem.notify_channels WHERE enabled) OR EXISTS (
    SELECT FROM siem.notify_channels AS c WHERE c.enabled AND (c.failures = 0 OR NOT EXISTS (
        SELECT FROM siem.outbox AS o WHERE o.channel_id = c.id AND o.sent_at IS NULL AND o.dropped_at IS NULL AND o.created_at < now() - $1::interval)))`

// Lý do ngừng nhịp. Người vận hành đọc chúng trong log, vì lúc đó không kênh nào mang chúng đi được.
var (
	errWatchStopped = errors.New("the issue watch has not finished a run for two minutes")
	errAllStuck     = errors.New("every channel has been failing for fifteen minutes")
)

// HeartbeatConfig là những gì nhịp chuông cần; mọi trường bắt buộc.
type HeartbeatConfig struct {
	URL logging.Secret // địa chỉ nhận nhịp; ai có nó thì giả được nhịp, nên nó là bí mật
	// Watch là tên việc canh sự cố trong siem.job_state.
	Watch string
	DB    DB
	Out   Outside
	Log   *slog.Logger
}

// Heartbeat gửi nhịp chuông.
type Heartbeat struct {
	cfg   HeartbeatConfig
	every time.Duration // beatEvery; test rút ngắn
	last  atomic.Int64  // giây Unix của nhịp gần nhất được nhận; 0 là chưa có
}

// NewHeartbeat kiểm địa chỉ và đăng ký số đo; chưa gửi gì. Lỗi không chép lại địa chỉ.
func NewHeartbeat(cfg HeartbeatConfig, reg prometheus.Registerer) (*Heartbeat, error) {
	if err := CheckHeartbeatURL(cfg.URL); err != nil {
		return nil, err
	}
	h := &Heartbeat{cfg: cfg, every: beatEvery}
	age := prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "siem_heartbeat_last_ok_age_seconds",
		Help: "Seconds since the outside watch last accepted a heartbeat; NaN until it accepts one.",
	}, func() float64 {
		at := h.last.Load()
		if at == 0 {
			return math.NaN()
		}
		return time.Since(time.Unix(at, 0)).Seconds()
	})
	if err := reg.Register(age); err != nil {
		return nil, fmt.Errorf("register heartbeat metrics: %w", err)
	}
	return h, nil
}

// CheckHeartbeatURL đòi một địa chỉ https có tên máy.
func CheckHeartbeatURL(address logging.Secret) error {
	if u, err := url.Parse(address.Reveal()); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return errors.New("want an https address, such as the ping URL given by Healthchecks.io")
	}
	return nil
}

// Run gửi một nhịp mỗi phút tới khi ctx huỷ. Không gửi được, hay không được phép gửi, thì im và log một lần khi lý do đổi: im chính là tín hiệu.
func (h *Heartbeat) Run(ctx context.Context) error {
	t := time.NewTicker(h.every)
	defer t.Stop()
	said := ""
	for {
		err := h.beat(ctx)
		if ctx.Err() != nil {
			return nil
		}
		why := ""
		if err != nil {
			why = beatKind(err)
		}
		switch {
		case why != "" && why != said:
			h.cfg.Log.WarnContext(ctx, "no heartbeat was sent, the outside watch will raise an alarm if this lasts", logging.KeyReason, why)
		case why == "" && said != "":
			h.cfg.Log.InfoContext(ctx, "heartbeat sent again")
		}
		said = why
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// beat gửi một nhịp nếu siem-go còn báo được cho người.
func (h *Heartbeat) beat(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	if err := h.canSpeak(ctx); err != nil {
		return err
	}
	// Thân rỗng, và không tiêu đề nào của riêng siem-go: bên ngoài chỉ biết địa chỉ IP này còn sống (T-11).
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.cfg.URL.Reveal(), http.NoBody)
	if err != nil {
		return errBadURL
	}
	resp, err := h.cfg.Out.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxReply))
	if resp.StatusCode/100 != 2 {
		return &statusError{code: resp.StatusCode}
	}
	h.last.Store(time.Now().Unix())
	return nil
}

// canSpeak trả nil khi siem-go còn báo được cho người: việc canh sự cố vừa chạy tốt, và có kênh còn thông. Việc canh ghi PostgreSQL ở mỗi lượt, nên nó cũng trả lời câu "PostgreSQL có ghi được không". Lượt tốt nằm ở tương lai, tức đồng hồ máy vừa bị
// chỉnh lùi, thì chưa nói lên điều gì.
func (h *Heartbeat) canSpeak(ctx context.Context) error {
	watch, err := lease.ReadStatus(ctx, h.cfg.DB, h.cfg.Watch)
	switch {
	case errors.Is(err, lease.ErrUnknownJob):
		return errWatchStopped
	case err != nil:
		return fmt.Errorf("ask whether the issue watch runs: %w", err)
	case watch.LastOK.IsZero() || watch.Age < 0 || watch.Age > beatWatch:
		return errWatchStopped
	}
	var open bool
	if err := h.cfg.DB.QueryRow(ctx, anyOpen, beatStuck).Scan(&open); err != nil {
		return fmt.Errorf("ask whether any channel works: %w", err)
	}
	if !open {
		return errAllStuck
	}
	return nil
}

// beatKind đổi lý do im thành một từ hay một câu cố định, không bao giờ có địa chỉ.
func beatKind(err error) string {
	if errors.Is(err, errWatchStopped) || errors.Is(err, errAllStuck) {
		return err.Error()
	}
	return errorKind(err)
}
