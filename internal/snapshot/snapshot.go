// Package snapshot giữ trong bộ nhớ cả một bảng cấu hình (nguồn, sau này parser và luật), làm mới nó
// theo phiên bản, từ chối bản trông như hỏng, và lưu bản đang giữ xuống đĩa để tiến trình khởi động
// được khi nơi giữ bảng đã chết (ADR-0023, LLD 03 mục 3.3).
//
// Gói không biết bảng chứa gì, không biết SQL hay PostgreSQL: bên có dữ liệu đưa vào một Loader.
package snapshot

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

const (
	// refreshEvery là nhịp hỏi phiên bản. Cộng roundTimeout thì một thay đổi có hiệu lực chậm nhất 9
	// giây, dưới hạn 10 giây của thu hồi (INV-09).
	refreshEvery = 5 * time.Second
	// roundTimeout là hạn của cả một lượt, gồm hỏi phiên bản và đọc bảng.
	roundTimeout = 4 * time.Second
	// fullReadEvery là khoảng lâu nhất giữa hai lần đọc trọn: sửa tay trong psql không tăng số phiên
	// bản, và đĩa hỏng cũng chỉ lộ ra khi ghi.
	fullReadEvery = time.Minute
	// staleAfter là tuổi mà từ đó việc không làm mới được thành báo động.
	staleAfter = 15 * time.Minute
	// alarmEvery là nhịp lặp nhiều nhất của một loại báo động.
	alarmEvery = time.Minute
)

// Meta là thông tin đọc trong cùng giao dịch với bảng.
type Meta struct {
	Install   uuid.UUID // mã bản cài giữ bảng
	Version   int64     // tăng ở mỗi lần ghi
	Confirmed int64     // phiên bản người vận hành đã xác nhận là đúng dù bảng nhỏ đi nhiều
}

// Loader lấy dữ liệu từ nơi bền. Hai hàm phải dừng khi ctx hết hạn.
type Loader[T any] interface {
	// Meta rẻ, được gọi mỗi 5 giây.
	Meta(ctx context.Context) (Meta, error)
	// Load trả cả bảng cùng Meta đọc tại đúng thời điểm đó.
	Load(ctx context.Context) (T, Meta, error)
}

// Size là số dòng của một phần trong bảng, và trần của phần đó.
type Size struct {
	Name string
	N    int
	Max  int
	// MayBeEmpty cho phần mà không có dòng nào là chuyện thường, như parser người dùng ở một bản cài chưa thêm cái nào.
	// Bản nhỏ đi quá nửa vẫn bị từ chối như mọi phần khác.
	MayBeEmpty bool
}

// Config là những gì một Holder cần.
type Config[T any] struct {
	Name    string    // tên bảng: tên tệp và nhãn của số đo, ví dụ "sources"
	Dir     string    // thư mục giữ tệp bản chụp (state_dir), riêng cho mỗi máy
	Install uuid.UUID // mã bản cài của tiến trình
	Loader  Loader[T]
	// Sizes trả cỡ từng phần, luôn cùng thứ tự: phần rỗng, vượt trần hay còn dưới một nửa bản đang
	// giữ làm cả bản bị từ chối.
	Sizes func(T) []Size
}

// state là một bản chụp đang giữ. Không sửa sau khi đưa vào con trỏ: đổi gì thì dựng cái mới.
type state[T any] struct {
	value     *T
	sizes     []Size
	version   int64
	confirmed time.Time // lần cuối nơi bền xác nhận bản này còn đúng
}

// Holder giữ bản chụp hiện tại của một bảng. Get, Ready, Loaded và Refresh gọi được từ nhiều
// goroutine; Run chạy đúng một lần và là goroutine duy nhất đổi bản chụp.
type Holder[T any] struct {
	cfg  Config[T]
	log  *slog.Logger
	path string // tệp bản chụp

	cur        atomic.Pointer[state[T]] // nil khi chưa có bản nào
	diskFailed atomic.Bool              // lần ghi đĩa gần nhất lỗi
	loaded     chan struct{}            // đóng khi có bản đầu tiên

	kick chan struct{} // có đệm 1: Refresh đánh thức Run
	done chan struct{} // đóng khi Run trả về

	mu      sync.Mutex // bảo vệ waiters
	waiters []chan error

	// Chỉ New và goroutine của Run đụng các trường dưới, nên không cần khoá.
	lastFull time.Time // lần đọc trọn gần nhất được nhận
	answered bool      // nơi bền đã trả lời với đúng mã bản cài ít nhất một lần
	alarmed  map[string]time.Time

	rejected      *prometheus.CounterVec
	refreshErrors prometheus.Counter
	diskErrors    prometheus.Counter
}

// New dựng Holder và đọc ngay bản chụp trên đĩa nếu có, để có dữ liệu trước cả khi nơi bền trả lời.
// Tệp thiếu là bình thường; tệp hỏng bị bỏ qua và báo động. Lỗi trả về khi tệp thuộc bản cài khác (cấu
// hình sai, không được chạy tiếp) hay khi không đăng ký được số đo.
func New[T any](cfg Config[T], log *slog.Logger, reg prometheus.Registerer) (*Holder[T], error) {
	labels := prometheus.Labels{"name": cfg.Name}
	h := &Holder[T]{
		cfg: cfg, log: log.With(logging.KeySnapshot, cfg.Name), path: filePath(cfg.Dir, cfg.Name),
		kick: make(chan struct{}, 1), done: make(chan struct{}), loaded: make(chan struct{}), alarmed: map[string]time.Time{},
		rejected: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_snapshot_rejected_total", Help: "Snapshots rejected, by reason.", ConstLabels: labels,
		}, []string{"reason"}),
		refreshErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "siem_snapshot_refresh_errors_total", Help: "Refresh rounds that could not read the source of truth.", ConstLabels: labels,
		}),
		diskErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "siem_snapshot_disk_errors_total", Help: "Failed writes or reads of the snapshot file.", ConstLabels: labels,
		}),
	}
	gauges := gauges[T]{
		h:       h,
		age:     prometheus.NewDesc("siem_snapshot_age_seconds", "Seconds since the source of truth last confirmed the snapshot.", nil, labels),
		version: prometheus.NewDesc("siem_snapshot_version", "Version of the snapshot being served.", nil, labels),
	}
	for _, c := range []prometheus.Collector{h.rejected, h.refreshErrors, h.diskErrors, gauges} {
		if err := reg.Register(c); err != nil {
			return nil, fmt.Errorf("register %s snapshot metrics: %w", cfg.Name, err)
		}
	}
	if err := h.restore(); err != nil {
		return nil, err
	}
	return h, nil
}

// gauges phát tuổi và phiên bản của bản đang giữ. Là Collector riêng để không phát gì khi chưa có bản
// nào, thay vì một số 0 trông như "vừa làm mới".
type gauges[T any] struct {
	h            *Holder[T]
	age, version *prometheus.Desc
}

// Describe thực hiện prometheus.Collector.
func (g gauges[T]) Describe(ch chan<- *prometheus.Desc) {
	ch <- g.age
	ch <- g.version
}

// Collect thực hiện prometheus.Collector.
func (g gauges[T]) Collect(ch chan<- prometheus.Metric) {
	s := g.h.cur.Load()
	if s == nil {
		return
	}
	ch <- prometheus.MustNewConstMetric(g.age, prometheus.GaugeValue, time.Since(s.confirmed).Seconds())
	ch <- prometheus.MustNewConstMetric(g.version, prometheus.GaugeValue, float64(s.version))
}

// Get trả bản chụp đang giữ và tuổi của nó, tính từ lần cuối nơi bền xác nhận. ok = false khi chưa có
// bản nào. Không khoá và không chặn, gọi ở đường nóng được. Người gọi không được sửa value: mọi người
// đọc dùng chung nó.
func (h *Holder[T]) Get() (value *T, age time.Duration, ok bool) {
	s := h.cur.Load()
	if s == nil {
		return nil, 0, false
	}
	return s.value, time.Since(s.confirmed), true
}

// Loaded trả kênh đóng khi có bản chụp đầu tiên, từ đĩa hay từ nơi bền; sau đó Get luôn có bản. Cho
// người dùng không được làm việc khi chưa có bảng, thay vì tự hỏi Get theo nhịp.
func (h *Holder[T]) Loaded() <-chan struct{} { return h.loaded }

// publish đưa s thành bản đang giữ. Chỉ New và goroutine của Run gọi nó, nên phép kiểm "đây là bản đầu
// tiên" không cần khoá.
func (h *Holder[T]) publish(s *state[T]) {
	first := h.cur.Load() == nil
	h.cur.Store(s)
	if first {
		close(h.loaded)
	}
}

// Ready báo đã có bản chụp và lần ghi đĩa gần nhất không lỗi. Đĩa hỏng vẫn phục vụ được, nhưng lần
// khởi động lại sau sẽ không còn bản chụp, nên /readyz phải nói ra.
func (h *Holder[T]) Ready() bool { return h.cur.Load() != nil && !h.diskFailed.Load() }

// errStopped là lỗi của Refresh khi Run đã dừng.
var errStopped = errors.New("snapshot: refresh loop has stopped")

// Refresh chờ một lượt đọc trọn BẮT ĐẦU SAU lời gọi, nên thay đổi đã commit trước lời gọi chắc chắn
// được thấy. Mọi người đang chờ được gộp vào một lượt. Trả lỗi của lượt đó (không đọc được, hay bản bị
// từ chối), lỗi của ctx, hoặc errStopped. Run chưa chạy thì chặn tới khi ctx hết hạn.
func (h *Holder[T]) Refresh(ctx context.Context) error {
	result := make(chan error, 1) // đệm 1: Run không bao giờ kẹt vì người gọi đã bỏ đi
	h.mu.Lock()
	h.waiters = append(h.waiters, result)
	h.mu.Unlock()
	select {
	case h.kick <- struct{}{}:
	default: // đã có tín hiệu đang chờ; lượt đó sẽ lấy cả người này
	}
	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-h.done:
		return errStopped
	}
}

// Run làm mới bản chụp ngay rồi mỗi 5 giây, hay sớm hơn khi có người gọi Refresh. Chặn tới khi ctx huỷ
// và khi đó trả nil. Trả lỗi chỉ khi câu trả lời đầu tiên của nơi bền thuộc bản cài khác.
func (h *Holder[T]) Run(ctx context.Context) error {
	defer close(h.done)
	ticker := time.NewTicker(refreshEvery)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := h.round(ctx); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		case <-h.kick:
		}
	}
	return nil
}

// round chạy một lượt trong hạn roundTimeout và trả lời những người đang chờ. Người đăng ký sau khi
// lượt đã bắt đầu đợi lượt kế tiếp. Chỉ trả lỗi khi tiến trình phải dừng.
func (h *Holder[T]) round(ctx context.Context) error {
	h.mu.Lock()
	waiters := h.waiters
	h.waiters = nil
	h.mu.Unlock()

	roundCtx, cancel := context.WithTimeout(ctx, roundTimeout)
	defer cancel()
	err := h.refresh(roundCtx, len(waiters) > 0)
	for _, w := range waiters {
		w <- err
	}
	if err == nil || ctx.Err() != nil { // đang tắt thì lỗi vì ctx huỷ không phải sự cố
		return nil
	}
	if _, wrongInstall := errors.AsType[*installError](err); wrongInstall && !h.answered {
		return fmt.Errorf("%s snapshot: %w", h.cfg.Name, err)
	}
	h.report(ctx, err)
	return nil
}

// refresh là một lượt: hỏi phiên bản, và đọc trọn khi phiên bản khác, khi đã quá fullReadEvery, hay khi
// force. Bản đọc được phải qua phép kiểm mới thay bản đang giữ.
func (h *Holder[T]) refresh(ctx context.Context, force bool) error {
	meta, err := h.cfg.Loader.Meta(ctx)
	if err != nil {
		return fmt.Errorf("read version: %w", err)
	}
	if err := h.checkInstall(meta); err != nil {
		return err
	}
	h.answered = true
	cur := h.cur.Load()
	if !force && cur != nil && meta.Version == cur.version && time.Since(h.lastFull) < fullReadEvery {
		h.publish(&state[T]{value: cur.value, sizes: cur.sizes, version: cur.version, confirmed: time.Now()})
		return nil
	}

	value, meta, err := h.cfg.Loader.Load(ctx)
	if err != nil {
		return fmt.Errorf("read table: %w", err)
	}
	if err := h.checkInstall(meta); err != nil {
		return err
	}
	sizes := h.cfg.Sizes(value)
	if err := checkLimits(sizes); err != nil {
		return err
	}
	if cur != nil && meta.Confirmed != meta.Version {
		if err := checkShrink(cur.sizes, sizes, meta.Version); err != nil {
			return err
		}
	}
	h.publish(&state[T]{value: &value, sizes: sizes, version: meta.Version, confirmed: time.Now()})
	h.lastFull = time.Now()
	h.persist(ctx, value, meta.Version)
	return nil
}

// installError là câu trả lời của một bản cài khác.
type installError struct{ got, want uuid.UUID }

// Error nêu cả hai mã để người vận hành biết bên nào cấu hình sai.
func (e *installError) Error() string {
	return fmt.Sprintf("the database belongs to install %s, this process is install %s", e.got, e.want)
}

// checkInstall so mã bản cài trong meta với mã của tiến trình.
func (h *Holder[T]) checkInstall(meta Meta) error {
	if meta.Install != h.cfg.Install {
		return &installError{got: meta.Install, want: h.cfg.Install}
	}
	return nil
}

// Lý do từ chối một bản chụp: giá trị của nhãn reason.
const (
	reasonEmpty    = "empty"
	reasonShrunk   = "shrunk"
	reasonTooLarge = "too_large"
	reasonInstall  = "install"
)

// rejectedError là bản đọc được nhưng không qua phép kiểm.
type rejectedError struct {
	reason string
	detail string
}

// Error nói phần nào sai thế nào.
func (e *rejectedError) Error() string { return "rejected: " + e.detail }

// checkLimits từ chối bản có phần vượt trần, hay rỗng mà phần đó không được rỗng. Rỗng không được nhận kể cả khi đã
// xác nhận: không lệnh nào xoá nguồn hay danh tính, nên rỗng luôn là hỏng (hoặc bản cài chưa có gì).
func checkLimits(sizes []Size) error {
	for _, s := range sizes {
		if s.N > s.Max {
			return &rejectedError{reason: reasonTooLarge, detail: fmt.Sprintf("%d %s, the limit is %d", s.N, s.Name, s.Max)}
		}
		if s.N == 0 && !s.MayBeEmpty {
			return &rejectedError{reason: reasonEmpty, detail: "there are no " + s.Name}
		}
	}
	return nil
}

// checkShrink từ chối bản có phần còn dưới một nửa bản đang giữ: trông giống xoá nhầm hơn là thay đổi
// thật (T-33). prev và next cùng thứ tự vì cùng do Sizes trả.
func checkShrink(prev, next []Size, version int64) error {
	for i, s := range next {
		if s.N*2 < prev[i].N {
			return &rejectedError{reason: reasonShrunk, detail: fmt.Sprintf(
				"%s went from %d to %d; if this is intended, run `siemctl source confirm` (version %d)", s.Name, prev[i].N, s.N, version)}
		}
	}
	return nil
}

// report đếm và ghi log lỗi của một lượt. Không đọc được nơi bền chỉ là cảnh báo, tới khi bản đang giữ
// quá cũ; bản bị từ chối là báo động ngay.
func (h *Holder[T]) report(ctx context.Context, err error) {
	reason := ""
	if r, ok := errors.AsType[*rejectedError](err); ok {
		reason = r.reason
	} else if _, ok := errors.AsType[*installError](err); ok {
		reason = reasonInstall
	}
	if reason == "" {
		h.refreshErrors.Inc()
		if h.due("refresh") {
			h.log.WarnContext(ctx, "cannot refresh snapshot", logging.KeyError, err)
		}
	} else {
		h.rejected.WithLabelValues(reason).Inc()
		if h.due(reason) {
			if h.cur.Load() == nil {
				// Bản cài chưa có nguồn hay chưa có token, chứng chỉ nào cũng đi nhánh này.
				h.log.ErrorContext(ctx, "snapshot rejected, nothing to serve yet", logging.KeyReason, reason, logging.KeyError, err)
			} else {
				h.log.ErrorContext(ctx, "snapshot rejected, keeping the one already held", logging.KeyReason, reason, logging.KeyError, err)
			}
		}
	}
	if _, age, ok := h.Get(); ok && age > staleAfter && h.due("stale") {
		h.log.ErrorContext(ctx, "snapshot is stale", logging.KeyDuration, age, logging.KeyError, err)
	}
}

// due báo đã tới lượt ghi một dòng báo động loại kind chưa, và nếu tới thì tính luôn là đã ghi: nhiều
// nhất mỗi alarmEvery một dòng cho mỗi loại, để sự cố kéo dài không làm đầy đĩa log.
func (h *Holder[T]) due(kind string) bool {
	if last, ok := h.alarmed[kind]; ok && time.Since(last) < alarmEvery {
		return false
	}
	h.alarmed[kind] = time.Now()
	return true
}
