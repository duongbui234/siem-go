package lease

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Nhịp của vòng việc nền (LLD 05 mục 3.2).
const (
	tickEvery    = 5 * time.Second
	storeTimeout = 5 * time.Second
	outageAfter  = 5 * time.Minute // PostgreSQL im lâu hơn thế thì log ERROR, một lần cho mỗi sự cố
)

// Loại lỗi mà chính vòng việc nền ghi vào job_state.last_error; kho nào tự nói được loại lỗi của nó
// thì dùng loại đó. Chỉ loại, không bao giờ thông điệp: lỗi của kho có thể trích lại nội dung log (T-17).
const (
	kindUnavailable = "unavailable"
	kindError       = "error"
	kindLostLease   = "lost_lease"
	kindPanic       = "panic"
)

// Job là một việc nền chạy lặp lại trong target jobs.
type Job struct {
	Name   string        // khoá trong job_state: chữ thường và gạch nối, ví dụ "retention-check"
	Period time.Duration // chạy lại sau bao lâu kể từ lần tốt; cũng là số để báo "quá hạn"
	Retry  time.Duration // chờ bao lâu sau một lần lỗi; không dài hơn Period
	// Run làm một lượt. ctx bị huỷ khi mất quyền hay khi tiến trình tắt, và Run phải về ngay lúc đó.
	// Mọi lần ghi trạng thái đi qua h.Tx. Lỗi trả về được log và đổi thành loại lỗi, nên không được
	// chứa nội dung log. Panic được bắt và tính như một lần sập.
	Run func(ctx context.Context, h *Held) (Outcome, error)
	// Observe, nếu có, được gọi mỗi nhịp với trạng thái đang lưu của việc, ở mọi bản jobs. Việc nào có số đo
	// của riêng nó thì đặt ở đây chứ không đặt trong Run: bản không giữ quyền, hay vừa khởi động lại, cũng
	// phải xuất đúng con số của lượt cuối. Phải về ngay.
	Observe func(Status)
}

// Outcome là kết quả một lượt tốt.
type Outcome struct {
	Report   any       // báo cáo của việc, mã hoá JSON vào job_state.detail; nil là không có
	Problems []Problem // sự cố đang đúng lúc này; rỗng nghĩa là mọi sự cố cũ đã hết
	Again    bool      // còn việc dở: chạy tiếp ngay thay vì chờ hết chu kỳ
}

// RunnerConfig là những gì vòng việc nền cần. Mọi trường bắt buộc, trừ Reclaim và Verify.
type RunnerConfig struct {
	DB    DB     // pool đăng nhập bằng siem_app; dùng từ nhiều goroutine
	Owner string // tên của tiến trình này trong lease_owner, từ hàm Owner
	// Reclaim: Owner là tên cố định (khoá instance), nên quyền còn hạn mang tên đó là của tiến trình
	// trước đã chết; bỏ hạn chúng một lần trước khi nhận việc.
	Reclaim bool
	Jobs    []Job
	Log     *slog.Logger
	// Verify được gọi tới khi thành công, trước khi database bị ghi gì. Lỗi tạm thời thì thử lại ở nhịp
	// sau, lỗi khác làm Run trả về. nil: không kiểm.
	Verify func(context.Context) error
}

// Runner chạy các việc nền. Nhiều bản cùng chạy được: quyền ở PostgreSQL giữ cho mỗi lượt của một việc
// chỉ một bản làm.
type Runner struct {
	cfg     RunnerConfig
	tick    time.Duration // tickEvery; test rút ngắn
	outage  *errclass.OutageTracker
	runs    *prometheus.CounterVec
	seconds *prometheus.HistogramVec
	age     *prometheus.GaugeVec
}

// NewRunner kiểm cấu hình và đăng ký số đo vào reg; chưa đụng tới PostgreSQL.
func NewRunner(cfg RunnerConfig, reg prometheus.Registerer) (*Runner, error) {
	seen := map[string]bool{}
	for _, j := range cfg.Jobs {
		switch {
		case j.Name == "" || j.Period <= 0 || j.Retry <= 0 || j.Run == nil:
			return nil, fmt.Errorf("background job %q needs a name, a period, a retry delay and a function", j.Name)
		case j.Retry > j.Period:
			return nil, fmt.Errorf("background job %q waits %s after a failure, longer than its period %s", j.Name, j.Retry, j.Period)
		case seen[j.Name]:
			return nil, fmt.Errorf("background job %q is registered twice", j.Name)
		}
		seen[j.Name] = true
	}
	r := &Runner{
		cfg: cfg, tick: tickEvery, outage: errclass.NewOutageTracker(outageAfter),
		runs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_job_runs_total",
			Help: "Background job runs finished by this process, by result.",
		}, []string{"job", "result"}),
		seconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "siem_job_run_seconds",
			Help: "Duration of background job runs, from acquiring the lease to releasing it.",
			// Kiểm hạn giữ mất vài mili giây; xuất bù cả ngày mất hàng chục phút.
			Buckets: prometheus.ExponentialBuckets(0.05, 4, 10),
		}, []string{"job"}),
		age: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "siem_job_last_ok_age_seconds",
			Help: "Seconds since a background job last succeeded on any instance, or since it was first registered.",
		}, []string{"job"}),
	}
	var errs []error
	for _, c := range []prometheus.Collector{r.runs, r.seconds, r.age} {
		errs = append(errs, reg.Register(c))
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("register background job metrics: %w", err)
	}
	return r, nil
}

// Run chạy các việc tới khi ctx huỷ. Mỗi việc một goroutine, nên một việc chạy lâu không chặn việc khác;
// thêm một goroutine đo tuổi của lần chạy tốt, tách riêng để một việc bị kẹt vẫn bị thấy. Lúc tắt, mọi
// lượt đang chạy bị huỷ và nhả quyền rồi Run mới về. Chỉ trả lỗi khi Verify từ chối database, hay
// database chưa có bảng job_state.
func (r *Runner) Run(ctx context.Context) error {
	for ready := false; !ready; {
		var err error
		if ready, err = r.prepare(ctx); err != nil {
			return err
		}
		if !ready && !r.wait(ctx) {
			return nil
		}
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for r.observe(ctx); r.wait(ctx); {
			r.observe(ctx)
		}
	})
	for _, j := range r.cfg.Jobs {
		wg.Go(func() { r.loop(ctx, j) })
	}
	wg.Wait()
	return nil
}

// wait chờ một nhịp; false khi ctx huỷ.
func (r *Runner) wait(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(r.tick):
		return true
	}
}

// prepare kiểm database, bỏ hạn quyền của tiến trình trước cùng tên và đăng ký các việc. ready = false mà
// không lỗi là PostgreSQL chưa trả lời, hay đang tắt: gọi lại ở nhịp sau.
func (r *Runner) prepare(ctx context.Context) (ready bool, err error) {
	pctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	err = func() error {
		if r.cfg.Verify != nil {
			if err := r.cfg.Verify(pctx); err != nil {
				return err
			}
		}
		names := make([]string, len(r.cfg.Jobs))
		for i, j := range r.cfg.Jobs {
			names[i] = j.Name
			if _, err := r.cfg.DB.Exec(pctx, registerJob, j.Name, j.Period); err != nil {
				return fmt.Errorf("register job %s: %w", j.Name, err)
			}
		}
		if !r.cfg.Reclaim {
			return nil
		}
		tag, err := r.cfg.DB.Exec(pctx, expireOwnedJobs, r.cfg.Owner, names)
		if err != nil {
			return fmt.Errorf("reclaim job leases: %w", err)
		}
		if n := tag.RowsAffected(); n > 0 {
			r.cfg.Log.InfoContext(ctx, "reclaimed job leases left by the previous process of this instance", logging.KeyCount, n)
		}
		return nil
	}()
	switch {
	case err == nil:
		r.storeUp(ctx)
		return true, nil
	case ctx.Err() != nil:
		return false, nil
	case errclass.Of(err) == errclass.Transient:
		r.storeDown(ctx, err)
		return false, nil
	default:
		return false, err
	}
}

// observe đọc trạng thái mọi việc cho số đo. Mọi bản đều xuất, kể cả bản không giữ quyền nào, để một việc
// không ai chạy vẫn thấy được. Đây cũng là chỗ duy nhất log PostgreSQL đang chết: mỗi việc tự log thì một
// sự cố thành một dòng cho mỗi việc ở mỗi nhịp.
func (r *Runner) observe(ctx context.Context) {
	octx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	for _, j := range r.cfg.Jobs {
		s, err := ReadStatus(octx, r.cfg.DB, j.Name)
		if err != nil {
			if ctx.Err() == nil {
				r.storeDown(ctx, err)
			}
			return
		}
		r.age.WithLabelValues(j.Name).Set(s.Age.Seconds())
		if j.Observe != nil {
			j.Observe(s)
		}
	}
	r.storeUp(ctx)
}

// storeDown log một lần PostgreSQL không trả lời, theo sự cố chứ không theo từng lần (quy-tac-code mục 4): WARN mỗi nhịp, và đúng một
// ERROR khi đã quá outageAfter.
func (r *Runner) storeDown(ctx context.Context, err error) {
	o := r.outage.Failed(time.Now())
	log := r.cfg.Log.With(logging.KeyError, err, logging.KeyCount, o.Failures, logging.KeyDuration, o.Duration, logging.KeyRetryIn, r.tick)
	if o.Prolonged {
		log.ErrorContext(ctx, "background job store unavailable for too long")
		return
	}
	log.WarnContext(ctx, "background job store unavailable, retrying")
}

// storeUp log khi PostgreSQL vừa trả lời lại sau một sự cố.
func (r *Runner) storeUp(ctx context.Context) {
	if o, was := r.outage.Recovered(time.Now()); was {
		r.cfg.Log.InfoContext(ctx, "background job store is back", logging.KeyCount, o.Failures, logging.KeyDuration, o.Duration)
	}
}

// ending là cách một lượt kết thúc, giữ lại được để ghi lại ở nhịp sau khi PostgreSQL đang chết.
type ending struct {
	epoch   int64
	request *string       // yêu cầu mà lượt này đã nhận
	next    time.Duration // bao lâu nữa thì việc tới hạn lại
	ok      bool
	crash   bool    // panic: giữ dấu "đang chạy" để lần sau lùi
	kind    *string // loại lỗi; nil khi tốt, hay khi bị ngắt vì tắt (giữ lỗi đang ghi)
	detail  []byte  // JSON của cột detail khi tốt
}

// loop chạy một việc tới khi ctx huỷ. Tuần tự nên không cần khoá: một lượt xong và ghi được kết quả rồi
// mới nhận lượt kế. Kết quả chưa ghi được thì giữ lại và thử lại ở nhịp sau, vì bỏ nó đi là để lại dấu
// "đang chạy", và lần nhận sau sẽ tính một lần PostgreSQL chết thành một lần việc làm sập tiến trình.
func (r *Runner) loop(ctx context.Context, job Job) {
	log := r.cfg.Log.With(logging.KeyJob, job.Name)
	var owed *ending
	for ctx.Err() == nil {
		if owed != nil {
			if owed = r.settle(ctx, log, job, owed); owed == nil {
				continue
			}
		} else if g, sent, ok := r.acquire(ctx, log, job); ok {
			end := r.run(ctx, log.With(logging.KeyEpoch, g.epoch), job, g, sent)
			if owed = r.settle(ctx, log, job, end); owed == nil && end.next == 0 && end.ok {
				continue // còn việc dở
			}
		}
		if !r.wait(ctx) {
			return
		}
	}
}

// acquire thử nhận quyền chạy job. sent là giờ lấy trước khi hỏi: hạn 25 giây của Keep tính từ lúc sớm
// nhất quyền có thể đã được cấp.
func (r *Runner) acquire(ctx context.Context, log *slog.Logger, job Job) (g grant, sent time.Time, ok bool) {
	actx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	sent = time.Now()
	g, ok, err := acquire(actx, r.cfg.DB, job.Name, r.cfg.Owner)
	switch {
	case err == nil:
	case ctx.Err() != nil || errclass.Of(err) == errclass.Transient: // observe đã log PostgreSQL chết
	default:
		log.ErrorContext(ctx, "could not take a background job", logging.KeyError, err)
	}
	if ok && g.crashed {
		log.WarnContext(ctx, "background job stopped mid-run last time, running it again", logging.KeyCrashes, g.crashes)
	}
	return g, sent, ok
}

// run làm một lượt trong lúc quyền được gia hạn, đếm nó, và trả cách nó kết thúc. Không ghi gì vào
// job_state: settle làm việc đó.
func (r *Runner) run(ctx context.Context, log *slog.Logger, job Job, g grant, sent time.Time) (end *ending) {
	end = &ending{epoch: g.epoch, request: g.request, next: job.Retry}
	held, stop := Keep(ctx, sent, func(ctx context.Context) (bool, error) {
		tag, err := r.cfg.DB.Exec(ctx, renewJob, job.Name, g.epoch, r.cfg.Owner)
		if err != nil {
			return false, err
		}
		return tag.RowsAffected() == 1, nil
	})
	defer stop()
	result := ""
	defer func() {
		// Chỗ duy nhất có recover: một việc panic không được giết các luật và các việc khác. Log kiểu và
		// stack, không bao giờ giá trị của panic: nó có thể là một mảnh nội dung log (T-17).
		if p := recover(); p != nil {
			result, end.crash, end.kind = kindPanic, true, new(kindPanic)
			log.ErrorContext(ctx, "background job panicked", logging.KeyPanicType, fmt.Sprintf("%T", p), logging.KeyStack, string(debug.Stack()))
		}
		r.seconds.WithLabelValues(job.Name).Observe(time.Since(sent).Seconds())
		if result != "" {
			r.runs.WithLabelValues(job.Name, result).Inc()
		}
	}()

	h := &Held{db: r.cfg.DB, job: job.Name, epoch: g.epoch}
	if g.request != nil {
		h.Request = json.RawMessage(*g.request)
	}
	out, err := job.Run(held, h)
	stop() // trước câu ghi cuối, vì câu đó tự nhả quyền; từ đây thế hệ trong WHERE là thứ canh
	if lost := Lost(held); lost != nil {
		err = lost
	}
	if err == nil {
		end.detail, err = json.Marshal(detail{Report: out.Report, Problems: out.Problems})
	}
	switch {
	case err == nil:
		result, end.ok, end.next = "ok", true, job.Period
		if out.Again {
			end.next = 0
		}
		log.DebugContext(ctx, "background job done", logging.KeyDuration, time.Since(sent), logging.KeyCount, len(out.Problems))
	case errors.Is(err, ErrLost), errors.Is(err, ErrExpired):
		result, end.kind = kindLostLease, new(kindLostLease)
		log.WarnContext(ctx, "background job stopped", logging.KeyError, err)
	case ctx.Err() != nil:
		end.next = 0 // đang tắt: bản khác chạy được ngay, không đếm là một lần hỏng
	default:
		result, end.kind = kindError, new(kindOf(err))
		log.WarnContext(ctx, "background job failed", logging.KeyError, err, logging.KeyRetryIn, job.Retry)
	}
	return end
}

// settle ghi cách kết thúc của một lượt vào job_state và nhả quyền. Trả nil khi xong, kể cả khi quyền đã
// sang bản khác (câu ghi không trúng dòng nào); trả lại end khi PostgreSQL không trả lời. Context không
// bị huỷ theo ctx, để lúc tắt vẫn nhả được quyền.
func (r *Runner) settle(ctx context.Context, log *slog.Logger, job Job, end *ending) *ending {
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
	defer cancel()
	var err error
	switch {
	case end.ok:
		_, err = r.cfg.DB.Exec(sctx, finishJob, job.Name, end.epoch, end.request, end.next, string(end.detail))
	case end.crash:
		_, err = r.cfg.DB.Exec(sctx, crashJob, job.Name, end.epoch, end.kind)
	default:
		_, err = r.cfg.DB.Exec(sctx, failJob, job.Name, end.epoch, end.request, end.next, end.kind)
	}
	switch {
	case err == nil:
		return nil
	case errclass.Of(err) == errclass.Transient:
		log.WarnContext(ctx, "could not record the result of a background job, retrying", logging.KeyError, err)
		return end
	default:
		// Câu ghi bị từ chối: làm lại y hệt cũng vậy. Bỏ kết quả; quyền tự hết hạn rồi việc được chạy lại
		// có lùi, đúng như một lần sập.
		log.ErrorContext(ctx, "could not record the result of a background job", logging.KeyError, err)
		return nil
	}
}

// kindOf đổi lỗi thành loại lỗi cho last_error. Kho tự nói được loại của nó (chquery: network,
// authentication_failed…) thì dùng loại đó; kho phải giữ tập loại đóng.
func kindOf(err error) string {
	if k, ok := errors.AsType[interface {
		error
		Kind() string
	}](err); ok && k.Kind() != "" {
		return k.Kind()
	}
	if errclass.Of(err) == errclass.Transient {
		return kindUnavailable
	}
	return kindError
}
