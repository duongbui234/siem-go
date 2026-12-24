package detect

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Nhịp và hạn của vòng lập lịch (LLD 04 mục 3.8). Quyền ở kho sống 30 giây (trong câu SQL), gia hạn
// mỗi 10 giây, và lần chạy tự dừng sau 25 giây không gia hạn được: dừng trước khi bản khác nhận.
const (
	tickEvery      = 5 * time.Second
	renewEvery     = 10 * time.Second
	leaseValid     = 25 * time.Second
	storeTimeout   = 5 * time.Second
	commitTimeout  = 30 * time.Second // lần ghi có thể mang hàng nghìn cảnh báo; dòng luật đã khoá
	releaseTimeout = 5 * time.Second
	maxRuns        = 4 // số luật chạy cùng lúc trong một tiến trình
)

// Lý do một lần chạy bị huỷ, đọc bằng context.Cause.
var (
	// ErrLeaseLost: quyền đã sang bản khác.
	ErrLeaseLost = errors.New("lease lost to another owner")
	// ErrLeaseExpired: quá lâu không gia hạn được, nên không còn chắc mình giữ quyền.
	ErrLeaseExpired = errors.New("lease could not be renewed in time")
)

// Loại lỗi ghi vào rule_state.last_error. Chỉ loại, không bao giờ thông điệp: lỗi của kho có thể
// trích lại nội dung log (T-17).
const (
	kindUnavailable = "unavailable"
	kindError       = "error"
)

// Result là thứ một lần tính muốn ghi, cùng một giao dịch với việc dời mốc.
type Result struct {
	// CoveredUntil là mốc mới theo ingest_time. Vòng lập lịch không bao giờ để mốc lùi.
	CoveredUntil time.Time
	Firings      []alert.Firing // cảnh báo của mọi cửa sổ đã tính
	Gaps         []Gap          // những đoạn lần chạy này không xét được
}

// Evaluator làm phần việc của một lần chạy, giữa lúc đánh dấu và lúc ghi. Nó được gọi đồng thời cho
// các luật khác nhau và phải trả về ngay khi ctx huỷ.
type Evaluator interface {
	// Evaluate tính luật r từ mốc mark tới giờ now của PostgreSQL.
	Evaluate(ctx context.Context, r Rule, mark, now time.Time) (Result, error)
}

// SchedulerConfig là những gì một vòng lập lịch cần. Rules, Store, Evaluator, Owner và Log bắt buộc.
type SchedulerConfig struct {
	Rules     []Rule // cả luật paused; chúng không được đăng ký hay chạy
	Store     StateStore
	Evaluator Evaluator
	Owner     string // tên của tiến trình này trong lease_owner
	Log       *slog.Logger
	// Verify được gọi tới khi nó thành công, trước khi kho bị ghi gì. Lỗi tạm thời thì thử lại ở
	// nhịp sau, lỗi khác làm Run trả về. nil: không kiểm.
	Verify func(context.Context) error
	// Report nhận trạng thái PostgreSQL theo từng nhịp. nil: không báo.
	Report func(up bool)
	// Metrics nhận số đo. nil: đo mà không đăng ký ở đâu.
	Metrics *Metrics
}

// Scheduler nhận quyền từng luật, chạy nó và nhả quyền. Mọi trạng thái dưới đây chỉ goroutine của
// Run đụng tới; goroutine chạy luật báo về qua kênh, nên không cần khoá.
type Scheduler struct {
	cfg   SchedulerConfig
	rules map[string]Rule // luật đang chạy (không paused), theo mã
	refs  []RuleRef       // cùng các luật đó, theo thứ tự tệp, cho câu nhận quyền

	verified    bool
	registered  map[string]bool
	running     int
	suspectBusy bool      // đang chạy một luật nghi: không nhận thêm gì (ADR-0041)
	pending     []release // quyền chưa trả được, thử lại ở nhịp sau
}

// release là một lần trả quyền: giữ lại được để thử lại khi PostgreSQL đang chết.
type release struct {
	lease     Lease
	next      time.Duration // bao lâu nữa luật tới hạn lại
	lastError string        // rỗng: giữ nguyên lỗi đang ghi
}

// kindedError là lỗi của kho sự kiện tự nói được loại của nó (network, authentication_failed…), dùng
// làm nhãn metric. Kho phải giữ tập loại đóng. Lỗi của PostgreSQL không có phương thức này.
type kindedError interface {
	error
	Kind() string
}

// finished là báo cáo của một goroutine chạy luật khi nó xong.
type finished struct {
	suspect    bool
	unreleased *release // khác nil: trả quyền không được
}

// NewScheduler tạo vòng lập lịch; chưa đụng tới kho.
func NewScheduler(cfg SchedulerConfig) *Scheduler {
	if cfg.Metrics == nil {
		cfg.Metrics, _ = NewMetrics(nil) // không đăng ký nên không lỗi được
	}
	s := &Scheduler{cfg: cfg, rules: map[string]Rule{}, registered: map[string]bool{}}
	for _, r := range cfg.Rules {
		if r.Paused {
			continue
		}
		s.rules[r.ID] = r
		s.refs = append(s.refs, RuleRef{ID: r.ID, Version: r.Version})
	}
	return s
}

// Run lập lịch tới khi ctx huỷ: mỗi 5 giây một nhịp, nhịp đầu ngay lập tức. Lúc tắt nó huỷ mọi lần
// chạy, chờ chúng trả quyền rồi mới về, nên không goroutine nào sống quá Run. Chỉ trả lỗi khi
// Verify từ chối database.
func (s *Scheduler) Run(ctx context.Context) error {
	runCtx, stopRuns := context.WithCancel(ctx)
	defer stopRuns()
	// Đệm đủ maxRuns: goroutine chạy luật không bao giờ chặn khi báo xong.
	done := make(chan finished, maxRuns)
	drain := func() {
		stopRuns()
		for s.running > 0 {
			s.settle(<-done)
		}
	}
	ticker := time.NewTicker(tickEvery)
	defer ticker.Stop()
	for {
		if err := s.tick(runCtx, done); err != nil {
			drain()
			return err
		}
		// Chờ tới nhịp sau; giữa chừng chỉ ghi nhận các lần chạy xong.
		for waiting := true; waiting; {
			select {
			case <-ctx.Done():
				drain()
				return nil
			case f := <-done:
				s.settle(f)
			case <-ticker.C:
				waiting = false
			}
		}
	}
}

// settle ghi nhận một lần chạy đã xong.
func (s *Scheduler) settle(f finished) {
	s.running--
	if f.suspect {
		s.suspectBusy = false
	}
	if f.unreleased != nil {
		s.pending = append(s.pending, *f.unreleased)
	}
}

// tick làm một nhịp: kiểm database, trả nốt quyền còn nợ, đăng ký luật mới, đo tuổi mốc, rồi nhận
// thêm việc. Lỗi kho chỉ được log và báo, nhịp sau làm lại; chỉ lỗi của Verify mới trả ra.
func (s *Scheduler) tick(ctx context.Context, done chan<- finished) error {
	if !s.verified {
		if s.cfg.Verify != nil {
			vctx, cancel := context.WithTimeout(ctx, storeTimeout)
			err := s.cfg.Verify(vctx)
			cancel()
			if err != nil {
				if ctx.Err() == nil && errclass.Of(err) != errclass.Transient {
					return err
				}
				s.failed(ctx, err)
				return nil
			}
		}
		s.verified = true
	}
	for _, step := range []func(context.Context) error{s.releasePending, s.register, s.observe} {
		if err := step(ctx); err != nil {
			s.failed(ctx, err)
			return nil
		}
	}
	if err := s.acquire(ctx, done); err != nil {
		s.failed(ctx, err)
		return nil
	}
	s.report(true)
	return nil
}

// failed log và báo một lỗi kho của nhịp. Đang tắt thì lỗi là do tắt, không phải do kho.
func (s *Scheduler) failed(ctx context.Context, err error) {
	switch {
	case ctx.Err() != nil:
	case errclass.Of(err) == errclass.Transient:
		s.report(false)
		s.cfg.Log.WarnContext(ctx, "rule state store unavailable", logging.KeyError, err)
	default:
		s.cfg.Log.ErrorContext(ctx, "rule scheduling failed", logging.KeyError, err)
	}
}

// report gọi Report nếu có.
func (s *Scheduler) report(up bool) {
	if s.cfg.Report != nil {
		s.cfg.Report(up)
	}
}

// releasePending trả các quyền mà lúc chạy xong không trả được. Không trả thì dấu "đang chạy" còn
// lại, và lần nhận sau sẽ tính một lần PostgreSQL chết thành một lần luật làm sập tiến trình. Quyền
// đã sang bản khác thì câu trả quyền không trúng dòng nào.
func (s *Scheduler) releasePending(ctx context.Context) error {
	for len(s.pending) > 0 {
		r := s.pending[0]
		rctx, cancel := context.WithTimeout(ctx, releaseTimeout)
		err := s.cfg.Store.Release(rctx, r.lease, r.next, r.lastError)
		cancel()
		if err != nil {
			return err
		}
		s.pending = s.pending[1:]
	}
	return nil
}

// register ghi vào rule_state những luật chưa ghi, mỗi luật một lần trong đời tiến trình.
func (s *Scheduler) register(ctx context.Context) error {
	for _, ref := range s.refs {
		if s.registered[ref.ID] {
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, storeTimeout)
		stored, err := s.cfg.Store.Register(rctx, ref)
		cancel()
		if err != nil {
			return err
		}
		s.registered[ref.ID] = true
		if stored > ref.Version {
			// Bản này cầm tệp cũ: nó không chạy luật đó, và người vận hành cần biết.
			s.cfg.Log.WarnContext(ctx, "rule skipped: a newer version is registered", logging.KeyRule, ref.ID,
				logging.KeyVersion, ref.Version, logging.KeyStored, stored)
		}
	}
	return nil
}

// observe đọc tuổi mốc của mọi luật đang chạy cho metric. Mọi bản đều xuất, kể cả bản không giữ
// quyền nào, để một mốc đứng yên vẫn thấy được.
func (s *Scheduler) observe(ctx context.Context) error {
	ids := make([]string, len(s.refs))
	for i, ref := range s.refs {
		ids[i] = ref.ID
	}
	octx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	ages, err := s.cfg.Store.Marks(octx, ids)
	if err != nil {
		return err
	}
	for id, age := range ages {
		s.cfg.Metrics.markAge.WithLabelValues(id).Set(age.Seconds())
	}
	return nil
}

// acquire nhận thêm luật tới hạn. Có luật nghi chờ thì không nhận gì cho tới khi mọi lần chạy đang
// bay xong, rồi chạy riêng nó (ADR-0041): nếu nó làm sập tiến trình thì không luật lành nào bị lây.
func (s *Scheduler) acquire(ctx context.Context, done chan<- finished) error {
	free := maxRuns - s.running
	if s.suspectBusy || free == 0 || len(s.refs) == 0 {
		return nil
	}
	actx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	due, err := s.cfg.Store.SuspectDue(actx, s.refs)
	if err != nil {
		return err
	}
	// Lấy giờ trước khi hỏi: hạn 25 giây tính từ lúc sớm nhất quyền có thể đã được cấp.
	sent := time.Now()
	if due {
		if s.running > 0 {
			return nil
		}
		l, ok, err := s.cfg.Store.AcquireSuspect(actx, s.cfg.Owner, s.refs)
		if err != nil || !ok {
			return err
		}
		s.suspectBusy = true
		s.start(ctx, l, sent, true, done)
		return nil
	}
	leases, err := s.cfg.Store.Acquire(actx, s.cfg.Owner, s.refs, free)
	if err != nil {
		return err
	}
	for _, l := range leases {
		s.start(ctx, l, sent, false, done)
	}
	return nil
}

// start chạy một lần chạy trên goroutine riêng; nó báo về done đúng một lần.
func (s *Scheduler) start(ctx context.Context, l Lease, acquired time.Time, suspect bool, done chan<- finished) {
	s.running++
	rule := s.rules[l.RuleID]
	go func() {
		done <- finished{suspect: suspect, unreleased: s.run(ctx, rule, l, acquired)}
	}()
}

// run là một lần chạy trọn vẹn. Chạy tốt thì chính câu ghi mốc nhả quyền. Hỏng hay bị huỷ thì trả
// quyền riêng, bằng context không bị huỷ theo ctx để lúc tắt vẫn trả được; trả không được thì trả
// về lần trả đó cho nhịp sau.
func (s *Scheduler) run(ctx context.Context, rule Rule, l Lease, acquired time.Time) *release {
	log := s.cfg.Log.With(logging.KeyRule, l.RuleID, logging.KeyEpoch, l.Epoch)
	err := s.attempt(ctx, log, rule, l, acquired)
	s.cfg.Metrics.duration.WithLabelValues(l.RuleID).Observe(time.Since(acquired).Seconds())
	if err == nil {
		s.cfg.Metrics.runs.WithLabelValues(l.RuleID, resultOK).Inc()
		log.DebugContext(ctx, "rule run committed", logging.KeyDuration, time.Since(acquired))
		return nil
	}
	r, result := release{lease: l}, resultError
	switch {
	case errors.Is(err, ErrLeaseLost):
		s.cfg.Metrics.runs.WithLabelValues(l.RuleID, resultLostLease).Inc()
		log.WarnContext(ctx, "rule run stopped", logging.KeyError, err)
		return nil // dòng là của chủ mới
	case ctx.Err() != nil:
		// Tắt êm: chạy được ngay ở bản khác, không ghi lỗi nào và không đếm là một lần hỏng.
		result = ""
	case errors.Is(err, ErrClockSkew):
		r.next, r.lastError, result = min(rule.Every, time.Minute), resultClockSkew, resultClockSkew
		log.ErrorContext(ctx, "rule run skipped: fix the clock", logging.KeyError, err, logging.KeyRetryIn, r.next)
	case errors.Is(err, ErrLeaseExpired):
		r.next, r.lastError, result = min(rule.Every, time.Minute), kindUnavailable, resultLostLease
		log.WarnContext(ctx, "rule run failed, retrying", logging.KeyError, err, logging.KeyRetryIn, r.next)
	case errclass.Of(err) == errclass.Transient:
		r.next, r.lastError = min(rule.Every, time.Minute), kindUnavailable
		log.WarnContext(ctx, "rule run failed, retrying", logging.KeyError, err, logging.KeyRetryIn, r.next)
	default:
		r.next, r.lastError = max(rule.Every, time.Minute), kindError
		log.ErrorContext(ctx, "rule run failed", logging.KeyError, err, logging.KeyRetryIn, r.next)
	}
	if result != "" {
		s.cfg.Metrics.runs.WithLabelValues(l.RuleID, result).Inc()
		if k, ok := errors.AsType[kindedError](err); ok {
			s.cfg.Metrics.stores.WithLabelValues(k.Kind()).Inc()
		}
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), releaseTimeout)
	defer cancel()
	if err := s.cfg.Store.Release(rctx, l, r.next, r.lastError); err != nil {
		log.WarnContext(ctx, "could not release the rule lease", logging.KeyError, err)
		return &r
	}
	return nil
}

// attempt đánh dấu, tính trong khi quyền được gia hạn, rồi ghi. Mọi đường mất quyền trả ErrLeaseLost
// hay ErrLeaseExpired.
func (s *Scheduler) attempt(ctx context.Context, log *slog.Logger, rule Rule, l Lease, acquired time.Time) error {
	leaseCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stop := s.keepLease(leaseCtx, cancel, l, acquired)
	defer stop()

	sctx, stopStart := context.WithTimeout(leaseCtx, storeTimeout)
	now, held, err := s.cfg.Store.Start(sctx, l)
	stopStart()
	var res Result
	switch {
	case err != nil:
	case !held:
		return ErrLeaseLost
	default:
		res, err = s.cfg.Evaluator.Evaluate(leaseCtx, rule, l.Mark, now)
	}
	// Dừng gia hạn trước câu ghi: câu ghi tự nhả quyền, nên một lần gia hạn chen vào sau nó sẽ tưởng
	// quyền đã mất. Từ đây thế hệ trong WHERE là thứ canh.
	stop()
	if cause := context.Cause(leaseCtx); errors.Is(cause, ErrLeaseLost) || errors.Is(cause, ErrLeaseExpired) {
		return cause
	}
	if err != nil {
		return err
	}
	if res.CoveredUntil.Before(l.Mark) {
		res.CoveredUntil = l.Mark
	}
	cctx, stopCommit := context.WithTimeout(leaseCtx, commitTimeout)
	defer stopCommit()
	written, held, err := s.cfg.Store.Commit(cctx, l, res, rule.Every)
	switch {
	case err != nil:
		return err
	case !held:
		return ErrLeaseLost
	}
	s.announce(ctx, log, l.RuleID, written)
	return nil
}

// announce đếm và log những gì một lần ghi đã đổi: cảnh báo mới ở INFO, khoảng hở mới ở WARN. Chỉ
// log mã, loại và giờ, không bao giờ giá trị thực thể: nó lấy từ nội dung log (T-17).
func (s *Scheduler) announce(ctx context.Context, log *slog.Logger, rule string, w Written) {
	for _, a := range w.Alerts {
		if a.Outcome == alert.Updated {
			s.cfg.Metrics.alerts.WithLabelValues(rule, "updated").Inc()
			continue
		}
		s.cfg.Metrics.alerts.WithLabelValues(rule, "created").Inc()
		log.InfoContext(ctx, "alert created", logging.KeyAlertID, a.ID.String())
	}
	for _, g := range w.Gaps {
		s.cfg.Metrics.gaps.WithLabelValues(rule, g.Reason).Inc()
		log.WarnContext(ctx, "rule left a gap", logging.KeyReason, g.Reason,
			logging.KeyFrom, g.From, logging.KeyTo, g.To)
	}
}

// keepLease gia hạn quyền mỗi 10 giây trên một goroutine riêng và huỷ ctx của lần chạy khi mất
// quyền. Hạn 25 giây là một timer riêng, không chờ câu gia hạn: PostgreSQL treo thì câu đó treo
// theo, mà lần chạy vẫn phải dừng đúng hạn. Hàm trả về dừng goroutine và chờ nó thoát; gọi nhiều
// lần được.
func (s *Scheduler) keepLease(ctx context.Context, cancel context.CancelCauseFunc, l Lease, acquired time.Time) (stop func()) {
	expiry := time.AfterFunc(leaseValid-time.Since(acquired), func() { cancel(ErrLeaseExpired) })
	renewCtx, stopRenew := context.WithCancel(ctx)
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		ticker := time.NewTicker(renewEvery)
		defer ticker.Stop()
		for {
			select {
			case <-renewCtx.Done():
				return
			case <-ticker.C:
			}
			sent := time.Now()
			rctx, done := context.WithTimeout(renewCtx, storeTimeout)
			held, err := s.cfg.Store.Renew(rctx, l)
			done()
			switch {
			case err != nil:
				if renewCtx.Err() == nil {
					s.cfg.Log.WarnContext(ctx, "could not renew the rule lease", logging.KeyRule, l.RuleID, logging.KeyError, err)
				}
			case !held:
				cancel(ErrLeaseLost)
				return
			default:
				expiry.Reset(leaseValid - time.Since(sent))
			}
		}
	}()
	return func() {
		stopRenew()
		<-exited
		expiry.Stop()
	}
}
