package detect

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/query"
)

// Nhịp và hạn của vòng lập lịch (LLD 04 mục 3.8). Nhịp giữ quyền ở lease.Keep.
const (
	tickEvery      = 5 * time.Second
	storeTimeout   = 5 * time.Second
	commitTimeout  = 30 * time.Second // lần ghi có thể mang hàng nghìn cảnh báo; dòng luật đã khoá
	releaseTimeout = 5 * time.Second
	signalTimeout  = 20 * time.Second // chờ Kafka nhận tín hiệu; quá thì mốc đứng và lần sau ghi lại
	maxRuns        = 4                // số luật chạy cùng lúc trong một tiến trình
)

// KindStoreUnavailable là loại lỗi "ClickHouse hay PostgreSQL không tới được" ghi trong rule_state.last_error. Xuất ra
// để trang sức khoẻ nhận đúng nó mà không chép lại chữ.
const KindStoreUnavailable = "store-unavailable"

// Loại lỗi ghi vào rule_state.last_error, danh sách đóng của LLD 09 mục 3.8; hai loại của Kafka ở SinkError.Kind.
// Chỉ loại, không bao giờ thông điệp: lỗi của kho có thể trích lại nội dung log (T-17).
const (
	kindRows        = "limit-rows"   // lần chạy đã ghi nhưng có cửa sổ quá trần số dòng
	kindMemory      = "limit-memory" // hết bộ nhớ của câu
	kindTimeout     = "timeout"
	kindUnavailable = KindStoreUnavailable
	kindClockSkew   = "clock-skew"
	// kindQuery: phiên bản trong bảng không biên dịch được bằng phần mềm này.
	kindQuery = "query-error"
	kindPanic = "panic" // lần chạy panic và đã bắt được
	kindCrash = "crash" // tiến trình chết giữa lần chạy
	kindError = "error" // lỗi không xếp được; chi tiết ở log của jobs
)

// Result là thứ một lần tính muốn ghi, cùng một giao dịch với việc dời mốc.
type Result struct {
	// CoveredUntil là mốc mới theo ingest_time. Vòng lập lịch không bao giờ để mốc lùi.
	CoveredUntil time.Time
	Firings      []alert.Firing // cảnh báo của mọi cửa sổ đã tính
	Gaps         []Gap          // những đoạn lần chạy này không xét được
	// Signals là các tín hiệu đã vào Kafka trong lần chạy này; vòng lập lịch điền sau Evaluate, Commit nhớ chúng.
	Signals []Signal
	// Matches là mỗi sự kiện khớp của luật khớp từng sự kiện, chờ thành tín hiệu; luật có stats để rỗng.
	Matches []Signal
	// Closed là đầu các cửa sổ mà luật "ít hơn N" đã xét đủ trong lần chạy này; luật khác để rỗng.
	Closed []time.Time
	// Rechecks là số tính lại cần ghi vào cảnh báo cũ; vòng lập lịch điền từ Closed, Commit ghi.
	Rechecks []alert.Recheck
	More     bool // còn phần trễ chưa bù: chạy tiếp ngay
	Limited  bool // có cửa sổ bị bỏ vì quá trần số dòng; ghi vào last_error
}

// Evaluator làm phần việc của một lần chạy, giữa lúc đánh dấu và lúc ghi. Nó được gọi đồng thời cho
// các luật khác nhau và phải trả về ngay khi ctx huỷ.
type Evaluator interface {
	// Evaluate tính luật r từ mốc mark tới giờ now của PostgreSQL.
	Evaluate(ctx context.Context, r Rule, mark, now time.Time) (Result, error)
	// Recount đếm lại sự kiện cho từng quãng của luật r, trả theo đúng thứ tự spans; nil ở quãng không đếm được (quá
	// trần dòng), khi đó cảnh báo giữ số cũ.
	Recount(ctx context.Context, r Rule, spans []alert.Span) ([]*alert.Recount, error)
}

// SchedulerConfig là những gì một vòng lập lịch cần. Load, Store, Evaluator, Owner và Log bắt buộc.
type SchedulerConfig struct {
	// Load trả bộ luật đang chạy, cả luật nháp và tạm dừng (chúng không được đăng ký hay chạy). Nó được gọi mỗi nhịp, trên
	// goroutine của Run, nên sửa luật có hiệu lực mà không khởi động lại. jobs đưa Loader.Load.
	Load      func(context.Context) ([]Rule, error)
	Store     StateStore
	Evaluator Evaluator
	Owner     string // tên của tiến trình này trong lease_owner
	// Signals ghi tín hiệu ra kho sự kiện, trước khi mốc được dời. nil: không ghi tín hiệu; chỉ test làm vậy.
	Signals SignalSink
	// Reclaim: Owner là tên cố định (khoá instance), nên quyền còn hạn mang tên đó là của tiến trình
	// trước đã chết; bỏ hạn chúng một lần trước khi nhận việc.
	Reclaim bool
	Log     *slog.Logger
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
	rules map[string]Rule // luật đang chạy (không paused) của lần nạp gần nhất, theo mã
	refs  []RuleRef       // cùng các luật đó, theo thứ tự mã, cho câu nhận quyền
	// stale nhớ những (ngoại lệ, bản luật) đã log là không còn hợp; các goroutine chạy luật dùng chung.
	stale sync.Map

	verified    bool
	reclaimed   bool             // đã bỏ hạn quyền của tiến trình trước cùng tên
	empty       bool             // đã báo là không có luật nào
	registered  map[string]int32 // mã → số bản đã đăng ký
	running     int
	suspectBusy bool      // đang chạy một luật nghi: không nhận thêm gì (ADR-0041)
	pending     []release // quyền chưa trả được, thử lại ở nhịp sau
}

// release là một lần trả quyền: giữ lại được để thử lại khi PostgreSQL đang chết.
type release struct {
	lease   Lease
	failure Failure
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
	again      bool     // còn phần trễ: làm nhịp tiếp ngay thay vì chờ
	unreleased *release // khác nil: trả quyền không được
}

// NewScheduler tạo vòng lập lịch; chưa đụng tới kho.
func NewScheduler(cfg SchedulerConfig) *Scheduler {
	if cfg.Metrics == nil {
		cfg.Metrics, _ = NewMetrics(nil) // không đăng ký nên không lỗi được
	}
	return &Scheduler{cfg: cfg, rules: map[string]Rule{}, registered: map[string]int32{}}
}

// Fixed trả một Load luôn đưa đúng rules, cho chỗ không đọc bảng luật.
func Fixed(rules []Rule) func(context.Context) ([]Rule, error) {
	return func(context.Context) ([]Rule, error) { return rules, nil }
}

// load đọc lại bộ luật và thay tập đang lập lịch. Luật không còn chạy thì bỏ số đo tuổi mốc của nó, để một luật tạm
// dừng không để lại một số đứng yên mà người trực tưởng là trễ. Đọc hỏng nghĩa là PostgreSQL hỏng: trả lỗi để nhịp này
// không nhận việc (quyền cũng nằm ở PostgreSQL), nhịp sau đọc lại. Gọi từ một goroutine là vòng lập lịch.
func (s *Scheduler) load(ctx context.Context) error {
	lctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	rules, err := s.cfg.Load(lctx)
	if err != nil {
		return err
	}
	active := make(map[string]Rule, len(rules))
	refs := make([]RuleRef, 0, len(rules))
	for _, r := range rules {
		// Luật tức thời do matcher chạy. Bản hỏng của chúng vẫn vào đây, để lỗi của nó hiện ở sức khoẻ như mọi luật hỏng.
		if !r.Mode.Runs() || r.Realtime && r.Broken == nil {
			continue
		}
		active[r.ID] = r
		refs = append(refs, RuleRef{ID: r.ID, Version: r.Version, Every: r.Every})
	}
	for id := range s.rules {
		if _, ok := active[id]; !ok {
			s.cfg.Metrics.markAge.DeleteLabelValues(id)
			s.cfg.Metrics.disabled.DeleteLabelValues(id)
		}
	}
	if len(rules) == 0 && !s.empty {
		s.cfg.Log.WarnContext(ctx, "there are no rules: nothing is being watched; siemctl migrate up seeds them")
	}
	s.empty = len(rules) == 0
	s.rules, s.refs = active, refs
	return nil
}

// Run lập lịch tới khi ctx huỷ: mỗi 5 giây một nhịp, nhịp đầu ngay lập tức, và thêm một nhịp ngay
// khi một lần chạy bù còn việc. Lúc tắt nó huỷ mọi lần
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
				waiting = !f.again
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

// tick làm một nhịp: kiểm database, trả nốt quyền còn nợ, đọc lại bộ luật, đăng ký bản mới, đo tuổi mốc, rồi nhận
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
	for _, step := range []func(context.Context) error{s.reclaim, s.releasePending, s.load, s.register, s.observe} {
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

// giveBack trả một quyền mà không dời mốc, và báo khi lần trả đó ngắt luật: từ đó không còn gì tự
// xảy ra với luật, nên đây là lúc duy nhất log nói được. Chặn tối đa releaseTimeout.
func (s *Scheduler) giveBack(ctx context.Context, r release) error {
	rctx, cancel := context.WithTimeout(ctx, releaseTimeout)
	defer cancel()
	disabled, err := s.cfg.Store.Release(rctx, r.lease, r.failure)
	if err != nil {
		return err
	}
	if disabled {
		s.cfg.Log.ErrorContext(ctx, "rule disabled after repeated timeouts: fix it and raise its version",
			logging.KeyRule, r.lease.RuleID)
	}
	return nil
}

// releasePending trả các quyền mà lúc chạy xong không trả được. Không trả thì dấu "đang chạy" còn
// lại, và lần nhận sau sẽ tính một lần PostgreSQL chết thành một lần luật làm sập tiến trình. Quyền
// đã sang bản khác thì câu trả quyền không trúng dòng nào.
func (s *Scheduler) releasePending(ctx context.Context) error {
	for len(s.pending) > 0 {
		if err := s.giveBack(ctx, s.pending[0]); err != nil {
			return err
		}
		s.pending = s.pending[1:]
	}
	return nil
}

// reclaim làm xong đúng một lần trong đời tiến trình, và chỉ khi có Reclaim. Chưa làm được thì tick
// thử lại trước khi nhận việc.
func (s *Scheduler) reclaim(ctx context.Context) error {
	if !s.cfg.Reclaim || s.reclaimed {
		return nil
	}
	rctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	n, err := s.cfg.Store.Expire(rctx, s.cfg.Owner)
	if err != nil {
		return err
	}
	s.reclaimed = true
	if n > 0 {
		s.cfg.Log.InfoContext(ctx, "reclaimed rule leases left by the previous process of this instance", logging.KeyCount, n)
	}
	return nil
}

// register ghi vào rule_state những phiên bản chưa ghi, mỗi phiên bản một lần trong đời tiến trình.
func (s *Scheduler) register(ctx context.Context) error {
	for _, ref := range s.refs {
		if s.registered[ref.ID] == ref.Version {
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, storeTimeout)
		stored, err := s.cfg.Store.Register(rctx, ref)
		cancel()
		if err != nil {
			return err
		}
		s.registered[ref.ID] = ref.Version
		if stored > ref.Version {
			// Một bản jobs khác đã thấy phiên bản mới hơn: tiến trình này không chạy luật đó cho tới lần đọc lại sau.
			s.cfg.Log.WarnContext(ctx, "rule skipped: a newer version is registered", logging.KeyRule, ref.ID,
				logging.KeyVersion, ref.Version, logging.KeyStored, stored)
		}
	}
	return nil
}

// observe đọc tuổi mốc và trạng thái ngắt của mọi luật đang chạy cho metric. Mọi bản đều xuất, kể cả
// bản không giữ quyền nào, để một mốc đứng yên hay một luật bị ngắt vẫn thấy được.
func (s *Scheduler) observe(ctx context.Context) error {
	ids := make([]string, len(s.refs))
	for i, ref := range s.refs {
		ids[i] = ref.ID
	}
	octx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	marks, err := s.cfg.Store.Marks(octx, ids)
	if err != nil {
		return err
	}
	for id, m := range marks {
		s.cfg.Metrics.markAge.WithLabelValues(id).Set(m.Age.Seconds())
		disabled := 0.0
		if m.Disabled {
			disabled = 1
		}
		s.cfg.Metrics.disabled.WithLabelValues(id).Set(disabled)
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
		// Dừng giữa chừng lần thứ hai liền thì lùi mà không chạy: chạy trước rồi mới lùi nghĩa là mỗi
		// lần khởi động lại, luật đó lại được dịp giết tiến trình.
		if l.Crashed && l.Crashes >= 2 {
			r := release{lease: l, failure: Failure{Next: lease.Backoff(l.Crashes), LastError: kindCrash}}
			s.cfg.Log.WarnContext(ctx, "rule backed off after stopping mid-run", logging.KeyRule, l.RuleID,
				logging.KeyCrashes, l.Crashes, logging.KeyRetryIn, r.failure.Next)
			s.pending = append(s.pending, r)
			return s.releasePending(ctx)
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
//
// Đây là chỗ duy nhất có recover: một panic của luật không được giết các luật khác đang chạy, và
// ở đầu goroutine thì mọi defer bên trong (dừng gia hạn, rollback) đã chạy xong. Panic trên
// goroutine khác hay lỗi chết người của runtime (hết bộ nhớ) không bắt được ở đây; chúng giết tiến
// trình, và dấu "đang chạy" còn lại đưa luật vào đường lùi.
func (s *Scheduler) start(ctx context.Context, l Lease, acquired time.Time, suspect bool, done chan<- finished) {
	s.running++
	// Chép ra trước khi mở goroutine: tập luật chỉ goroutine của Run được đụng.
	rule := s.rules[l.RuleID]
	go func() {
		f := finished{suspect: suspect}
		defer func() { done <- f }()
		defer func() {
			if p := recover(); p != nil {
				f.unreleased = s.panicked(ctx, l, p)
			}
		}()
		f.again, f.unreleased = s.run(ctx, rule, l, acquired)
	}()
}

// panicked ghi lại một lần chạy đã panic và trả quyền. Log kiểu và stack, không bao giờ giá trị: nó
// có thể là một mảnh nội dung log (T-17). Stack của Go chỉ in địa chỉ và độ dài, không in chuỗi.
// Phải gọi trong lúc stack panic còn đó, tức là từ hàm đã defer.
func (s *Scheduler) panicked(ctx context.Context, l Lease, p any) *release {
	r := release{lease: l, failure: Failure{Next: lease.Backoff(l.Crashes + 1), LastError: kindPanic, Crash: true}}
	s.cfg.Metrics.runs.WithLabelValues(l.RuleID, resultPanic).Inc()
	s.cfg.Log.ErrorContext(ctx, "rule run panicked", logging.KeyRule, l.RuleID, logging.KeyEpoch, l.Epoch,
		logging.KeyPanicType, fmt.Sprintf("%T", p), logging.KeyStack, string(debug.Stack()), logging.KeyRetryIn, r.failure.Next)
	return s.abandon(ctx, r)
}

// abandon trả quyền của một lần chạy hỏng bằng context không bị huỷ theo ctx, để lúc tắt vẫn trả
// được. Trả không được thì trả về chính lần trả đó cho nhịp sau.
func (s *Scheduler) abandon(ctx context.Context, r release) *release {
	if err := s.giveBack(context.WithoutCancel(ctx), r); err != nil {
		s.cfg.Log.WarnContext(ctx, "could not release the rule lease", logging.KeyRule, r.lease.RuleID, logging.KeyError, err)
		return &r
	}
	return nil
}

// run là một lần chạy trọn vẹn. Chạy tốt thì chính câu ghi mốc nhả quyền; again = true khi còn phần
// trễ phải bù. Hỏng hay bị huỷ thì trả quyền riêng; unreleased khác nil khi trả không được.
func (s *Scheduler) run(ctx context.Context, rule Rule, l Lease, acquired time.Time) (again bool, unreleased *release) {
	log := s.cfg.Log.With(logging.KeyRule, l.RuleID, logging.KeyEpoch, l.Epoch)
	res, err := s.attempt(ctx, log, rule, l, acquired)
	s.cfg.Metrics.duration.WithLabelValues(l.RuleID).Observe(time.Since(acquired).Seconds())
	if err == nil {
		result := resultOK
		if res.Limited {
			result = resultLimit
		}
		s.cfg.Metrics.runs.WithLabelValues(l.RuleID, result).Inc()
		log.DebugContext(ctx, "rule run committed", logging.KeyDuration, time.Since(acquired))
		return res.More, nil
	}
	f, result := Failure{}, resultError
	limit, limited := errors.AsType[*query.LimitError](err)
	var sink *SinkError
	switch {
	case rule.Broken != nil && ctx.Err() == nil && !errors.Is(err, lease.ErrLost):
		// Lỗi là của câu đã lưu, không phải của sự kiện, nên ghi ra log được. Sửa luật là hết.
		f.Next, f.LastError = time.Minute, kindQuery
		log.ErrorContext(ctx, "rule does not compile: save a new version of it", logging.KeyError, rule.Broken, logging.KeyRetryIn, f.Next)
	case errors.Is(err, lease.ErrLost):
		s.cfg.Metrics.runs.WithLabelValues(l.RuleID, resultLostLease).Inc()
		log.WarnContext(ctx, "rule run stopped", logging.KeyError, err)
		return false, nil // dòng là của chủ mới
	case ctx.Err() != nil:
		// Tắt êm: chạy được ngay ở bản khác, không ghi lỗi nào và không đếm là một lần hỏng.
		result = ""
	case errors.Is(err, ErrClockSkew):
		f.Next, f.LastError, result = min(rule.Every, time.Minute), kindClockSkew, resultClockSkew
		log.ErrorContext(ctx, "rule run skipped: fix the clock", logging.KeyError, err, logging.KeyRetryIn, f.Next)
	case errors.As(err, &sink):
		f.Next, f.LastError = min(rule.Every, time.Minute), sink.Kind()
		log.WarnContext(ctx, "rule run failed: its signals could not be written", logging.KeyError, err, logging.KeyRetryIn, f.Next)
	case errors.Is(err, lease.ErrExpired):
		f.Next, f.LastError, result = min(rule.Every, time.Minute), kindUnavailable, resultLostLease
		log.WarnContext(ctx, "rule run failed, retrying", logging.KeyError, err, logging.KeyRetryIn, f.Next)
	// Đứng trước nhánh tạm thời: lỗi chạm trần bọc lỗi của kho, vốn tự xếp mình là tạm thời.
	case limited && limit.Limit != query.LimitRows:
		f.Next, f.LastError, f.Timeout, result = max(rule.Every, time.Minute), kindTimeout, true, resultTimeout
		if limit.Limit == query.LimitMemory {
			f.LastError = kindMemory
		}
		log.ErrorContext(ctx, "rule run failed: the query is too expensive", logging.KeyError, err, logging.KeyRetryIn, f.Next)
	case errclass.Of(err) == errclass.Transient:
		f.Next, f.LastError = min(rule.Every, time.Minute), kindUnavailable
		log.WarnContext(ctx, "rule run failed, retrying", logging.KeyError, err, logging.KeyRetryIn, f.Next)
	default:
		f.Next, f.LastError = max(rule.Every, time.Minute), kindError
		log.ErrorContext(ctx, "rule run failed", logging.KeyError, err, logging.KeyRetryIn, f.Next)
	}
	if result != "" {
		s.cfg.Metrics.runs.WithLabelValues(l.RuleID, result).Inc()
		if k, ok := errors.AsType[kindedError](err); ok {
			s.cfg.Metrics.stores.WithLabelValues(k.Kind()).Inc()
		}
	}
	return false, s.abandon(ctx, release{lease: l, failure: f})
}

// attempt đánh dấu, tính trong khi quyền được gia hạn, rồi ghi. Mọi đường mất quyền trả lease.ErrLost
// hay lease.ErrExpired.
func (s *Scheduler) attempt(ctx context.Context, log *slog.Logger, rule Rule, l Lease, acquired time.Time) (Result, error) {
	held, stop := lease.Keep(ctx, acquired, s.renewer(l))
	defer stop()

	sctx, stopStart := context.WithTimeout(held, storeTimeout)
	now, ours, err := s.cfg.Store.Start(sctx, l)
	stopStart()
	var res Result
	switch {
	case err != nil:
	case !ours:
		return Result{}, lease.ErrLost
	case rule.Broken != nil:
		err = rule.Broken
	default:
		from, paused := resume(rule, l.Mark)
		// Luật khớp từng sự kiện xét ngoại lệ trên từng sự kiện, nên cần chúng trước khi đọc kho: để biết đọc cột nào.
		if rule.Instant() {
			rule.except, err = s.exceptions(held, rule, now)
		}
		if err == nil {
			res, err = s.cfg.Evaluator.Evaluate(held, rule, from, now)
		}
		if err == nil && !rule.Instant() {
			err = s.suppress(held, rule, res.Firings, now) // trước emit: tín hiệu mang cờ bị chặn
		}
		// Trong lúc quyền còn được gia hạn: chờ Kafka có thể lâu hơn một quyền.
		if err == nil {
			res.Signals, err = s.emit(held, rule, res)
			res.Gaps = append(paused, res.Gaps...)
			if err == nil {
				err = s.recheck(held, rule, &res) // trước alerting: cần cả lần khớp bị chặn
			}
			res.Firings = alerting(rule, res.Firings) // sau emit: mọi lần khớp đều có tín hiệu
			alert.SortByWindow(res.Firings)           // cửa sổ sớm tạo cảnh báo, cửa sổ sau gộp vào
			if err == nil {
				err = s.recount(held, rule, &res)
			}
			if res.CoveredUntil.Before(from) {
				res.CoveredUntil = from
			}
		}
	}
	stop() // trước câu ghi, vì câu đó tự nhả quyền; từ đây thế hệ trong WHERE là thứ canh
	if lost := lease.Lost(held); lost != nil {
		return Result{}, lost
	}
	if err != nil {
		return Result{}, err
	}
	if res.CoveredUntil.Before(l.Mark) {
		res.CoveredUntil = l.Mark
	}
	cctx, stopCommit := context.WithTimeout(ctx, commitTimeout)
	defer stopCommit()
	next := rule.Every
	if res.More {
		next = 0
	}
	written, ours, err := s.cfg.Store.Commit(cctx, l, res, next)
	switch {
	case err != nil:
		return Result{}, err
	case !ours:
		return Result{}, lease.ErrLost
	}
	announce(ctx, log, s.cfg.Metrics, l.RuleID, written)
	return res, nil
}

// recheck xét lại cảnh báo cũ của những cửa sổ mà luật "ít hơn N" vừa tính đủ: cảnh báo không còn lần khớp nào thì đếm
// lại cửa sổ của nó và ghi số đó vào res.Rechecks; cảnh báo nay khớp lại thì xoá số cũ. Luật khác không có Closed nên
// không làm gì. Cửa sổ không đếm lại được (quá trần số dòng) thì bỏ qua. Đọc lỗi thì cả lần chạy dừng và thử lại, vì
// mốc đã dời thì cửa sổ đó không được xét lần nữa.
func (s *Scheduler) recheck(ctx context.Context, r Rule, res *Result) error {
	if len(res.Closed) == 0 {
		return nil
	}
	sctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	gone, back, err := s.cfg.Store.Standing(sctx, r, res.Closed, res.Firings)
	if err != nil {
		return err
	}
	for _, id := range back {
		res.Rechecks = append(res.Rechecks, alert.Recheck{AlertID: id})
	}
	if len(gone) == 0 {
		return nil
	}
	counts, err := s.cfg.Evaluator.Recount(ctx, r, gone)
	if err != nil {
		return err
	}
	for _, c := range counts {
		if c != nil {
			res.Rechecks = append(res.Rechecks, alert.Recheck{AlertID: c.AlertID, Events: c.Events})
		}
	}
	return nil
}

// resume trả chỗ lần chạy này bắt đầu xét từ, và khoảng hở cần ghi. Luật bật lại sau nháp hay tạm dừng thì không chạy
// bù (INV-06): phần từ mốc tới lúc bật lại thành khoảng hở "paused". Dựa vào resumed_at của bảng luật chứ không vào việc
// jobs kịp thấy trạng thái tạm dừng, nên đúng cả khi jobs chết suốt lúc đó.
func resume(r Rule, mark time.Time) (time.Time, []Gap) {
	if !r.ResumedAt.After(mark) {
		return mark, nil
	}
	return r.ResumedAt, []Gap{{RuleID: r.ID, Kind: gapEventWindow, Reason: reasonPaused, From: mark, To: r.ResumedAt}}
}

// suppress đọc ngoại lệ đang bật lúc now và đánh dấu những lần khớp bị chặn. Đọc lỗi thì lần chạy dừng: coi như không có
// ngoại lệ là bắn đúng thứ người vận hành đã bảo im. Điều kiện không còn hợp với bản luật đang chạy thì log một lần cho
// mỗi (ngoại lệ, bản), không bao giờ chép điều kiện vào log.
func (s *Scheduler) suppress(ctx context.Context, r Rule, firings []alert.Firing, now time.Time) error {
	if len(firings) == 0 {
		return nil
	}
	filters, err := s.exceptions(ctx, r, now)
	if err != nil {
		return err
	}
	suppress(r, filters, firings)
	return nil
}

// exceptions đọc và biên dịch ngoại lệ đang bật lúc now cho luật r.
func (s *Scheduler) exceptions(ctx context.Context, r Rule, now time.Time) ([]compiledException, error) {
	return activeFilters(ctx, s.cfg.Store, &s.stale, s.cfg.Log, r, now)
}

// activeFilters đọc và biên dịch ngoại lệ đang bật lúc now cho luật r, cho cả bộ lịch lẫn đường của luật tức thời. Cái
// không còn hợp với bản luật đang chạy thì log một lần cho mỗi (ngoại lệ, bản) nhớ ở told, rồi bỏ.
func activeFilters(ctx context.Context, store interface {
	Exceptions(ctx context.Context, rule string, now time.Time) ([]Exception, error)
}, told *sync.Map, log *slog.Logger, r Rule, now time.Time,
) ([]compiledException, error) {
	rctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	exceptions, err := store.Exceptions(rctx, r.ID, now)
	if err != nil {
		return nil, err
	}
	filters, stale := compileExceptions(r, exceptions)
	for _, id := range stale {
		if _, done := told.LoadOrStore(staleException{id, r.Version}, true); !done {
			log.WarnContext(ctx, "an exception no longer fits the rule and suppresses nothing",
				logging.KeyRule, r.ID, logging.KeyExceptionID, id.String())
		}
	}
	return filters, nil
}

// staleException là khoá để log một ngoại lệ lỗi thời một lần cho mỗi bản luật.
type staleException struct {
	id      uuid.UUID
	version int32
}

// alerting giữ những lần khớp được thành cảnh báo: chỉ luật ở chế độ cảnh báo, chỉ lần không bị ngoại lệ chặn, và chỉ
// cửa sổ kết thúc sau lúc luật vào chế độ đó (LLD 09 mục 3.2). Nhờ mốc này, bật một luật đang "chỉ ghi nhận" không bắn
// một loạt cảnh báo về quá khứ. Sắp lại firings tại chỗ.
func alerting(r Rule, firings []alert.Firing) []alert.Firing {
	switch r.Mode {
	case ModeAlert:
		return slices.DeleteFunc(firings, func(f alert.Firing) bool {
			return f.Exception != uuid.Nil || !f.WindowEnd.After(r.ModeSince)
		})
	case ModeRecord, ModeDraft, ModePaused:
		return nil
	}
	return nil
}

// recount đếm lại số sự kiện cho những cảnh báo mà res sẽ làm phủ hơn một cửa sổ, và gắn số đó vào các lần khớp tương
// ứng. Chạy trước giao dịch ghi, để không câu nào tới kho sự kiện trong lúc đang giữ khoá PostgreSQL. Không đếm được
// quãng nào thì lần chạy vẫn ghi, mang cờ "chưa đủ".
func (s *Scheduler) recount(ctx context.Context, r Rule, res *Result) error {
	if len(res.Firings) == 0 {
		return nil
	}
	rctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	spans, err := s.cfg.Store.Spans(rctx, res.Firings)
	if err != nil || len(spans) == 0 {
		return err
	}
	counts, err := s.cfg.Evaluator.Recount(ctx, r, spans)
	if err != nil {
		return err
	}
	for i, c := range counts {
		if c == nil {
			res.Limited = true
			continue
		}
		for _, j := range spans[i].Firings {
			res.Firings[j].Recount = c
		}
	}
	return nil
}

// emit ghi ra Kafka những tín hiệu mới hay đã đổi của res và trả chúng: của res.Matches với luật khớp từng sự kiện, của
// res.Firings với luật có stats. Lỗi thì lần chạy dừng ở đây và mốc đứng yên: không có cảnh báo nào được ghi khi tín hiệu
// của nó chưa bền (INV-06). Chặn tối đa signalTimeout cho phần ghi.
func (s *Scheduler) emit(ctx context.Context, r Rule, res Result) ([]Signal, error) {
	firings := res.Firings
	if r.Instant() {
		firings = nil // mỗi sự kiện đã là một tín hiệu
	}
	if s.cfg.Signals == nil || len(firings)+len(res.Matches) == 0 {
		return nil, nil
	}
	rctx, stopRead := context.WithTimeout(ctx, storeTimeout)
	defer stopRead()
	pending, err := s.cfg.Store.PendingSignals(rctx, firings, res.Matches)
	if err != nil || len(pending) == 0 {
		return nil, err
	}
	wctx, stopWrite := context.WithTimeout(ctx, signalTimeout)
	defer stopWrite()
	if err := s.cfg.Signals.WriteSignals(wctx, pending); err != nil {
		return nil, err
	}
	return pending, nil
}

// announce đếm và log những gì một lần ghi của luật rule đã đổi: cảnh báo mới ở INFO, khoảng hở mới ở WARN, tín hiệu
// chỉ đếm. Dùng cho cả bộ lịch lẫn đường của luật tức thời; log nên mang sẵn mã luật. Chỉ log mã, loại và giờ, không
// bao giờ giá trị thực thể: nó lấy từ nội dung log (T-17).
func announce(ctx context.Context, log *slog.Logger, m *Metrics, rule string, w Written) {
	if n := w.Signals - w.Suppressed; n > 0 {
		m.signals.WithLabelValues(rule, "false").Add(float64(n))
	}
	if w.Suppressed > 0 {
		m.signals.WithLabelValues(rule, "true").Add(float64(w.Suppressed))
	}
	for _, a := range w.Alerts {
		switch a.Outcome {
		case alert.Updated:
			m.alerts.WithLabelValues(rule, "updated").Inc()
		case alert.Returned:
			m.alerts.WithLabelValues(rule, "returned").Inc()
			log.InfoContext(ctx, "alert returned to new", logging.KeyAlertID, a.ID.String())
		case alert.Created:
			m.alerts.WithLabelValues(rule, "created").Inc()
			log.InfoContext(ctx, "alert created", logging.KeyAlertID, a.ID.String())
		case alert.Unchanged: // Written không mang lần không đổi gì
		}
	}
	for _, g := range w.Gaps {
		m.gaps.WithLabelValues(rule, g.Reason).Inc()
		log.WarnContext(ctx, "rule left a gap", logging.KeyReason, g.Reason,
			logging.KeyFrom, g.From, logging.KeyTo, g.To)
	}
}

// renewer trả hàm gia hạn quyền l cho lease.Keep, log lần không hỏi được kho. Lần bị cắt vì lần chạy
// đã xong hay tiến trình đang tắt thì không log: đó không phải lỗi của kho.
func (s *Scheduler) renewer(l Lease) func(context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) {
		held, err := s.cfg.Store.Renew(ctx, l)
		if err != nil && !errors.Is(ctx.Err(), context.Canceled) {
			s.cfg.Log.WarnContext(ctx, "could not renew the rule lease", logging.KeyRule, l.RuleID, logging.KeyError, err)
		}
		return held, err
	}
}
