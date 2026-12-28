package detect_test

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/query"
)

// errDown là lỗi của kho giả khi "PostgreSQL chết": được phân loại là tạm thời, như lỗi nối thật.
type downError struct{}

// Error trả thông điệp của lỗi.
func (downError) Error() string { return "store is down" }

// Class báo lỗi này đáng thử lại.
func (downError) Class() errclass.Class { return errclass.Transient }

// fakeRow là một dòng của siem.rule_state trong kho giả.
type fakeRow struct {
	version   int32
	covered   time.Time
	nextRun   time.Time
	owner     string
	until     time.Time
	epoch     int64
	started   time.Time
	crashes   int
	lastError string
	timeouts  int
	disabled  bool
}

// free báo dòng nhận được lúc now: đúng bản, chưa bị ngắt, tới hạn và không ai giữ.
func (r *fakeRow) free(ref detect.RuleRef, now time.Time) bool {
	return r.version == ref.Version && !r.disabled && !r.nextRun.After(now) && r.until.Before(now)
}

// suspect báo dòng thuộc luật nghi (ADR-0041).
func (r *fakeRow) suspect() bool { return r.crashes > 0 || !r.started.IsZero() }

// fakeState làm đúng nghĩa của từng câu SQL ở LLD 04 mục 3.7, 3.8 trên một map. Bản PostgreSQL thật
// được thử riêng ở bài integration; bản giả chỉ để đồng hồ của synctest điều khiển được thời gian.
type fakeState struct {
	mu      sync.Mutex
	rows    map[string]*fakeRow
	down    bool
	expired int // số lần Expire được gọi
	// exceptions là siem.exceptions; phải đặt trước khi vòng lập lịch chạy.
	exceptions []detect.Exception
}

// newFakeState tạo kho rỗng.
func newFakeState() *fakeState { return &fakeState{rows: map[string]*fakeRow{}} }

// with chạy f khi giữ khoá; bài test dùng nó để xem và sửa dòng.
func (s *fakeState) with(f func(rows map[string]*fakeRow)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(s.rows)
}

// setDown bật tắt "PostgreSQL chết".
func (s *fakeState) setDown(down bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.down = down
}

// row trả bản sao dòng của luật id.
func (s *fakeState) row(t *testing.T, id string) fakeRow {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.rows[id]
	if !ok {
		t.Fatalf("chưa có dòng của luật %s", id)
	}
	return *r
}

// call giữ khoá và trả lỗi khi kho chết; mọi phương thức của StateStore mở đầu bằng nó.
func (s *fakeState) call() (unlock func(), err error) {
	s.mu.Lock()
	if s.down {
		s.mu.Unlock()
		return nil, downError{}
	}
	return s.mu.Unlock, nil
}

// Register chèn dòng mới, hay nâng bản và xoá số đếm lỗi khi bản mới hơn.
func (s *fakeState) Register(_ context.Context, ref detect.RuleRef) (int32, error) {
	unlock, err := s.call()
	if err != nil {
		return 0, err
	}
	defer unlock()
	r, ok := s.rows[ref.ID]
	switch {
	case !ok:
		r = &fakeRow{version: ref.Version, covered: time.Now(), nextRun: time.Now()}
		s.rows[ref.ID] = r
	case r.version < ref.Version:
		r.version, r.crashes, r.timeouts, r.disabled, r.nextRun = ref.Version, 0, 0, false, time.Now()
	}
	return r.version, nil
}

// Expire bỏ hạn các quyền mang tên owner. Trong PostgreSQL câu sau có now() muộn hơn câu trước; đồng
// hồ giả thì không, nên lùi hạn thêm một nano giây.
func (s *fakeState) Expire(_ context.Context, owner string) (int64, error) {
	unlock, err := s.call()
	if err != nil {
		return 0, err
	}
	defer unlock()
	s.expired++
	var n int64
	for _, r := range s.rows {
		if r.owner == owner && r.until.After(time.Now()) {
			r.until, n = time.Now().Add(-time.Nanosecond), n+1
		}
	}
	return n, nil
}

// Marks trả tuổi mốc và trạng thái ngắt của các luật.
func (s *fakeState) Marks(_ context.Context, ids []string) (map[string]detect.RuleMark, error) {
	unlock, err := s.call()
	if err != nil {
		return nil, err
	}
	defer unlock()
	marks := map[string]detect.RuleMark{}
	for _, id := range ids {
		if r, ok := s.rows[id]; ok {
			marks[id] = detect.RuleMark{Age: time.Since(r.covered), Disabled: r.disabled}
		}
	}
	return marks, nil
}

// SuspectDue báo có luật nghi nhận được.
func (s *fakeState) SuspectDue(_ context.Context, refs []detect.RuleRef) (bool, error) {
	unlock, err := s.call()
	if err != nil {
		return false, err
	}
	defer unlock()
	return slices.ContainsFunc(refs, func(ref detect.RuleRef) bool {
		r, ok := s.rows[ref.ID]
		return ok && r.free(ref, time.Now()) && r.suspect()
	}), nil
}

// take nhận quyền một dòng. Người gọi giữ khoá.
func (s *fakeState) take(id, owner string) detect.Lease {
	r := s.rows[id]
	r.owner, r.until, r.epoch = owner, time.Now().Add(30*time.Second), r.epoch+1
	return detect.Lease{RuleID: id, Owner: owner, Epoch: r.epoch, Mark: r.covered}
}

// Acquire nhận tối đa limit luật lành, tới hạn lâu nhất trước.
func (s *fakeState) Acquire(_ context.Context, owner string, refs []detect.RuleRef, limit int) ([]detect.Lease, error) {
	unlock, err := s.call()
	if err != nil {
		return nil, err
	}
	defer unlock()
	var due []string
	for _, ref := range refs {
		if r, ok := s.rows[ref.ID]; ok && r.free(ref, time.Now()) && !r.suspect() {
			due = append(due, ref.ID)
		}
	}
	slices.SortStableFunc(due, func(a, b string) int { return s.rows[a].nextRun.Compare(s.rows[b].nextRun) })
	var leases []detect.Lease
	for _, id := range due[:min(limit, len(due))] {
		leases = append(leases, s.take(id, owner))
	}
	return leases, nil
}

// AcquireSuspect nhận một luật nghi; lần trước dừng giữa chừng thì cộng số đếm và xoá dấu.
func (s *fakeState) AcquireSuspect(_ context.Context, owner string, refs []detect.RuleRef) (detect.Lease, bool, error) {
	unlock, err := s.call()
	if err != nil {
		return detect.Lease{}, false, err
	}
	defer unlock()
	for _, ref := range refs {
		r, ok := s.rows[ref.ID]
		if !ok || !r.free(ref, time.Now()) || !r.suspect() {
			continue
		}
		crashed := !r.started.IsZero()
		if crashed {
			r.crashes, r.started = r.crashes+1, time.Time{}
		}
		l := s.take(ref.ID, owner)
		l.Crashed, l.Crashes = crashed, r.crashes
		return l, true, nil
	}
	return detect.Lease{}, false, nil
}

// Start đặt dấu "đang chạy" và trả giờ của kho.
func (s *fakeState) Start(_ context.Context, l detect.Lease) (time.Time, bool, error) {
	unlock, err := s.call()
	if err != nil {
		return time.Time{}, false, err
	}
	defer unlock()
	r := s.rows[l.RuleID]
	if r.epoch != l.Epoch {
		return time.Time{}, false, nil
	}
	r.started = time.Now()
	return r.started, true, nil
}

// Renew gia hạn khi còn đúng thế hệ và chủ.
func (s *fakeState) Renew(_ context.Context, l detect.Lease) (bool, error) {
	unlock, err := s.call()
	if err != nil {
		return false, err
	}
	defer unlock()
	r := s.rows[l.RuleID]
	if r.epoch != l.Epoch || r.owner != l.Owner {
		return false, nil
	}
	r.until = time.Now().Add(30 * time.Second)
	return true, nil
}

// Standing không có cảnh báo cũ nào: kho giả không giữ cảnh báo.
func (s *fakeState) Standing(context.Context, detect.Rule, []time.Time, []alert.Firing) ([]alert.Span, []string, error) {
	return nil, nil, nil
}

// Spans không bao giờ đòi đếm lại: kho giả không giữ cảnh báo để gộp vào.
func (s *fakeState) Spans(context.Context, []alert.Firing) ([]alert.Span, error) { return nil, nil }

// Exceptions trả ngoại lệ đang bật lúc now của luật, cái tạo sớm nhất trước như câu SQL.
func (s *fakeState) Exceptions(_ context.Context, rule string, now time.Time) ([]detect.Exception, error) {
	unlock, err := s.call()
	if err != nil {
		return nil, err
	}
	defer unlock()
	var out []detect.Exception
	for _, e := range s.exceptions {
		if e.Active(now) && (e.RuleID == "" || e.RuleID == rule) {
			out = append(out, e)
		}
	}
	slices.SortStableFunc(out, func(a, b detect.Exception) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return out, nil
}

// PendingSignals: bài của vòng lập lịch không đưa nơi ghi tín hiệu nên không bao giờ được hỏi.
func (s *fakeState) PendingSignals(context.Context, []alert.Firing, []detect.Signal) ([]detect.Signal, error) {
	return nil, nil
}

// Commit dời mốc và nhả quyền khi còn đúng thế hệ và mốc cũ.
func (s *fakeState) Commit(_ context.Context, l detect.Lease, res detect.Result, next time.Duration) (detect.Written, bool, error) {
	unlock, err := s.call()
	if err != nil {
		return detect.Written{}, false, err
	}
	defer unlock()
	r := s.rows[l.RuleID]
	if r.epoch != l.Epoch || !r.covered.Equal(l.Mark) {
		return detect.Written{}, false, nil
	}
	r.covered, r.nextRun = res.CoveredUntil, time.Now().Add(next)
	r.owner, r.until, r.started, r.crashes, r.timeouts, r.lastError = "", time.Time{}, time.Time{}, 0, 0, ""
	if res.Limited {
		r.lastError = "limit-rows"
	}
	var w detect.Written
	for range res.Firings {
		w.Alerts = append(w.Alerts, detect.Recorded{Outcome: alert.Created})
	}
	return w, true, nil
}

// Release trả quyền mà không dời mốc, đếm lần sập hay hết giờ; lần hết giờ thứ ba thì ngắt.
func (s *fakeState) Release(_ context.Context, l detect.Lease, f detect.Failure) (bool, error) {
	unlock, err := s.call()
	if err != nil {
		return false, err
	}
	defer unlock()
	r := s.rows[l.RuleID]
	if r.epoch != l.Epoch || r.owner != l.Owner {
		return false, nil
	}
	r.owner, r.until, r.started, r.nextRun = "", time.Time{}, time.Time{}, time.Now().Add(f.Next)
	if f.LastError != "" {
		r.lastError = f.LastError
	}
	if f.Crash {
		r.crashes++
	}
	if !f.Timeout {
		return false, nil
	}
	r.timeouts++
	r.disabled = r.disabled || r.timeouts >= 3
	return r.disabled, nil
}

// evalFunc biến một hàm thành detect.Evaluator.
type evalFunc func(ctx context.Context, r detect.Rule, mark, now time.Time) (detect.Result, error)

// Evaluate gọi f.
func (f evalFunc) Evaluate(ctx context.Context, r detect.Rule, mark, now time.Time) (detect.Result, error) {
	return f(ctx, r, mark, now)
}

// Recount không đếm được gì: kho giả không trả quãng nào để đếm.
func (evalFunc) Recount(context.Context, detect.Rule, []alert.Span) ([]*alert.Recount, error) {
	return nil, nil
}

// advance là lần tính không làm gì ngoài dời mốc tới giờ đánh dấu.
var advance = evalFunc(func(_ context.Context, _ detect.Rule, _, now time.Time) (detect.Result, error) {
	return detect.Result{CoveredUntil: now}, nil
})

// block là một lần tính chạy mãi tới khi bị huỷ; nó ghi lại ai đang chạy và vì sao bị huỷ.
type block struct {
	mu      sync.Mutex
	running map[string]time.Time // luật → lúc bắt đầu
	causes  map[string]error
	after   map[string]time.Duration // chạy được bao lâu thì bị huỷ
}

// newBlock tạo một block chưa chạy gì.
func newBlock() *block {
	return &block{running: map[string]time.Time{}, causes: map[string]error{}, after: map[string]time.Duration{}}
}

// Evaluate chặn tới khi ctx huỷ.
func (b *block) Evaluate(ctx context.Context, r detect.Rule, _, _ time.Time) (detect.Result, error) {
	b.mu.Lock()
	b.running[r.ID] = time.Now()
	b.mu.Unlock()
	<-ctx.Done()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.causes[r.ID], b.after[r.ID] = context.Cause(ctx), time.Since(b.running[r.ID])
	delete(b.running, r.ID)
	return detect.Result{}, ctx.Err()
}

// Recount không bao giờ được gọi: lần tính treo không ra lần khớp nào.
func (b *block) Recount(context.Context, detect.Rule, []alert.Span) ([]*alert.Recount, error) {
	return nil, nil
}

// ids trả tên các luật đang chạy, xếp theo tên.
func (b *block) ids() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	ids := []string{}
	for id := range b.running {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// stopped trả lý do và thời gian chạy của lần chạy bị huỷ của luật id.
func (b *block) stopped(id string) (time.Duration, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.after[id], b.causes[id]
}

// rules tạo mỗi mã một luật chạy mỗi phút.
func rules(ids ...string) []detect.Rule {
	var out []detect.Rule
	for _, id := range ids {
		out = append(out, detect.Rule{ID: id, Version: 1, Mode: detect.ModeAlert, Every: time.Minute, Window: 5 * time.Minute})
	}
	return out
}

// startScheduler chạy một vòng lập lịch trong bong bóng synctest và trả hàm tắt nó; hàm tắt trả lỗi
// của Run. Bài không tự tắt thì Cleanup tắt, để không goroutine nào sống quá bong bóng.
func startScheduler(t *testing.T, cfg detect.SchedulerConfig) (stop func() error) {
	t.Helper()
	if cfg.Owner == "" {
		cfg.Owner = "test-owner"
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- detect.NewScheduler(cfg).Run(ctx) }()
	var once sync.Once
	var err error
	stop = func() error {
		once.Do(func() {
			cancel()
			err = <-done
		})
		return err
	}
	t.Cleanup(func() { _ = stop() })
	return stop
}

// sleep để đồng hồ giả chạy d rồi chờ mọi goroutine nghỉ.
func sleep(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

// TestLease_Synctest: vòng đời một quyền chạy trên đồng hồ giả.
func TestLease_Synctest(t *testing.T) {
	t.Parallel()

	t.Run("chạy xong thì dời mốc, nhả quyền và chạy lại sau every", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			store := newFakeState()
			begin := time.Now()
			startScheduler(t, detect.SchedulerConfig{Load: detect.Fixed(rules("a")), Store: store, Evaluator: advance})
			synctest.Wait()
			got := store.row(t, "a")
			want := fakeRow{version: 1, covered: begin, nextRun: begin.Add(time.Minute), epoch: 1}
			if diff := cmp.Diff(want, got, cmp.AllowUnexported(fakeRow{})); diff != "" {
				t.Errorf("sau lần đầu (-muốn +nhận):\n%s", diff)
			}
			sleep(55 * time.Second)
			if got := store.row(t, "a").epoch; got != 1 {
				t.Errorf("chưa tới hạn mà đã chạy lại: thế hệ %d", got)
			}
			sleep(10 * time.Second)
			if got := store.row(t, "a"); got.epoch != 2 || !got.covered.After(begin) {
				t.Errorf("sau every: thế hệ %d, mốc %v; muốn chạy lần hai và mốc tiến", got.epoch, got.covered.Sub(begin))
			}
		})
	})

	t.Run("chạy lâu hơn 30 giây vẫn giữ được quyền nhờ gia hạn", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			store := newFakeState()
			begin := time.Now()
			slow := evalFunc(func(ctx context.Context, _ detect.Rule, _, now time.Time) (detect.Result, error) {
				select {
				case <-ctx.Done():
					return detect.Result{}, ctx.Err()
				case <-time.After(70 * time.Second):
					return detect.Result{CoveredUntil: now}, nil
				}
			})
			startScheduler(t, detect.SchedulerConfig{Load: detect.Fixed(rules("a")), Store: store, Evaluator: slow})
			sleep(69 * time.Second)
			if r := store.row(t, "a"); r.owner != "test-owner" || r.epoch != 1 || r.until.Before(time.Now()) {
				t.Errorf("sau 69 giây: %+v; muốn còn giữ quyền thế hệ 1", r)
			}
			sleep(2 * time.Second)
			if r := store.row(t, "a"); r.owner != "" || !r.covered.Equal(begin) {
				t.Errorf("sau 71 giây: chủ %q, mốc +%v; muốn đã nhả quyền và mốc ở giờ đánh dấu", r.owner, r.covered.Sub(begin))
			}
		})
	})

	t.Run("gia hạn trúng 0 dòng thì huỷ lần chạy", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			store, run := newFakeState(), newBlock()
			startScheduler(t, detect.SchedulerConfig{Load: detect.Fixed(rules("a")), Store: store, Evaluator: run})
			synctest.Wait()
			begin := store.row(t, "a").covered
			store.with(func(rows map[string]*fakeRow) { rows["a"].epoch, rows["a"].owner = 2, "other" })
			sleep(10 * time.Second)
			after, cause := run.stopped("a")
			if after != 10*time.Second || !errors.Is(cause, lease.ErrLost) {
				t.Errorf("huỷ sau %v vì %v; muốn sau 10s vì lease.ErrLost", after, cause)
			}
			if r := store.row(t, "a"); r.owner != "other" || !r.covered.Equal(begin) {
				t.Errorf("dòng = %+v; lần chạy mất quyền không được đụng vào dòng của chủ mới", r)
			}
		})
	})

	t.Run("25 giây không gia hạn được thì huỷ, trước khi quyền ở kho hết hạn", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			store, run := newFakeState(), newBlock()
			startScheduler(t, detect.SchedulerConfig{Load: detect.Fixed(rules("a")), Store: store, Evaluator: run})
			synctest.Wait()
			store.setDown(true)
			sleep(40 * time.Second)
			after, cause := run.stopped("a")
			if after != 25*time.Second || !errors.Is(cause, lease.ErrExpired) {
				t.Errorf("huỷ sau %v vì %v; muốn sau 25s vì lease.ErrExpired", after, cause)
			}
		})
	})

	t.Run("tắt êm huỷ lần chạy rồi trả quyền và xoá dấu", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			store, run := newFakeState(), newBlock()
			stop := startScheduler(t, detect.SchedulerConfig{Load: detect.Fixed(rules("a")), Store: store, Evaluator: run})
			synctest.Wait()
			if err := stop(); err != nil {
				t.Fatalf("Run = %v, muốn nil", err)
			}
			r := store.row(t, "a")
			if r.owner != "" || !r.started.IsZero() || r.nextRun.After(time.Now()) || r.lastError != "" {
				t.Errorf("sau khi tắt: %+v; muốn không chủ, không dấu, chạy được ngay, không ghi lỗi", r)
			}
		})
	})

	t.Run("lần tính hỏng thì giữ mốc và hẹn thử lại theo loại lỗi", func(t *testing.T) {
		t.Parallel()
		tests := []struct {
			name  string
			err   error
			every time.Duration
			next  time.Duration
			kind  string
		}{
			{"tạm thời, luật thưa", downError{}, time.Hour, time.Minute, "store-unavailable"},
			{"tạm thời, luật dày", downError{}, 10 * time.Second, 10 * time.Second, "store-unavailable"},
			{"lỗi lập trình, luật dày", errors.New("boom"), 10 * time.Second, time.Minute, "error"},
			{"lỗi lập trình, luật thưa", errors.New("boom"), time.Hour, time.Hour, "error"},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					store := newFakeState()
					begin := time.Now()
					rule := rules("a")
					rule[0].Every = tt.every
					fail := evalFunc(func(context.Context, detect.Rule, time.Time, time.Time) (detect.Result, error) {
						return detect.Result{}, tt.err
					})
					startScheduler(t, detect.SchedulerConfig{Load: detect.Fixed(rule), Store: store, Evaluator: fail})
					synctest.Wait()
					r := store.row(t, "a")
					if !r.covered.Equal(begin) || r.owner != "" || !r.started.IsZero() || r.lastError != tt.kind {
						t.Errorf("dòng = %+v; muốn giữ mốc, nhả quyền, lỗi %q", r, tt.kind)
					}
					if got := r.nextRun.Sub(begin); got != tt.next {
						t.Errorf("thử lại sau %v, muốn %v", got, tt.next)
					}
				})
			})
		}
	})

	t.Run("PostgreSQL chết lúc khởi động thì đăng ký ở nhịp sau", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			store := newFakeState()
			store.setDown(true)
			var mu sync.Mutex
			var reports []bool
			report := func(up bool) {
				mu.Lock()
				defer mu.Unlock()
				if len(reports) == 0 || reports[len(reports)-1] != up {
					reports = append(reports, up)
				}
			}
			startScheduler(t, detect.SchedulerConfig{Load: detect.Fixed(rules("a")), Store: store, Evaluator: advance, Report: report})
			sleep(12 * time.Second)
			store.setDown(false)
			sleep(5 * time.Second)
			if r := store.row(t, "a"); r.epoch != 1 {
				t.Errorf("thế hệ = %d, muốn luật đã đăng ký và chạy", r.epoch)
			}
			mu.Lock()
			defer mu.Unlock()
			if diff := cmp.Diff([]bool{false, true}, reports); diff != "" {
				t.Errorf("trạng thái PostgreSQL đã báo (-muốn +nhận):\n%s", diff)
			}
		})
	})

	t.Run("sai database thì Run trả lỗi và không đụng kho", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			store := newFakeState()
			wrong := errors.New("install identity does not match the database")
			calls := 0
			verify := func(context.Context) error {
				if calls++; calls == 1 {
					return downError{} // chưa trả lời: chờ, không thoát
				}
				return wrong
			}
			stop := startScheduler(t, detect.SchedulerConfig{Load: detect.Fixed(rules("a")), Store: store, Evaluator: advance, Verify: verify})
			sleep(20 * time.Second)
			if err := stop(); !errors.Is(err, wrong) {
				t.Errorf("Run = %v, muốn %v", err, wrong)
			}
			store.with(func(rows map[string]*fakeRow) {
				if len(rows) != 0 {
					t.Errorf("đã ghi %d dòng vào database bị từ chối", len(rows))
				}
			})
		})
	})

	t.Run("tối đa bốn lần chạy cùng lúc", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			store, run := newFakeState(), newBlock()
			startScheduler(t, detect.SchedulerConfig{Load: detect.Fixed(rules("a", "b", "c", "d", "e", "f")), Store: store, Evaluator: run})
			sleep(12 * time.Second)
			if diff := cmp.Diff([]string{"a", "b", "c", "d"}, run.ids()); diff != "" {
				t.Errorf("đang chạy (-muốn +nhận):\n%s", diff)
			}
		})
	})

	t.Run("luật nghi chạy một mình", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			store, run := newFakeState(), newBlock()
			// b còn dấu "đang chạy" của một tiến trình đã chết.
			store.with(func(rows map[string]*fakeRow) {
				rows["b"] = &fakeRow{version: 1, covered: time.Now(), nextRun: time.Now().Add(-time.Second), started: time.Now()}
			})
			startScheduler(t, detect.SchedulerConfig{Load: detect.Fixed(rules("a", "b", "c")), Store: store, Evaluator: run})
			sleep(12 * time.Second)
			if diff := cmp.Diff([]string{"b"}, run.ids()); diff != "" {
				t.Errorf("đang chạy (-muốn +nhận):\n%s", diff)
			}
			if r := store.row(t, "b"); r.crashes != 1 {
				t.Errorf("số lần dừng giữa chừng = %d, muốn 1", r.crashes)
			}
		})
	})

	t.Run("luật nghi đến hạn giữa lúc đang chạy thì chờ cạn", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			store := newFakeState()
			release := make(chan struct{})
			var mu sync.Mutex
			var order []string
			run := evalFunc(func(ctx context.Context, r detect.Rule, _, now time.Time) (detect.Result, error) {
				mu.Lock()
				order = append(order, r.ID)
				mu.Unlock()
				if r.ID == "a" {
					select {
					case <-release:
					case <-ctx.Done():
						return detect.Result{}, ctx.Err()
					}
				}
				return detect.Result{CoveredUntil: now}, nil
			})
			startScheduler(t, detect.SchedulerConfig{Load: detect.Fixed(rules("a", "b", "c")), Store: store, Evaluator: run})
			synctest.Wait() // a đang chạy, b và c đã xong
			// Sau một phút b thành luật nghi; c tới hạn như thường.
			store.with(func(rows map[string]*fakeRow) { rows["b"].crashes = 1 })
			mu.Lock()
			order = nil
			mu.Unlock()
			sleep(90 * time.Second)
			mu.Lock()
			waiting := slices.Clone(order)
			mu.Unlock()
			if len(waiting) != 0 {
				t.Errorf("đã nhận %v khi a còn chạy và có luật nghi chờ", waiting)
			}
			close(release)
			sleep(10 * time.Second)
			mu.Lock()
			defer mu.Unlock()
			if len(order) == 0 || order[0] != "b" {
				t.Errorf("thứ tự sau khi cạn = %v, muốn b trước", order)
			}
		})
	})

	t.Run("trả quyền hỏng thì thử lại, không để lại dấu như một lần sập", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			store := newFakeState()
			cut := evalFunc(func(context.Context, detect.Rule, time.Time, time.Time) (detect.Result, error) {
				store.setDown(true) // PostgreSQL chết giữa lần chạy
				return detect.Result{}, downError{}
			})
			startScheduler(t, detect.SchedulerConfig{Load: detect.Fixed(rules("a")), Store: store, Evaluator: cut})
			synctest.Wait()
			if r := store.row(t, "a"); r.started.IsZero() {
				t.Fatalf("bài sai: dòng = %+v, muốn còn dấu vì chưa trả được", r)
			}
			store.setDown(false)
			sleep(5 * time.Second)
			if r := store.row(t, "a"); !r.started.IsZero() || r.owner != "" || r.crashes != 0 {
				t.Errorf("dòng = %+v; muốn đã trả quyền, không tính là một lần sập", r)
			}
		})
	})

	t.Run("luật paused không được đăng ký hay chạy", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			store := newFakeState()
			r := rules("a", "b")
			r[0].Mode = detect.ModePaused
			startScheduler(t, detect.SchedulerConfig{Load: detect.Fixed(r), Store: store, Evaluator: advance})
			synctest.Wait()
			store.with(func(rows map[string]*fakeRow) {
				if _, ok := rows["a"]; ok || len(rows) != 1 {
					t.Errorf("dòng đã đăng ký = %d, muốn chỉ b", len(rows))
				}
			})
		})
	})
}

// metricValues đọc mọi chuỗi của một counter hay gauge, khoá là giá trị các nhãn nối bằng dấu phẩy
// theo thứ tự tên nhãn.
func metricValues(t *testing.T, reg *prometheus.Registry, name string) map[string]float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, m := range f.GetMetric() {
			var labels []string
			for _, l := range m.GetLabel() {
				labels = append(labels, l.GetValue())
			}
			out[strings.Join(labels, ",")] = m.GetCounter().GetValue() + m.GetGauge().GetValue()
		}
	}
	return out
}

// metered tạo bộ số đo có đăng ký, để bài đọc lại được.
func metered(t *testing.T) (*detect.Metrics, *prometheus.Registry) {
	t.Helper()
	reg := prometheus.NewRegistry()
	m, err := detect.NewMetrics(reg)
	if err != nil {
		t.Fatal(err)
	}
	return m, reg
}

// calls ghi lại lúc mỗi luật được tính, so với lúc bài bắt đầu.
type calls struct {
	mu    sync.Mutex
	begin time.Time
	at    map[string][]time.Duration
}

// newCalls tạo sổ ghi tính giờ từ bây giờ.
func newCalls() *calls { return &calls{begin: time.Now(), at: map[string][]time.Duration{}} }

// add ghi một lần tính của luật id và trả đó là lần thứ mấy.
func (c *calls) add(id string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at[id] = append(c.at[id], time.Since(c.begin))
	return len(c.at[id])
}

// of trả các lần tính của luật id.
func (c *calls) of(id string) []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.at[id])
}

// TestRule_CrashBackoff_Nano14_T16: luật làm sập lần chạy được lùi dần, không quay vòng giết tiến
// trình mỗi 5 giây; một lần chạy tốt đưa nó về bình thường.
func TestRule_CrashBackoff_Nano14_T16(t *testing.T) {
	t.Parallel()

	t.Run("panic liên tiếp: chạy lại ngay một mình, rồi lùi 5 phút, 30 phút, 6 giờ", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			store, seen := newFakeState(), newCalls()
			metrics, reg := metered(t)
			run := evalFunc(func(_ context.Context, r detect.Rule, _, now time.Time) (detect.Result, error) {
				if seen.add(r.ID) <= 4 {
					panic("boom")
				}
				return detect.Result{CoveredUntil: now}, nil
			})
			startScheduler(t, detect.SchedulerConfig{Load: detect.Fixed(rules("a")), Store: store, Evaluator: run, Metrics: metrics})
			sleep(6*time.Hour + 35*time.Minute + 10*time.Second)
			want := []time.Duration{0, 5 * time.Second, 5*time.Minute + 5*time.Second, 35*time.Minute + 5*time.Second, 6*time.Hour + 35*time.Minute + 5*time.Second}
			if diff := cmp.Diff(want, seen.of("a")); diff != "" {
				t.Errorf("các lần chạy (-muốn +nhận):\n%s", diff)
			}
			if r := store.row(t, "a"); r.crashes != 0 || r.lastError != "" || r.disabled {
				t.Errorf("sau lần chạy tốt: %+v; muốn hết đếm, hết lỗi", r)
			}
			if got := metricValues(t, reg, "siem_detect_runs_total")["panic,a"]; got != 4 {
				t.Errorf("siem_detect_runs_total{result=panic} = %v, muốn 4", got)
			}
		})
	})

	t.Run("tiến trình chết hai lần liền thì lùi mà không chạy", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			store, seen := newFakeState(), newCalls()
			store.with(func(rows map[string]*fakeRow) {
				rows["a"] = &fakeRow{
					version: 1, covered: time.Now(), nextRun: time.Now().Add(-time.Second),
					owner: "dead", until: time.Now().Add(-time.Second), started: time.Now().Add(-time.Minute), crashes: 1,
				}
			})
			run := evalFunc(func(_ context.Context, r detect.Rule, _, now time.Time) (detect.Result, error) {
				seen.add(r.ID)
				return detect.Result{CoveredUntil: now}, nil
			})
			startScheduler(t, detect.SchedulerConfig{Load: detect.Fixed(rules("a")), Store: store, Evaluator: run})
			sleep(4 * time.Minute)
			if got := seen.of("a"); len(got) != 0 {
				t.Errorf("đã chạy ở %v trong lúc phải lùi", got)
			}
			if r := store.row(t, "a"); r.crashes != 2 || r.owner != "" || !r.started.IsZero() || r.lastError != "crash" {
				t.Errorf("đang lùi: %+v; muốn 2 lần sập, đã trả quyền, lỗi crash", r)
			}
			sleep(time.Minute)
			if diff := cmp.Diff([]time.Duration{5 * time.Minute}, seen.of("a")); diff != "" {
				t.Errorf("hết lùi (-muốn +nhận):\n%s", diff)
			}
		})
	})
}

// TestRule_InnocentNotDelayed: hai luật đang chạy lúc tiến trình chết thì cả hai thành luật nghi,
// nhưng luật vô can chạy lại ngay; chỉ luật làm sập bị lùi (ADR-0041).
func TestRule_InnocentNotDelayed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		store, seen := newFakeState(), newCalls()
		store.with(func(rows map[string]*fakeRow) {
			for _, id := range []string{"xau", "tot"} {
				rows[id] = &fakeRow{
					version: 1, covered: time.Now(), nextRun: time.Now().Add(-time.Minute),
					owner: "dead", until: time.Now().Add(-time.Second), started: time.Now().Add(-time.Minute),
				}
			}
		})
		run := evalFunc(func(_ context.Context, r detect.Rule, _, now time.Time) (detect.Result, error) {
			seen.add(r.ID)
			if r.ID == "xau" {
				panic("boom")
			}
			return detect.Result{CoveredUntil: now}, nil
		})
		startScheduler(t, detect.SchedulerConfig{Load: detect.Fixed(rules("xau", "tot")), Store: store, Evaluator: run})
		sleep(4 * time.Minute)
		if got := seen.of("tot"); len(got) == 0 || got[0] > 10*time.Second {
			t.Errorf("luật vô can chạy ở %v, muốn trong 10 giây đầu", got)
		}
		if diff := cmp.Diff([]time.Duration{0}, seen.of("xau")); diff != "" {
			t.Errorf("luật làm sập trong 4 phút đầu (-muốn +nhận):\n%s", diff)
		}
		if r := store.row(t, "tot"); r.crashes != 0 {
			t.Errorf("luật vô can còn %d lần sập, muốn 0", r.crashes)
		}
	})
}

// logBuffer gom log của vòng lập lịch; nhiều goroutine ghi cùng lúc được.
type logBuffer struct {
	mu   sync.Mutex
	text strings.Builder
}

// Write thêm một dòng log.
func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.Write(p)
}

// String trả mọi thứ đã ghi.
func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.String()
}

// TestRule_BrokenRuleBesideGood_T16: một luật hỏng theo bất kỳ kiểu nào không làm luật lành trễ
// (NFR-17). Panic được ghi kèm kiểu và stack, không bao giờ giá trị: nó có thể mang nội dung log.
func TestRule_BrokenRuleBesideGood_T16(t *testing.T) {
	t.Parallel()
	const canary = "GIA-TRI-BI-MAT-7f3a"
	tests := []struct {
		name string
		fail func(ctx context.Context) error
	}{
		{"panic", func(context.Context) error { panic(canary) }},
		{"lỗi lập trình", func(context.Context) error { return errors.New("boom") }},
		{"hết giờ sau 30 giây", func(ctx context.Context) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(30 * time.Second):
				return &query.LimitError{Limit: query.LimitTime}
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				store, seen, logs := newFakeState(), newCalls(), &logBuffer{}
				run := evalFunc(func(ctx context.Context, r detect.Rule, _, now time.Time) (detect.Result, error) {
					seen.add(r.ID)
					if r.ID == "hong" {
						return detect.Result{}, tt.fail(ctx)
					}
					return detect.Result{CoveredUntil: now}, nil
				})
				startScheduler(t, detect.SchedulerConfig{
					Load: detect.Fixed(rules("hong", "lanh")), Store: store, Evaluator: run, Log: slog.New(slog.NewJSONHandler(logs, nil)),
				})
				sleep(10*time.Minute + time.Second)
				var want []time.Duration
				for i := range 11 {
					want = append(want, time.Duration(i)*time.Minute)
				}
				if diff := cmp.Diff(want, seen.of("lanh")); diff != "" {
					t.Errorf("luật lành (-muốn +nhận):\n%s", diff)
				}
				if strings.Contains(logs.String(), canary) {
					t.Errorf("giá trị của panic vào log:\n%s", logs)
				}
				if tt.name != "panic" {
					return
				}
				for _, part := range []string{`"panic_type":"string"`, `"stack":"goroutine `, "scheduler_test.go"} {
					if !strings.Contains(logs.String(), part) {
						t.Errorf("log thiếu %s", part)
					}
				}
			})
		})
	}
}

// TestRule_RepeatedFailureIsVisible_Nano9: hết giờ hay hết bộ nhớ ba lần liên tiếp thì luật bị ngắt,
// thấy được ở metric và log; nâng số bản thì chạy lại.
func TestRule_RepeatedFailureIsVisible_Nano9(t *testing.T) {
	t.Parallel()
	// Lỗi chạm trần thật bọc lỗi của kho, vốn tự xếp mình là tạm thời: phải được nhận ra trước đó.
	timeout := &query.LimitError{Limit: query.LimitTime, Err: downError{}}
	memory := &query.LimitError{Limit: query.LimitMemory, Err: downError{}}
	tests := []struct {
		name     string
		results  []error // kết quả của từng lần tính; hết danh sách thì tính tốt
		calls    int     // số lần được tính trong một giờ; 0: không chặn
		disabled bool
	}{
		{"ba lần liên tiếp thì ngắt", []error{timeout, memory, timeout}, 3, true},
		{"lỗi hạ tầng xen giữa không xoá số đếm", []error{timeout, downError{}, memory, downError{}, timeout}, 5, true},
		{"một lần chạy tốt xoá số đếm", []error{timeout, timeout, nil, timeout, timeout}, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				store, seen, logs := newFakeState(), newCalls(), &logBuffer{}
				metrics, reg := metered(t)
				run := evalFunc(func(_ context.Context, r detect.Rule, _, now time.Time) (detect.Result, error) {
					if n := seen.add(r.ID); n <= len(tt.results) && tt.results[n-1] != nil {
						return detect.Result{}, tt.results[n-1]
					}
					return detect.Result{CoveredUntil: now}, nil
				})
				stop := startScheduler(t, detect.SchedulerConfig{
					Load: detect.Fixed(rules("a")), Store: store, Evaluator: run, Metrics: metrics, Log: slog.New(slog.NewJSONHandler(logs, nil)),
				})
				sleep(time.Hour)
				r := store.row(t, "a")
				if r.disabled != tt.disabled {
					t.Fatalf("bị ngắt = %v, muốn %v (dòng %+v)", r.disabled, tt.disabled, r)
				}
				gauge := metricValues(t, reg, "siem_detect_rule_disabled")["a"]
				if !tt.disabled {
					if gauge != 0 || len(seen.of("a")) <= len(tt.results) {
						t.Errorf("gauge = %v, chạy %d lần; muốn 0 và vẫn chạy tiếp", gauge, len(seen.of("a")))
					}
					return
				}
				if got := len(seen.of("a")); got != tt.calls {
					t.Errorf("đã tính %d lần, muốn %d rồi dừng", got, tt.calls)
				}
				if gauge != 1 || metricValues(t, reg, "siem_detect_runs_total")["timeout,a"] != 3 {
					t.Errorf("gauge = %v, runs = %v; muốn 1 và 3 lần timeout", gauge, metricValues(t, reg, "siem_detect_runs_total"))
				}
				if !strings.Contains(logs.String(), `"level":"ERROR","msg":"rule disabled`) {
					t.Errorf("không có log ERROR khi ngắt:\n%s", logs)
				}

				// Người vận hành sửa luật, nâng số bản và khởi động lại.
				if err := stop(); err != nil {
					t.Fatal(err)
				}
				fixed := rules("a")
				fixed[0].Version = 2
				startScheduler(t, detect.SchedulerConfig{Load: detect.Fixed(fixed), Store: store, Evaluator: run, Metrics: metrics})
				sleep(time.Second)
				if r := store.row(t, "a"); r.disabled || len(seen.of("a")) != tt.calls+1 {
					t.Errorf("sau khi nâng bản: %+v, %d lần tính; muốn đã chạy lại", r, len(seen.of("a")))
				}
				if got := metricValues(t, reg, "siem_detect_rule_disabled")["a"]; got != 0 {
					t.Errorf("gauge sau khi nâng bản = %v, muốn 0", got)
				}
			})
		})
	}
}

// TestRule_CatchUpRunsBackToBack_INV06: còn phần trễ thì lần sau chạy ngay, không chờ nhịp; bù 72 giờ
// mất vài giây chứ không phải 6 phút.
func TestRule_CatchUpRunsBackToBack_INV06(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		store, seen := newFakeState(), newCalls()
		run := evalFunc(func(_ context.Context, r detect.Rule, _, now time.Time) (detect.Result, error) {
			return detect.Result{CoveredUntil: now, More: seen.add(r.ID) <= 3}, nil
		})
		startScheduler(t, detect.SchedulerConfig{Load: detect.Fixed(rules("a")), Store: store, Evaluator: run})
		sleep(time.Minute + time.Second)
		if diff := cmp.Diff([]time.Duration{0, 0, 0, 0, time.Minute}, seen.of("a")); diff != "" {
			t.Errorf("các lần chạy (-muốn +nhận):\n%s", diff)
		}
	})
}

// TestRule_LimitedRunIsRecorded: lần chạy bỏ cửa sổ quá trần vẫn dời mốc, nhưng rule status và metric
// phải nói đã bỏ.
func TestRule_LimitedRunIsRecorded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		store := newFakeState()
		metrics, reg := metered(t)
		begin := time.Now()
		run := evalFunc(func(_ context.Context, _ detect.Rule, _, now time.Time) (detect.Result, error) {
			return detect.Result{CoveredUntil: now, Limited: true}, nil
		})
		startScheduler(t, detect.SchedulerConfig{Load: detect.Fixed(rules("a")), Store: store, Evaluator: run, Metrics: metrics})
		synctest.Wait()
		if r := store.row(t, "a"); r.lastError != "limit-rows" || r.nextRun.Sub(begin) != time.Minute {
			t.Errorf("dòng = %+v; muốn lỗi limit và lịch như thường", r)
		}
		if got := metricValues(t, reg, "siem_detect_runs_total")["limit,a"]; got != 1 {
			t.Errorf("siem_detect_runs_total{result=limit} = %v, muốn 1", got)
		}
	})
}

// TestInstance_ReclaimsOwnLeases: jobs có tên cố định bật lại thì bỏ hạn các quyền của chính nó, vì
// tiến trình trước cùng tên đã chết. Đúng một lần: quyền cấp sau đó là của lần chạy này.
func TestInstance_ReclaimsOwnLeases(t *testing.T) {
	t.Parallel()
	// held dựng ba dòng còn hạn 20 giây: a đang chạy dở, c đã nhận chưa chạy, b của tên khác.
	held := func(store *fakeState) {
		store.with(func(rows map[string]*fakeRow) {
			for id, owner := range map[string]string{"a": "may-1", "b": "may-2", "c": "may-1"} {
				rows[id] = &fakeRow{version: 1, covered: time.Now(), nextRun: time.Now(), owner: owner, until: time.Now().Add(20 * time.Second)}
			}
			rows["a"].started = time.Now()
		})
	}
	tests := []struct {
		name    string
		reclaim bool
		early   []string // luật đã chạy sau 10 giây
		expired int
	}{
		{"có tên cố định: nhận lại ngay", true, []string{"a", "c"}, 1},
		{"tên ngẫu nhiên: chờ hết hạn", false, nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				store, seen := newFakeState(), newCalls()
				held(store)
				run := evalFunc(func(_ context.Context, r detect.Rule, _, now time.Time) (detect.Result, error) {
					seen.add(r.ID)
					return detect.Result{CoveredUntil: now}, nil
				})
				startScheduler(t, detect.SchedulerConfig{
					Load: detect.Fixed(rules("a", "b", "c")), Store: store, Evaluator: run, Owner: "may-1", Reclaim: tt.reclaim,
				})
				sleep(10 * time.Second)
				var early []string
				for _, id := range []string{"a", "b", "c"} {
					if len(seen.of(id)) > 0 {
						early = append(early, id)
					}
				}
				if diff := cmp.Diff(tt.early, early); diff != "" {
					t.Errorf("đã chạy sau 10 giây (-muốn +nhận):\n%s", diff)
				}
				sleep(20 * time.Second)
				store.with(func(map[string]*fakeRow) {
					if store.expired != tt.expired {
						t.Errorf("Expire được gọi %d lần, muốn %d", store.expired, tt.expired)
					}
				})
				if len(seen.of("b")) == 0 {
					t.Errorf("quyền hết hạn của tên khác không được ai nhận")
				}
			})
		})
	}
}

// TestScheduler_ReloadsRules: bộ luật được đọc lại mỗi nhịp, nên sửa, tạm dừng hay một phiên bản hỏng có hiệu lực mà
// không khởi động lại jobs.
func TestScheduler_ReloadsRules(t *testing.T) {
	t.Parallel()

	// table là bảng luật giả: bài đổi nó giữa chừng.
	type table struct {
		mu    sync.Mutex
		rules []detect.Rule
	}
	set := func(tb *table, edit func([]detect.Rule)) {
		tb.mu.Lock()
		defer tb.mu.Unlock()
		edit(tb.rules)
	}
	load := func(tb *table) func(context.Context) ([]detect.Rule, error) {
		return func(context.Context) ([]detect.Rule, error) {
			tb.mu.Lock()
			defer tb.mu.Unlock()
			return slices.Clone(tb.rules), nil
		}
	}

	t.Run("phiên bản mới chạy ở nhịp kế", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			store, tb := newFakeState(), &table{rules: rules("a")}
			var mu sync.Mutex
			var seen []int32
			run := evalFunc(func(_ context.Context, r detect.Rule, _, now time.Time) (detect.Result, error) {
				mu.Lock()
				defer mu.Unlock()
				seen = append(seen, r.Version)
				return detect.Result{CoveredUntil: now}, nil
			})
			startScheduler(t, detect.SchedulerConfig{Load: load(tb), Store: store, Evaluator: run})
			synctest.Wait()
			set(tb, func(r []detect.Rule) { r[0].Version = 2 })
			sleep(10 * time.Second)
			mu.Lock()
			defer mu.Unlock()
			if diff := cmp.Diff([]int32{1, 2}, seen); diff != "" {
				t.Errorf("phiên bản đã tính (-muốn +nhận):\n%s", diff)
			}
			if r := store.row(t, "a"); r.version != 2 {
				t.Errorf("số bản đã đăng ký = %d, muốn 2", r.version)
			}
		})
	})

	t.Run("tạm dừng thì thôi chạy và bỏ số đo", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			store, tb := newFakeState(), &table{rules: rules("a")}
			reg := prometheus.NewRegistry()
			metrics, err := detect.NewMetrics(reg)
			if err != nil {
				t.Fatal(err)
			}
			startScheduler(t, detect.SchedulerConfig{Load: load(tb), Store: store, Evaluator: advance, Metrics: metrics})
			sleep(10 * time.Second)
			if _, ok := metricValues(t, reg, "siem_detect_mark_age_seconds")["a"]; !ok {
				t.Fatal("bài sai: chưa có số đo của luật đang chạy")
			}
			set(tb, func(r []detect.Rule) { r[0].Mode = detect.ModePaused })
			sleep(10 * time.Second)
			before := store.row(t, "a").covered
			sleep(5 * time.Minute)
			if got := store.row(t, "a").covered; !got.Equal(before) {
				t.Errorf("luật tạm dừng vẫn chạy: mốc đi từ %v tới %v", before, got)
			}
			if _, ok := metricValues(t, reg, "siem_detect_mark_age_seconds")["a"]; ok {
				t.Error("luật tạm dừng còn số đo tuổi mốc")
			}
		})
	})

	t.Run("phiên bản không biên dịch được thì riêng luật đó đỏ", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			store := newFakeState()
			both := rules("hong", "lanh")
			both[0].Broken = errors.New("x.yaml:8: query: unknown command")
			logs := &logBuffer{}
			startScheduler(t, detect.SchedulerConfig{
				Load: detect.Fixed(both), Store: store, Log: slog.New(slog.NewJSONHandler(logs, nil)),
				Evaluator: evalFunc(func(_ context.Context, r detect.Rule, _, now time.Time) (detect.Result, error) {
					if r.ID == "hong" {
						t.Error("luật hỏng được đưa đi tính")
					}
					return detect.Result{CoveredUntil: now}, nil
				}),
			})
			synctest.Wait()
			start := store.row(t, "hong").covered
			sleep(3 * time.Minute)
			if r := store.row(t, "hong"); r.lastError != "query-error" || !r.covered.Equal(start) || r.disabled {
				t.Errorf("luật hỏng = %+v; muốn query-error, mốc đứng yên, không bị ngắt", r)
			}
			if r := store.row(t, "lanh"); !r.covered.After(start) || r.lastError != "" {
				t.Errorf("luật lành = %+v; muốn vẫn chạy", r)
			}
			if !strings.Contains(logs.String(), "unknown command") {
				t.Errorf("log không nói vì sao luật hỏng:\n%s", logs)
			}
		})
	})

	t.Run("bảng rỗng được cảnh báo đúng một lần", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			logs := &logBuffer{}
			startScheduler(t, detect.SchedulerConfig{
				Load: detect.Fixed(nil), Store: newFakeState(), Evaluator: advance, Log: slog.New(slog.NewJSONHandler(logs, nil)),
			})
			sleep(time.Minute)
			if n := strings.Count(logs.String(), "there are no rules"); n != 1 {
				t.Errorf("số lần cảnh báo = %d, muốn 1", n)
			}
		})
	})
}

// recorder là fakeState nhớ thêm kết quả mỗi lần ghi, và coi mọi lần khớp là một tín hiệu còn phải ghi. Bài về chế độ
// xét đúng hai thứ đó.
type recorder struct {
	*fakeState
	committed []detect.Result
}

// PendingSignals trả một tín hiệu cho mỗi lần khớp, mang cờ bị chặn của nó. Luật khớp từng sự kiện đưa tín hiệu sẵn
// trong matches, mỗi sự kiện một cái, nên chúng được trả nguyên.
func (r *recorder) PendingSignals(_ context.Context, firings []alert.Firing, matches []detect.Signal) ([]detect.Signal, error) {
	out := make([]detect.Signal, len(firings), len(firings)+len(matches))
	for i, f := range firings {
		out[i] = detect.Signal{Entity: f.Entity, Exception: f.Exception}
	}
	return append(out, matches...), nil
}

// Commit nhớ res rồi ghi như fakeState.
func (r *recorder) Commit(ctx context.Context, l detect.Lease, res detect.Result, next time.Duration) (detect.Written, bool, error) {
	r.mu.Lock()
	r.committed = append(r.committed, res)
	r.mu.Unlock()
	return r.fakeState.Commit(ctx, l, res, next)
}

// first trả kết quả của lần ghi đầu.
func (r *recorder) first(t *testing.T) detect.Result {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.committed) == 0 {
		t.Fatal("chưa có lần ghi nào")
	}
	return r.committed[0]
}

// sinkFunc biến một hàm thành detect.SignalSink.
type sinkFunc func(context.Context, []detect.Signal) error

// WriteSignals gọi f.
func (f sinkFunc) WriteSignals(ctx context.Context, signals []detect.Signal) error {
	return f(ctx, signals)
}

// TestRuleMode_Alerting: chế độ quyết định một lần chạy ghi gì. Luật cảnh báo chỉ ra cảnh báo cho cửa sổ kết thúc SAU
// lúc nó vào chế độ đó, còn tín hiệu thì mọi lần khớp đều có; chỉ ghi nhận thì không cảnh báo nào; nháp và tạm dừng
// không chạy.
func TestRuleMode_Alerting(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		mode    detect.Mode
		runs    bool
		alerted []time.Duration // cửa sổ nào ra cảnh báo, tính bằng khoảng cách giờ kết thúc tới giờ chạy
		signals int
	}{
		{detect.ModeAlert, true, []time.Duration{-5 * time.Minute}, 3},
		{detect.ModeRecord, true, nil, 3},
		{detect.ModeDraft, false, nil, 0},
		{detect.ModePaused, false, nil, 0},
	} {
		t.Run(string(tt.mode), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				begin, signals := time.Now(), 0
				rule := rules("a")[0]
				rule.Mode, rule.ModeSince = tt.mode, begin.Add(-10*time.Minute)
				eval := evalFunc(func(_ context.Context, r detect.Rule, _, now time.Time) (detect.Result, error) {
					var firings []alert.Firing
					for _, age := range []time.Duration{15, 10, 5} {
						firings = append(firings, alert.Firing{RuleID: r.ID, WindowEnd: begin.Add(-age * time.Minute)})
					}
					return detect.Result{CoveredUntil: now, Firings: firings}, nil
				})
				store := &recorder{fakeState: newFakeState()}
				startScheduler(t, detect.SchedulerConfig{
					Load: detect.Fixed([]detect.Rule{rule}), Store: store, Evaluator: eval,
					Signals: sinkFunc(func(_ context.Context, s []detect.Signal) error { signals += len(s); return nil }),
				})
				synctest.Wait()
				if !tt.runs {
					store.with(func(rows map[string]*fakeRow) {
						if len(rows) != 0 {
							t.Errorf("luật %s vẫn được nhận chạy", tt.mode)
						}
					})
					return
				}
				res := store.first(t)
				var alerted []time.Duration
				for _, f := range res.Firings {
					alerted = append(alerted, f.WindowEnd.Sub(begin))
				}
				if diff := cmp.Diff(tt.alerted, alerted); diff != "" {
					t.Errorf("cửa sổ ra cảnh báo (-muốn +nhận):\n%s", diff)
				}
				if signals != tt.signals || len(res.Signals) != tt.signals {
					t.Errorf("ghi %d tín hiệu, kết quả mang %d; muốn %d", signals, len(res.Signals), tt.signals)
				}
			})
		})
	}
}

// TestRuleMode_PausedGap_INV06: luật bật lại sau mốc thì lần chạy bắt đầu từ lúc bật, không chạy bù, và đoạn bị bỏ
// thành một khoảng hở lý do paused. Bật từ trước mốc thì không có gì xảy ra.
func TestRuleMode_PausedGap_INV06(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		resumed time.Duration // lúc bật lại so với giờ chạy
		from    time.Duration // mốc mà lần tính nhận
		gap     bool
	}{
		{"bật lại sau mốc", -20 * time.Minute, -20 * time.Minute, true},
		{"bật lại trước mốc", -2 * time.Hour, -time.Hour, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				begin := time.Now()
				mark := begin.Add(-time.Hour)
				rule := rules("a")[0]
				rule.ResumedAt = begin.Add(tt.resumed)
				var got time.Time
				// Lần tính đứng yên ở mốc cũ hơn, như khi chưa đóng thêm được cửa sổ nào.
				eval := evalFunc(func(_ context.Context, _ detect.Rule, from, _ time.Time) (detect.Result, error) {
					got = from
					return detect.Result{CoveredUntil: from.Add(-time.Minute)}, nil
				})
				store := &recorder{fakeState: newFakeState()}
				store.with(func(rows map[string]*fakeRow) { rows["a"] = &fakeRow{version: 1, covered: mark, nextRun: begin} })
				startScheduler(t, detect.SchedulerConfig{Load: detect.Fixed([]detect.Rule{rule}), Store: store, Evaluator: eval})
				synctest.Wait()

				if !got.Equal(begin.Add(tt.from)) {
					t.Errorf("lần tính bắt đầu từ %v, muốn %v", got.Sub(begin), tt.from)
				}
				res := store.first(t)
				var want []detect.Gap
				if tt.gap {
					want = []detect.Gap{{RuleID: "a", Kind: "event_window", Reason: "paused", From: mark, To: rule.ResumedAt}}
				}
				if diff := cmp.Diff(want, res.Gaps); diff != "" {
					t.Errorf("khoảng hở (-muốn +nhận):\n%s", diff)
				}
				if res.CoveredUntil.Before(got) {
					t.Errorf("mốc lùi về %v, trước chỗ bắt đầu", res.CoveredUntil.Sub(begin))
				}
			})
		})
	}
}
