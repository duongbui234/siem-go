package detect_test

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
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
}

// free báo dòng nhận được lúc now: đúng bản, tới hạn và không ai giữ.
func (r *fakeRow) free(ref detect.RuleRef, now time.Time) bool {
	return r.version == ref.Version && !r.nextRun.After(now) && r.until.Before(now)
}

// suspect báo dòng thuộc luật nghi (ADR-0041).
func (r *fakeRow) suspect() bool { return r.crashes > 0 || !r.started.IsZero() }

// fakeState làm đúng nghĩa của từng câu SQL ở LLD 04 mục 3.7, 3.8 trên một map. Bản PostgreSQL thật
// được thử riêng ở bài integration; bản giả chỉ để đồng hồ của synctest điều khiển được thời gian.
type fakeState struct {
	mu   sync.Mutex
	rows map[string]*fakeRow
	down bool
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
		r.version, r.crashes, r.nextRun = ref.Version, 0, time.Now()
	}
	return r.version, nil
}

// Marks trả tuổi mốc của các luật.
func (s *fakeState) Marks(_ context.Context, ids []string) (map[string]time.Duration, error) {
	unlock, err := s.call()
	if err != nil {
		return nil, err
	}
	defer unlock()
	ages := map[string]time.Duration{}
	for _, id := range ids {
		if r, ok := s.rows[id]; ok {
			ages[id] = time.Since(r.covered)
		}
	}
	return ages, nil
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
	r.owner, r.until, r.started, r.crashes, r.lastError = "", time.Time{}, time.Time{}, 0, ""
	var w detect.Written
	for range res.Firings {
		w.Alerts = append(w.Alerts, detect.Recorded{Outcome: alert.Created})
	}
	return w, true, nil
}

// Release trả quyền mà không dời mốc.
func (s *fakeState) Release(_ context.Context, l detect.Lease, next time.Duration, lastError string) error {
	unlock, err := s.call()
	if err != nil {
		return err
	}
	defer unlock()
	r := s.rows[l.RuleID]
	if r.epoch != l.Epoch || r.owner != l.Owner {
		return nil
	}
	r.owner, r.until, r.started, r.nextRun = "", time.Time{}, time.Time{}, time.Now().Add(next)
	if lastError != "" {
		r.lastError = lastError
	}
	return nil
}

// evalFunc biến một hàm thành detect.Evaluator.
type evalFunc func(ctx context.Context, r detect.Rule, mark, now time.Time) (detect.Result, error)

// Evaluate gọi f.
func (f evalFunc) Evaluate(ctx context.Context, r detect.Rule, mark, now time.Time) (detect.Result, error) {
	return f(ctx, r, mark, now)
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
		out = append(out, detect.Rule{ID: id, Version: 1, Every: time.Minute, Window: 5 * time.Minute})
	}
	return out
}

// startScheduler chạy một vòng lập lịch trong bong bóng synctest và trả hàm tắt nó; hàm tắt trả lỗi
// của Run. Bài không tự tắt thì Cleanup tắt, để không goroutine nào sống quá bong bóng.
func startScheduler(t *testing.T, cfg detect.SchedulerConfig) (stop func() error) {
	t.Helper()
	cfg.Owner = "test-owner"
	cfg.Log = slog.New(slog.DiscardHandler)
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
			startScheduler(t, detect.SchedulerConfig{Rules: rules("a"), Store: store, Evaluator: advance})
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
			startScheduler(t, detect.SchedulerConfig{Rules: rules("a"), Store: store, Evaluator: slow})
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
			startScheduler(t, detect.SchedulerConfig{Rules: rules("a"), Store: store, Evaluator: run})
			synctest.Wait()
			begin := store.row(t, "a").covered
			store.with(func(rows map[string]*fakeRow) { rows["a"].epoch, rows["a"].owner = 2, "other" })
			sleep(10 * time.Second)
			after, cause := run.stopped("a")
			if after != 10*time.Second || !errors.Is(cause, detect.ErrLeaseLost) {
				t.Errorf("huỷ sau %v vì %v; muốn sau 10s vì ErrLeaseLost", after, cause)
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
			startScheduler(t, detect.SchedulerConfig{Rules: rules("a"), Store: store, Evaluator: run})
			synctest.Wait()
			store.setDown(true)
			sleep(40 * time.Second)
			after, cause := run.stopped("a")
			if after != 25*time.Second || !errors.Is(cause, detect.ErrLeaseExpired) {
				t.Errorf("huỷ sau %v vì %v; muốn sau 25s vì ErrLeaseExpired", after, cause)
			}
		})
	})

	t.Run("tắt êm huỷ lần chạy rồi trả quyền và xoá dấu", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			store, run := newFakeState(), newBlock()
			stop := startScheduler(t, detect.SchedulerConfig{Rules: rules("a"), Store: store, Evaluator: run})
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
			{"tạm thời, luật thưa", downError{}, time.Hour, time.Minute, "unavailable"},
			{"tạm thời, luật dày", downError{}, 10 * time.Second, 10 * time.Second, "unavailable"},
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
					startScheduler(t, detect.SchedulerConfig{Rules: rule, Store: store, Evaluator: fail})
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
			startScheduler(t, detect.SchedulerConfig{Rules: rules("a"), Store: store, Evaluator: advance, Report: report})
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
			stop := startScheduler(t, detect.SchedulerConfig{Rules: rules("a"), Store: store, Evaluator: advance, Verify: verify})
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
			startScheduler(t, detect.SchedulerConfig{Rules: rules("a", "b", "c", "d", "e", "f"), Store: store, Evaluator: run})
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
			startScheduler(t, detect.SchedulerConfig{Rules: rules("a", "b", "c"), Store: store, Evaluator: run})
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
			startScheduler(t, detect.SchedulerConfig{Rules: rules("a", "b", "c"), Store: store, Evaluator: run})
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
			startScheduler(t, detect.SchedulerConfig{Rules: rules("a"), Store: store, Evaluator: cut})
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
			r[0].Paused = true
			startScheduler(t, detect.SchedulerConfig{Rules: r, Store: store, Evaluator: advance})
			synctest.Wait()
			store.with(func(rows map[string]*fakeRow) {
				if _, ok := rows["a"]; ok || len(rows) != 1 {
					t.Errorf("dòng đã đăng ký = %d, muốn chỉ b", len(rows))
				}
			})
		})
	})
}
