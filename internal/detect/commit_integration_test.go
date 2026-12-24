//go:build integration

package detect_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/detect"
)

// Seam: PostgresState trên PostgreSQL thật, đúng như vòng lập lịch gọi. Kết quả đọc lại bằng kho
// cảnh báo và Status, không bằng câu SQL tự viết.

// mustAcquire đăng ký luật mã "r" rồi nhận quyền chạy nó cho owner.
func mustAcquire(t *testing.T, store *detect.PostgresState, owner string) detect.Lease {
	t.Helper()
	ref := []detect.RuleRef{{ID: "r", Version: 1}}
	if _, err := store.Register(t.Context(), ref[0]); err != nil {
		t.Fatalf("Register: %v", err)
	}
	leases, err := store.Acquire(t.Context(), owner, ref, 1)
	if err != nil || len(leases) != 1 {
		t.Fatalf("Acquire %s = %v, %v; muốn một quyền", owner, leases, err)
	}
	return leases[0]
}

// outcome là một lần tính xong: một cảnh báo cho địa chỉ src với count lần, và một khoảng hở.
func outcome(src string, count int64, until time.Time) detect.Result {
	window := until.Truncate(5 * time.Minute)
	f := firing(detect.Rule{ID: "r", Version: 1, Name: "r", Severity: alert.SeverityHigh, Window: 5 * time.Minute, Query: "q"},
		window, src, count, window, window)
	return detect.Result{
		CoveredUntil: until,
		Firings:      []alert.Firing{f},
		Gaps: []detect.Gap{{
			RuleID: "r", Kind: "event_window", Reason: "too_old", From: window.Add(-time.Hour), To: window,
		}},
	}
}

// stored đọc mọi thứ một lần ghi có thể để lại: số đếm của từng cảnh báo theo địa chỉ, số khoảng hở
// và mốc của luật.
func stored(t *testing.T, admin *pgxpool.Pool) (alerts map[string]int64, gaps int, mark time.Time) {
	t.Helper()
	list, err := alert.NewStore(admin).List(t.Context(), "", alert.Position{}, 100)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	alerts = map[string]int64{}
	for _, a := range list {
		alerts[a.Entity[0].Value] = a.EventCount
	}
	rules, found, err := detect.Status(t.Context(), admin, 100)
	if err != nil || len(rules) != 1 {
		t.Fatalf("Status = %v, %v; muốn một luật", rules, err)
	}
	return alerts, len(found), rules[0].Mark
}

// TestRule_FrozenWorker_INV14: tiến trình đứng hình quá hạn quyền, bản khác nhận việc, rồi nó tỉnh
// và ghi. Lần ghi bị từ chối trọn: không cảnh báo, không khoảng hở, mốc không đổi. Chủ mới ghi được.
func TestRule_FrozenWorker_INV14(t *testing.T) {
	t.Parallel()
	admin, cfg := database(t)
	store := detect.NewPostgresState(connect(t, cfg.PostgresDSN), cfg.Install.ID)
	ctx := t.Context()
	frozen := mustAcquire(t, store, "a")
	if _, held, err := store.Start(ctx, frozen); err != nil || !held {
		t.Fatalf("Start a = %v, %v", held, err)
	}
	exec(t, admin, `UPDATE siem.rule_state SET lease_until = now() - interval '1 second'`)
	fresh, ok, err := store.AcquireSuspect(ctx, "b", []detect.RuleRef{{ID: "r", Version: 1}})
	if err != nil || !ok {
		t.Fatalf("AcquireSuspect b = %v, %v", ok, err)
	}

	later := frozen.Mark.Add(time.Minute)
	written, held, err := store.Commit(ctx, frozen, outcome("6.6.6.6", 99, later), time.Minute)
	if err != nil || held || !cmp.Equal(written, detect.Written{}) {
		t.Fatalf("Commit của chủ cũ = %v, %v, %v; muốn bị từ chối và không ghi gì", written, held, err)
	}
	alerts, gaps, mark := stored(t, admin)
	if len(alerts) != 0 || gaps != 0 || !mark.Equal(frozen.Mark) {
		t.Fatalf("sau lần ghi bị từ chối: cảnh báo %v, %d khoảng hở, mốc %v", alerts, gaps, mark)
	}

	written, held, err = store.Commit(ctx, fresh, outcome("45.9.1.2", 12, later), time.Minute)
	if err != nil || !held || len(written.Alerts) != 1 || written.Alerts[0].Outcome != alert.Created || len(written.Gaps) != 1 {
		t.Fatalf("Commit của chủ mới = %+v, %v, %v; muốn một cảnh báo mới và một khoảng hở mới", written, held, err)
	}
	alerts, gaps, mark = stored(t, admin)
	if diff := cmp.Diff(map[string]int64{"45.9.1.2": 12}, alerts); diff != "" || gaps != 1 || !mark.Equal(later) {
		t.Errorf("sau lần ghi tốt: %d khoảng hở, mốc %v, cảnh báo (-muốn +nhận):\n%s", gaps, mark, diff)
	}
}

// Một câu trong lần ghi hỏng thì cả giao dịch bỏ: không nửa nào ở lại và mốc đứng yên.
func TestStateStore_CommitIsAtomic(t *testing.T) {
	t.Parallel()
	admin, cfg := database(t)
	store := detect.NewPostgresState(connect(t, cfg.PostgresDSN), cfg.Install.ID)
	lease := mustAcquire(t, store, "a")
	res := outcome("45.9.1.2", 12, lease.Mark.Add(time.Minute))
	broken := res.Firings[0]
	broken.Entity = nil // bảng đòi một hay hai trường thực thể
	res.Firings = append(res.Firings, broken)

	if written, held, err := store.Commit(t.Context(), lease, res, time.Minute); err == nil || held || !cmp.Equal(written, detect.Written{}) {
		t.Fatalf("Commit = %v, %v, %v; muốn lỗi", written, held, err)
	}
	if alerts, gaps, mark := stored(t, admin); len(alerts) != 0 || gaps != 0 || !mark.Equal(lease.Mark) {
		t.Errorf("còn lại: cảnh báo %v, %d khoảng hở, mốc dời %v", alerts, gaps, mark.Sub(lease.Mark))
	}
}

// replyLost là pool mà câu COMMIT "mất hồi đáp": applied = true thì PostgreSQL đã ghi thật, false thì
// đường đứt trước khi ghi. Người gọi thấy cùng một lỗi mạng trong cả hai.
type replyLost struct {
	*pgxpool.Pool
	applied bool
}

// Begin mở giao dịch thật rồi bọc nó.
func (r replyLost) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := r.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return lostTx{Tx: tx, applied: r.applied}, nil
}

// lostTx là giao dịch của replyLost.
type lostTx struct {
	pgx.Tx
	applied bool
}

// Commit ghi hay bỏ tuỳ applied, rồi luôn báo lỗi mạng.
func (t lostTx) Commit(ctx context.Context) error {
	end := t.Rollback
	if t.applied {
		end = t.Tx.Commit
	}
	if err := end(ctx); err != nil {
		return err
	}
	return errors.New("connection reset while reading the commit reply")
}

// Commit không rõ kết quả thì đọc lại mốc: đã ghi là thành công, chưa ghi là lỗi để lần sau làm lại.
func TestStateStore_UnclearCommit(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		applied bool
	}{{"đã ghi", true}, {"chưa ghi", false}} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			admin, cfg := database(t)
			pool := connect(t, cfg.PostgresDSN)
			store := detect.NewPostgresState(replyLost{Pool: pool, applied: tt.applied}, cfg.Install.ID)
			lease := mustAcquire(t, store, "a")

			written, held, err := store.Commit(t.Context(), lease, outcome("45.9.1.2", 12, lease.Mark.Add(time.Minute)), time.Minute)
			if tt.applied {
				if err != nil || !held || len(written.Alerts) != 1 {
					t.Errorf("Commit = %v, %v, %v; muốn thành công", written, held, err)
				}
				return
			}
			if err == nil || held || !cmp.Equal(written, detect.Written{}) {
				t.Errorf("Commit = %v, %v, %v; muốn lỗi", written, held, err)
			}
			if alerts, _, _ := stored(t, admin); len(alerts) != 0 {
				t.Errorf("cảnh báo ở lại sau khi bỏ giao dịch: %v", alerts)
			}
		})
	}
}
