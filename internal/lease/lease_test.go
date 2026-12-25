package lease_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/lease"
)

// Nhịp gia hạn và hai cách mất quyền, trên đồng hồ giả. Mỗi ca kết thúc khi held bị huỷ, hay sau 60
// giây khi quyền còn mãi. synctest còn canh một điều nữa: goroutine nào sống quá bài thì bài treo.
func TestKeep_Synctest(t *testing.T) {
	refused := errors.New("connection refused")
	for _, tc := range []struct {
		name string
		// renew nhận số lần gọi (từ 1) và ctx của lần đó.
		renew func(ctx context.Context, n int) (bool, error)
		late  time.Duration // quyền đã được cấp bao lâu trước khi gọi Keep
		// want là lúc held bị huỷ; 0: còn nguyên sau 60 giây.
		want  time.Duration
		cause error
		calls []time.Duration
	}{
		{
			name:  "gia hạn đều thì giữ mãi",
			renew: func(context.Context, int) (bool, error) { return true, nil },
			calls: []time.Duration{10 * time.Second, 20 * time.Second, 30 * time.Second, 40 * time.Second, 50 * time.Second},
		},
		{
			name:  "bản khác đã nhận",
			renew: func(_ context.Context, n int) (bool, error) { return n < 3, nil },
			want:  30 * time.Second, cause: lease.ErrLost,
			calls: []time.Duration{10 * time.Second, 20 * time.Second, 30 * time.Second},
		},
		{
			name:  "kho từ chối từ đầu",
			renew: func(context.Context, int) (bool, error) { return false, refused },
			want:  25 * time.Second, cause: lease.ErrExpired,
			calls: []time.Duration{10 * time.Second, 20 * time.Second},
		},
		{
			name:  "hỏng một lần rồi được",
			renew: func(_ context.Context, n int) (bool, error) { return n != 1, nilIf(n != 1, refused) },
			calls: []time.Duration{10 * time.Second, 20 * time.Second, 30 * time.Second, 40 * time.Second, 50 * time.Second},
		},
		{
			// Lần gia hạn đầu được nên hạn tính lại từ giây thứ 10: 10 + 25.
			name:  "được một lần rồi kho chết",
			renew: func(_ context.Context, n int) (bool, error) { return n == 1, nilIf(n == 1, refused) },
			want:  35 * time.Second, cause: lease.ErrExpired,
			calls: []time.Duration{10 * time.Second, 20 * time.Second, 30 * time.Second},
		},
		{
			// Kho không trả lời: renew bị cắt sau 5 giây, và hạn 25 giây không chờ nó.
			name:  "kho treo",
			renew: func(ctx context.Context, _ int) (bool, error) { <-ctx.Done(); return false, ctx.Err() },
			want:  25 * time.Second, cause: lease.ErrExpired,
			calls: []time.Duration{10 * time.Second, 20 * time.Second},
		},
		{
			// Câu nhận quyền mất 7 giây mới trả lời: hạn tính từ lúc gửi nó, không từ lúc gọi Keep.
			name:  "hạn tính từ lúc xin quyền",
			renew: func(context.Context, int) (bool, error) { return false, refused },
			late:  7 * time.Second,
			want:  18 * time.Second, cause: lease.ErrExpired,
			calls: []time.Duration{10 * time.Second},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				var calls []time.Duration
				held, stop := lease.Keep(t.Context(), start.Add(-tc.late), func(ctx context.Context) (bool, error) {
					calls = append(calls, time.Since(start)) // chỉ goroutine của Keep ghi; đọc sau stop
					return tc.renew(ctx, len(calls))
				})
				var after time.Duration
				select {
				case <-held.Done():
					after = time.Since(start)
				case <-time.After(59 * time.Second):
				}
				stop()
				if after != tc.want {
					t.Errorf("held bị huỷ sau %v, muốn %v (0 là không bị)", after, tc.want)
				}
				if got := lease.Lost(held); !errors.Is(got, tc.cause) {
					t.Errorf("Lost = %v, muốn %v", got, tc.cause)
				}
				if !slices.Equal(calls, tc.calls) {
					t.Errorf("gia hạn lúc %v, muốn %v", calls, tc.calls)
				}
			})
		})
	}
}

// nilIf trả nil khi ok, không thì err.
func nilIf(ok bool, err error) error {
	if ok {
		return nil
	}
	return err
}

// stop phải gọi được nhiều lần, huỷ held để không ai dùng tiếp, và không bao giờ bị hiểu là mất
// quyền: việc xong bình thường rồi ghi kết quả bằng ctx gốc.
func TestKeep_StopIsNotLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		renewed := 0
		held, stop := lease.Keep(t.Context(), time.Now(), func(context.Context) (bool, error) {
			renewed++
			return true, nil
		})
		time.Sleep(15 * time.Second)
		stop()
		stop()
		if held.Err() == nil {
			t.Error("held còn sống sau stop")
		}
		if err := lease.Lost(held); err != nil {
			t.Errorf("Lost sau stop = %v, muốn nil", err)
		}
		time.Sleep(time.Minute)
		if renewed != 1 {
			t.Errorf("gia hạn %d lần, muốn 1: stop rồi thì không gia hạn nữa", renewed)
		}
	})
}

// Tiến trình tắt giữa chừng: ctx cha huỷ thì held huỷ theo, và đó không phải là mất quyền.
func TestKeep_ParentCancelled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		held, stop := lease.Keep(ctx, time.Now(), func(context.Context) (bool, error) { return true, nil })
		defer stop()
		cancel()
		<-held.Done()
		if err := lease.Lost(held); err != nil {
			t.Errorf("Lost = %v khi tiến trình tắt, muốn nil", err)
		}
	})
}

// Bảng lùi của ADR-0041: lần đầu chạy lại ngay, rồi xa dần, không bao giờ ngắt hẳn.
func TestBackoff(t *testing.T) {
	for crashes, want := range []time.Duration{0, 0, 5 * time.Minute, 30 * time.Minute, 6 * time.Hour, 6 * time.Hour} {
		if got := lease.Backoff(crashes); got != want {
			t.Errorf("Backoff(%d) = %v, muốn %v", crashes, got, want)
		}
	}
}

// Tên cố định thì dùng nguyên; không có thì hai lần gọi ra hai tên, để hai tiến trình trên cùng một
// máy không tưởng quyền của nhau là của mình.
func TestOwner(t *testing.T) {
	if got := lease.Owner("lab"); got != "lab" {
		t.Errorf(`Owner("lab") = %q`, got)
	}
	a, b := lease.Owner(""), lease.Owner("")
	if a == b || strings.Count(a, "-") < 2 {
		t.Errorf("Owner rỗng = %q và %q, muốn hai tên khác nhau dạng máy-tiến trình-ngẫu nhiên", a, b)
	}
}

// idleDB là một job_state không bản jobs nào đụng tới: yêu cầu đặt được, rồi nằm đó mãi.
type idleDB struct{ lease.DB }

// idleRow trả đúng những cột mà câu đặt yêu cầu (hai cột) hay câu đọc trạng thái hỏi.
type idleRow struct{}

// QueryRow cài lease.DB.
func (idleDB) QueryRow(context.Context, string, ...any) pgx.Row { return idleRow{} }

// Scan điền giờ đặt vào cột chuỗi, JSON rỗng vào cột detail, và để mọi cột khác ở giá trị zero.
func (idleRow) Scan(dest ...any) error {
	for _, d := range dest {
		switch v := d.(type) {
		case *string:
			*v = "2026-12-25T10:00:00Z"
		case *[]byte:
			*v = []byte("{}")
		}
	}
	return nil
}

// TestDo_NobodyPicksUp: jobs không chạy thì sau 30 giây người vận hành được biết, thay vì chờ mãi; và bấm
// Ctrl-C trước đó thì về ngay.
func TestDo_NobodyPicksUp(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		if _, err := lease.Do(t.Context(), idleDB{}, "idle", struct{}{}); !errors.Is(err, lease.ErrNotPickedUp) {
			t.Errorf("Do = %v, muốn ErrNotPickedUp", err)
		}
		if took := time.Since(start); took != 30*time.Second {
			t.Errorf("chờ %s, muốn 30 giây", took)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		if _, err := lease.Do(ctx, idleDB{}, "idle", struct{}{}); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Do khi ctx hết hạn = %v", err)
		}
	})
}

// flakyDB là một PostgreSQL chết tới khi up được đặt; sống lại thì không việc nào tới hạn.
type flakyDB struct {
	lease.DB
	up atomic.Bool
}

// noRow là câu trả lời không có dòng nào.
type noRow struct{}

// Scan cài pgx.Row.
func (noRow) Scan(...any) error { return pgx.ErrNoRows }

// Exec cài lease.DB.
func (f *flakyDB) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	if !f.up.Load() {
		return pgconn.CommandTag{}, &net.OpError{Op: "dial", Err: errors.New("connection refused")}
	}
	return pgconn.CommandTag{}, nil
}

// QueryRow cài lease.DB: câu nhận quyền không thấy việc nào, câu đọc trạng thái thấy một việc chưa chạy lần nào.
func (f *flakyDB) QueryRow(_ context.Context, sql string, _ ...any) pgx.Row {
	if strings.HasPrefix(sql, "SELECT") {
		return idleRow{}
	}
	return noRow{}
}

// TestRunner_LogsOutageOnce: PostgreSQL chết bảy phút thì có đúng một dòng ERROR, và một dòng nói nó đã trả lời lại. Mỗi nhịp một ERROR thì
// một lần khởi động lại kho thành một cơn bão; không có dòng nào thì không ai biết việc nền đã ngừng.
func TestRunner_LogsOutageOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var log bytes.Buffer
		db := &flakyDB{}
		r, err := lease.NewRunner(lease.RunnerConfig{
			DB: db, Owner: "a", Log: slog.New(slog.NewTextHandler(&log, nil)),
			Jobs: []lease.Job{{Name: "idle", Period: time.Hour, Retry: time.Minute, Run: func(context.Context, *lease.Held) (lease.Outcome, error) {
				return lease.Outcome{}, nil
			}}},
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		time.Sleep(7 * time.Minute)
		db.up.Store(true)
		time.Sleep(time.Minute)
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		for level, want := range map[string]int{"level=ERROR": 1, "background job store is back": 1} {
			if got := strings.Count(log.String(), level); got != want {
				t.Errorf("%d dòng có %q, muốn %d", got, level, want)
			}
		}
	})
}

// TestParseDump: đọc lại đúng thứ mà DumpSQL viết ra; việc chưa có lượt nào tốt thì không có báo cáo.
func TestParseDump(t *testing.T) {
	t.Parallel()
	jobs, err := lease.ParseDump(`{"a": {"last_ok_at": "2026-12-25T10:00:00.5+00:00", "report": {"n": 3}}, "b": {"last_ok_at": null, "report": null}}`)
	if err != nil {
		t.Fatal(err)
	}
	type report struct{ N int }
	if rep, ok := lease.ReportOf[report](jobs["a"]); !ok || rep.N != 3 || jobs["a"].LastOK.IsZero() {
		t.Errorf("việc a: %+v, %v", rep, ok)
	}
	for _, name := range []string{"b", "không có"} {
		if rep, ok := lease.ReportOf[report](jobs[name]); ok {
			t.Errorf("việc %s: %+v, muốn chưa biết", name, rep)
		}
	}
	if _, err := lease.ParseDump("lỗi của psql"); err == nil {
		t.Error("nhận một câu trả lời không phải JSON")
	}
}
