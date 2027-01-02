package app

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/health"
)

// waiter là target sẵn sàng ngay và trả về khi ctx bị huỷ; done (nếu có) được gọi lúc đó.
type waiter struct{ done func() }

// Run chờ ctx bị huỷ.
func (w waiter) Run(ctx context.Context, p *health.Probe) error {
	p.SetReady(true)
	<-ctx.Done()
	if w.done != nil {
		w.done()
	}
	return nil
}

// Close không có gì để đóng.
func (waiter) Close(context.Context) error { return nil }

// newProcess dựng process như Run làm, với một target ingest và khoảng chờ delay.
func newProcess(svc Service, delay time.Duration) *process {
	p := &process{log: slog.New(slog.DiscardHandler), checker: health.NewChecker(nil), timeout: 30 * time.Second, drainDelay: delay}
	p.services = []running{{name: "ingest", svc: svc, log: p.log, probe: p.checker.Probe("ingest")}}
	return p
}

// TestTargets_Drains: chỉ hai target có cổng nằm sau máy cân bằng tải mới mang cờ. Thêm cờ cho target đọc Kafka thì mỗi lần thay
// tiến trình chậm thêm 8 giây mà không ai được lợi; thiếu cờ ở ingest hay api thì mỗi lần thay là một loạt yêu cầu lỗi.
func TestTargets_Drains(t *testing.T) {
	t.Parallel()
	var got []string
	for _, tg := range defaultTargets() {
		if tg.Drains {
			got = append(got, tg.Name)
		}
	}
	slices.Sort(got)
	if want := []string{"api", "ingest"}; !slices.Equal(got, want) {
		t.Errorf("target có Drains: %v, muốn %v", got, want)
	}
}

// TestProcess_LeavingAtOnce: leaving (chỗ xoá dòng nhịp sống) được gọi đúng một lần, ngay lúc bắt đầu tắt, khi /readyz đã 503
// và trước khi target bị huỷ; cũng được gọi khi tắt vì lỗi, không thì các bản khác đếm thừa một bản tới khi dòng hết hạn.
func TestProcess_LeavingAtOnce(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		failed bool
		cancel time.Duration // target bị huỷ sau ngần này
	}{
		{name: "SIGTERM", cancel: 8 * time.Second},
		{name: "tắt vì lỗi", failed: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				start := time.Now()
				var events []string
				p := newProcess(waiter{done: func() { events = append(events, "target "+time.Since(start).String()) }}, 8*time.Second)
				p.leaving = func() {
					if !closedNow(p.services[0].probe.Draining()) {
						t.Error("leaving chạy trước khi /readyz thành 503")
					}
					events = append(events, "leaving "+time.Since(start).String())
				}
				admin := make(chan error, 1)
				if tt.failed {
					admin <- errors.New("boom")
				} else {
					cancel()
				}
				err := p.run(ctx, admin)
				if (err != nil) != tt.failed {
					t.Errorf("run = %v", err)
				}
				if want := []string{"leaving 0s", "target " + tt.cancel.String()}; !slices.Equal(events, want) {
					t.Errorf("thứ tự %v, muốn %v", events, want)
				}
			})
		})
	}
}

// closedNow cho biết c đã đóng chưa.
func closedNow(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// TestProcess_Watchers: watcher trả về thì sao, theo lúc nó trả về. Vòng nhịp sống trả nil ngay sau leaving, trong khoảng chờ:
// đó là bình thường và không được cắt ngắn 8 giây. Trả nil khi chưa ai bảo tắt là nó đã bỏ việc: tiến trình dừng với lỗi.
func TestProcess_Watchers(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")
	for _, tt := range []struct {
		name string
		at   time.Duration // trả về sau ngần này kể từ SIGTERM; âm: trước SIGTERM
		err  error
		stop time.Duration // tắt xong sau ngần này kể từ SIGTERM
		want string        // phần phải có trong lỗi; rỗng là không lỗi
	}{
		{name: "nil trong khoảng chờ", at: time.Second, stop: 8 * time.Second},
		{name: "lỗi trong khoảng chờ", at: time.Second, err: boom, stop: time.Second, want: "boom"},
		{name: "nil trước khi tắt", at: -time.Second, stop: -time.Second, want: "background check: exited before shutdown"},
		{name: "không chịu dừng", at: time.Hour, stop: 30 * time.Second, want: "waiting for 1 background check(s)"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				const before = time.Minute // tiến trình chạy một phút rồi mới nhận SIGTERM
				term := time.Now().Add(before)
				time.AfterFunc(before, cancel)
				returned := make(chan struct{}) // bong bóng synctest đòi mọi goroutine về trước khi bài xong
				p := newProcess(waiter{}, 8*time.Second)
				err := p.run(ctx, nil, func(context.Context) error {
					defer close(returned)
					time.Sleep(before + tt.at)
					return tt.err
				})
				if elapsed := time.Since(term); elapsed != tt.stop {
					t.Errorf("tắt xong ở %v so với SIGTERM, muốn %v", elapsed, tt.stop)
				}
				if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
					t.Errorf("run = %v, muốn lỗi chứa %q", err, tt.want)
				}
				<-returned
			})
		})
	}
}
