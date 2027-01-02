package app_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/platform/health"
)

// Tắt có thứ tự (LLD 15c mục 3.5), trên app.Run với target giả và đồng hồ giả. Đường thật, có SIGTERM, Kafka và tải, ở
// internal/e2e/shutdown_test.go.

// serviceFunc là một target chỉ gồm hàm Run.
type serviceFunc func(ctx context.Context, p *health.Probe) error

// Run gọi chính hàm đó.
func (f serviceFunc) Run(ctx context.Context, p *health.Probe) error { return f(ctx, p) }

// Close không có gì để đóng.
func (serviceFunc) Close(context.Context) error { return nil }

// draining dựng target tên name chạy f; drains là cờ Target.Drains.
func draining(name string, drains bool, f serviceFunc) app.Target {
	return app.Target{Name: name, Drains: drains, New: func(context.Context, app.Deps) (app.Service, error) { return f, nil }}
}

// idle là target không làm gì: sẵn sàng ngay, và trả về ngay khi ctx bị huỷ.
func idle(ctx context.Context, p *health.Probe) error {
	p.SetReady(true)
	<-ctx.Done()
	return nil
}

// door là target có một cổng HTTP trên l, dựng đúng như ingest và api: bọc health.CloseWhenDraining, và chỉ Shutdown khi ctx
// bị huỷ.
func door(l net.Listener) serviceFunc {
	return func(ctx context.Context, p *health.Probe) error {
		srv := &http.Server{
			ReadHeaderTimeout: 5 * time.Second,
			Handler: health.CloseWhenDraining(p.Draining(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			})),
		}
		served := make(chan error, 1)
		go func() { served <- srv.Serve(l) }()
		p.SetReady(true)
		<-ctx.Done()
		err := srv.Shutdown(context.WithoutCancel(ctx))
		if got := <-served; !errors.Is(got, http.ErrServerClosed) {
			return got
		}
		return err
	}
}

// shutdownDelay đọc trường delay của dòng "shutting down" trong log; ok false khi không có đúng một dòng như vậy.
func shutdownDelay(t *testing.T, logs *logBuffer) (delay time.Duration, ok bool) {
	t.Helper()
	n := 0
	for _, line := range logs.lines() {
		var rec struct {
			Msg   string
			Delay time.Duration
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("dòng log không phải JSON: %s", line)
		}
		if rec.Msg == "shutting down" {
			n++
			delay = rec.Delay
		}
	}
	return delay, n == 1
}

// TestRun_DrainDelayKeepsAccepting: ở kiểu lab, SIGTERM làm /readyz thành 503 ngay, nhưng cổng còn nhận tới giây thứ 8: giây
// thứ 5 một kết nối mới vẫn được 200, kèm "Connection: close"; giây thứ 9 cổng đã đóng. Một kết nối giữ sẵn từ trước cũng
// được phục vụ rồi mới khép, nên máy cân bằng tải không gặp lỗi nào trong 8 giây đó.
func TestRun_DrainDelayKeepsAccepting(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		adminListener, web := newPipeListener(), newPipeListener()
		done := run(ctx, adminListener, []string{"-target=ingest"}, nil, draining("ingest", true, door(web)))
		adm := newAdmin(t, adminListener)
		// Giữ kết nối, như HAProxy giữ một bể kết nối tới máy phía sau.
		kept := &http.Client{Transport: &http.Transport{DialContext: web.dial}}
		defer kept.CloseIdleConnections()
		// get gửi một yêu cầu và trả mã cùng việc máy chủ có bảo đóng kết nối không.
		get := func(c *http.Client) (code int, closing bool, err error) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://ingest/", http.NoBody)
			if err != nil {
				return 0, false, err
			}
			resp, err := c.Do(req)
			if err != nil {
				return 0, false, err
			}
			_, err = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			return resp.StatusCode, resp.Close, err
		}
		synctest.Wait()
		if code, closing, err := get(kept); err != nil || code != http.StatusOK || closing {
			t.Fatalf("trước khi tắt: mã %d, đóng %v, lỗi %v; muốn 200 và giữ kết nối", code, closing, err)
		}

		start := time.Now()
		cancel() // SIGTERM
		synctest.Wait()
		if code, _ := adm.get("/readyz"); code != http.StatusServiceUnavailable {
			t.Errorf("/readyz = %d ngay sau SIGTERM, muốn 503", code)
		}
		if code, closing, err := get(kept); err != nil || code != http.StatusOK || !closing {
			t.Errorf("kết nối giữ sẵn: mã %d, đóng %v, lỗi %v; muốn 200 kèm Connection: close", code, closing, err)
		}
		time.Sleep(5 * time.Second)
		fresh := &http.Client{Transport: &http.Transport{DialContext: web.dial}}
		defer fresh.CloseIdleConnections()
		if code, closing, err := get(fresh); err != nil || code != http.StatusOK || !closing {
			t.Errorf("giây thứ 5, kết nối mới: mã %d, đóng %v, lỗi %v; muốn 200 kèm Connection: close", code, closing, err)
		}
		time.Sleep(4 * time.Second)
		if _, err := web.dial(t.Context(), "", ""); !errors.Is(err, net.ErrClosed) {
			t.Errorf("giây thứ 9: nối vào cổng = %v, muốn bị từ chối", err)
		}
		if err := <-done; err != nil {
			t.Errorf("Run = %v, muốn nil", err)
		}
		if elapsed := time.Since(start); elapsed != 9*time.Second {
			t.Errorf("kết quả của Run tới sau %v, muốn có sẵn ở giây thứ 9", elapsed)
		}
	})
}

// TestRun_DrainDelayWhere: ai chờ và chờ bao lâu. Kiểu single, kể cả -target=all có ingest và api, tắt ngay như trước khi có
// khoảng chờ; kiểu nhiều bản chỉ chờ khi có target mang cờ Drains, và cả tiến trình chờ đúng một lần dù có hai target như vậy.
// Dòng log "shutting down" phải nói đúng số đó.
func TestRun_DrainDelayWhere(t *testing.T) {
	t.Parallel()
	all := []app.Target{draining("ingest", true, idle), draining("normalizer", false, idle), draining("api", true, idle)}
	for _, tt := range []struct {
		name, target string
		env          []string
		want         time.Duration
	}{
		{name: "single, all", target: "all", env: []string{"SIEM_INSTALL_PROFILE=single"}},
		{name: "single, ingest", target: "ingest", env: []string{"SIEM_INSTALL_PROFILE=single"}},
		{name: "lab, ingest", target: "ingest", want: 8 * time.Second},
		{name: "cluster, api", target: "api", env: []string{"SIEM_INSTALL_PROFILE=cluster"}, want: 8 * time.Second},
		{name: "lab, all", target: "all", want: 8 * time.Second},
		{name: "lab, target không có cổng", target: "normalizer"},
		{name: "lab, tắt khoảng chờ", target: "ingest", env: []string{"SIEM_SHUTDOWN_DRAIN_DELAY=0s"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				logs := &logBuffer{}
				done := runLogged(ctx, newPipeListener(), logs, []string{"-target=" + tt.target}, tt.env, all...)
				synctest.Wait()
				start := time.Now()
				cancel()
				if err := <-done; err != nil {
					t.Fatalf("Run = %v", err)
				}
				if elapsed := time.Since(start); elapsed != tt.want {
					t.Errorf("tắt mất %v, muốn %v", elapsed, tt.want)
				}
				if got, ok := shutdownDelay(t, logs); !ok || got != tt.want {
					t.Errorf("log nói khoảng chờ %v (đúng một dòng: %v), muốn %v", got, ok, tt.want)
				}
			})
		})
	}
}

// TestRun_FailureSkipsDrainDelay: tắt vì một target hỏng thì không chờ: phần còn lại có thể cũng đang hỏng, giữ nó nhận thêm 8
// giây là sai. /readyz 503 và target kia bị huỷ ngay.
func TestRun_FailureSkipsDrainDelay(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		boom := errors.New("boom")
		start := time.Now()
		logs := &logBuffer{}
		err := <-runLogged(t.Context(), newPipeListener(), logs, []string{"-target=all"}, nil,
			draining("ingest", true, idle),
			draining("normalizer", false, func(context.Context, *health.Probe) error { return boom }))
		if !errors.Is(err, boom) || app.ExitCode(err) != 1 {
			t.Errorf("Run = %v, muốn bọc lỗi của target, mã 1", err)
		}
		if elapsed := time.Since(start); elapsed != 0 {
			t.Errorf("tắt vì lỗi mất %v, muốn ngay", elapsed)
		}
		if got, ok := shutdownDelay(t, logs); !ok || got != 0 {
			t.Errorf("log nói khoảng chờ %v (đúng một dòng: %v), muốn 0", got, ok)
		}
	})
}

// TestRun_TargetDiesWhileDraining: có thứ hỏng ở giây thứ 3 của khoảng chờ thì thôi chờ, tắt nốt ngay, và lỗi đó được trả về.
// Target trả nil lúc này cũng là hỏng: ctx của nó chưa bị huỷ, tức nó tự bỏ việc trong khi máy cân bằng tải còn gửi tới.
func TestRun_TargetDiesWhileDraining(t *testing.T) {
	t.Parallel()
	const at = 3 * time.Second
	boom := errors.New("boom")
	// dies trả target sẵn sàng ngay và trả err ở giây thứ 3 sau khi nó thấy tiến trình bắt đầu tắt.
	dies := func(err error) serviceFunc {
		return func(_ context.Context, p *health.Probe) error {
			p.SetReady(true)
			<-p.Draining()
			time.Sleep(at)
			return err
		}
	}
	for _, tt := range []struct {
		name      string
		other     serviceFunc
		killAdmin bool
		want      string
	}{
		{name: "target trả lỗi", other: dies(boom), want: "target normalizer: boom"},
		{name: "target trả nil", other: dies(nil), want: "target normalizer: exited before shutdown"},
		{name: "cổng quản trị chết", other: idle, killAdmin: true, want: "admin server"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				l := newPipeListener()
				done := run(ctx, l, []string{"-target=all"}, nil, draining("ingest", true, idle), draining("normalizer", false, tt.other))
				synctest.Wait()
				start := time.Now()
				cancel()
				if tt.killAdmin {
					time.Sleep(at)
					_ = l.Close()
				}
				err := <-done
				if err == nil || !strings.Contains(err.Error(), tt.want) || app.ExitCode(err) != 1 {
					t.Errorf("Run = %v, muốn lỗi chứa %q, mã 1", err, tt.want)
				}
				if strings.Contains(err.Error(), "timed out") {
					t.Errorf("Run = %v: chờ một thứ đã trả về", err)
				}
				if elapsed := time.Since(start); elapsed != at {
					t.Errorf("tắt xong sau %v, muốn %v", elapsed, at)
				}
			})
		})
	}
}

// TestRun_TimeoutIncludesDrainDelay: hạn tắt tính từ SIGTERM chứ không từ lúc hết khoảng chờ, không thì tiến trình treo sống 38
// giây và bị trình quản lý giết trước khi nói được vì sao.
func TestRun_TimeoutIncludesDrainDelay(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		release := make(chan struct{})
		defer close(release)
		done := run(ctx, newPipeListener(), []string{"-target=ingest"}, nil,
			draining("ingest", true, func(_ context.Context, p *health.Probe) error {
				p.SetReady(true)
				<-release // không bao giờ xong trong hạn
				return nil
			}))
		synctest.Wait()
		start := time.Now()
		cancel()
		err := <-done
		if elapsed := time.Since(start); elapsed != 30*time.Second {
			t.Errorf("Run trả về sau %v, muốn đúng 30s", elapsed)
		}
		if app.ExitCode(err) != 1 || !strings.Contains(err.Error(), "waiting for ingest") {
			t.Errorf("Run = %v, muốn lỗi nêu ingest, mã 1", err)
		}
	})
}

// TestRun_BackgroundKeepsRunningWhileDraining: trong khoảng chờ, mọi target khác của tiến trình cũng chạy tiếp, để log vừa nhận
// được xử lý nốt: không target nào bị huỷ trước khi cổng đóng.
func TestRun_BackgroundKeepsRunningWhileDraining(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		var stopped []time.Duration
		start := make(chan time.Time, 1)
		done := run(ctx, newPipeListener(), []string{"-target=all"}, nil,
			draining("ingest", true, idle),
			draining("normalizer", false, func(ctx context.Context, p *health.Probe) error {
				p.SetReady(true)
				<-ctx.Done()
				stopped = append(stopped, time.Since(<-start))
				return nil
			}))
		synctest.Wait()
		start <- time.Now()
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("Run = %v", err)
		}
		if !slices.Equal(stopped, []time.Duration{8 * time.Second}) {
			t.Errorf("normalizer bị huỷ sau %v, muốn đúng 8s", stopped)
		}
	})
}
