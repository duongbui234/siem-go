package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/mini-siem/internal/app"
	"github.com/duongbui234/mini-siem/internal/platform/health"
)

// Seam: app.Run(ctx, args, env, …) với target giả (LLD 06-12 mục 8.1).
// Cổng quản trị chạy trên listener trong bộ nhớ để test nằm trọn trong bong bóng synctest:
// thời gian là giả, nên hạn tắt 30 s kiểm được mà không chờ thật.

// pipeListener là net.Listener trong bộ nhớ dựa trên net.Pipe.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}
func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

func (l *pipeListener) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.conns <- server:
		return client, nil
	case <-l.done:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// logBuffer gom log JSON của Run, an toàn khi Run ghi từ goroutine khác.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// messages trả trường msg của từng dòng log theo thứ tự.
func (b *logBuffer) messages() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var msgs []string
	for line := range strings.Lines(b.buf.String()) {
		var rec struct{ Msg string }
		if json.Unmarshal([]byte(line), &rec) == nil {
			msgs = append(msgs, rec.Msg)
		}
	}
	return msgs
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

// admin gọi cổng quản trị qua listener trong bộ nhớ.
type admin struct {
	t      *testing.T
	client *http.Client
}

func newAdmin(t *testing.T, l *pipeListener) *admin {
	return &admin{t: t, client: &http.Client{Transport: &http.Transport{
		DialContext:       l.dial,
		DisableKeepAlives: true, // không để kết nối nhàn rỗi sống quá bong bóng synctest
	}}}
}

func (a *admin) get(path string) (int, string) {
	a.t.Helper()
	req, err := http.NewRequestWithContext(a.t.Context(), http.MethodGet, "http://admin"+path, http.NoBody)
	if err != nil {
		a.t.Fatalf("tạo yêu cầu %s: %v", path, err)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		a.t.Fatalf("GET %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }() // đã đọc hết thân; lỗi đóng không đổi kết quả test
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		a.t.Fatalf("đọc thân GET %s: %v", path, err)
	}
	return resp.StatusCode, string(body)
}

// fakeService là một target giả điều khiển được từ test.
type fakeService struct {
	ready   chan struct{} // đóng thì target báo sẵn sàng
	release chan struct{} // đóng thì target làm xong việc dở và trả về
	runErr  error         // lỗi Run trả về ngay sau khi sẵn sàng (nil: chạy tới khi bị huỷ)
	stopped atomic.Bool   // ctx của target đã bị huỷ
	closed  atomic.Bool
}

func newFakeService() *fakeService {
	return &fakeService{ready: make(chan struct{}), release: make(chan struct{})}
}

func (s *fakeService) Run(ctx context.Context, p *health.Probe) error {
	select {
	case <-s.ready:
		p.SetReady(true)
	case <-ctx.Done():
	}
	if s.runErr != nil {
		return s.runErr
	}
	<-ctx.Done()
	s.stopped.Store(true)
	<-s.release // việc dở: chỉ xong khi test cho phép
	return nil
}

func (s *fakeService) Close() error { s.closed.Store(true); return nil }

func target(name string, s *fakeService, newCalled *atomic.Bool) app.Target {
	return app.Target{Name: name, New: func(context.Context, app.Deps) (app.Service, error) {
		if newCalled != nil {
			newCalled.Store(true)
		}
		return s, nil
	}}
}

// run chạy app.Run trong goroutine riêng và trả kênh nhận lỗi của nó.
func run(ctx context.Context, l *pipeListener, args, env []string, targets ...app.Target) <-chan error {
	done := make(chan error, 1)
	go func() {
		done <- app.Run(ctx, args, env, io.Discard,
			app.WithTargets(targets...),
			app.WithListen(func(string) (net.Listener, error) { return l, nil }))
	}()
	return done
}

func TestRun_UnknownTargetIsUsageError(t *testing.T) {
	t.Parallel()
	var newCalled atomic.Bool
	err := app.Run(t.Context(), []string{"-target=nope"}, nil, io.Discard,
		app.WithTargets(target("normalizer", newFakeService(), &newCalled)))
	if got := app.ExitCode(err); got != 2 {
		t.Fatalf("ExitCode(Run(-target=nope)) = %d, muốn 2 (err = %v)", got, err)
	}
	if !strings.Contains(err.Error(), "normalizer") {
		t.Errorf("lỗi %q không liệt kê target hợp lệ", err)
	}
	if newCalled.Load() {
		t.Errorf("target đã được tạo dù -target sai")
	}
}

func TestRun_MissingTargetFlagIsUsageError(t *testing.T) {
	t.Parallel()
	err := app.Run(t.Context(), nil, nil, io.Discard, app.WithTargets(target("normalizer", newFakeService(), nil)))
	if got := app.ExitCode(err); got != 2 {
		t.Errorf("ExitCode(Run(không -target)) = %d, muốn 2 (err = %v)", got, err)
	}
}

// Cấu hình sai thì dừng trước khi mở bất kỳ cổng nào hay tạo target nào (quy-tac-code mục 6).
func TestRun_InvalidConfigStopsBeforeListening(t *testing.T) {
	t.Parallel()
	var newCalled, listened atomic.Bool
	env := []string{"SIEM_LOG_LEVEL=loud", "SIEM_SHUTDOWN_TIMEOUT=0s"}
	err := app.Run(t.Context(), []string{"-target=normalizer"}, env, io.Discard,
		app.WithTargets(target("normalizer", newFakeService(), &newCalled)),
		app.WithListen(func(string) (net.Listener, error) { listened.Store(true); return newPipeListener(), nil }))
	if got := app.ExitCode(err); got != 2 {
		t.Fatalf("ExitCode = %d, muốn 2 (err = %v)", got, err)
	}
	for _, field := range []string{"log.level", "shutdown_timeout"} {
		if !strings.Contains(err.Error(), field) {
			t.Errorf("lỗi %q không nhắc trường %s", err, field)
		}
	}
	if listened.Load() || newCalled.Load() {
		t.Errorf("đã mở cổng (%v) hoặc tạo target (%v) dù cấu hình sai", listened.Load(), newCalled.Load())
	}
}

// Vòng đời đầy đủ: /readyz chỉ 200 khi target sẵn sàng, về 503 ngay khi bắt đầu tắt,
// trước khi target làm xong việc dở (quy-tac-code mục 6, LLD 06-12 mục 2.2).
func TestRun_LifecycleProbes(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		l := newPipeListener()
		svc := newFakeService()
		logs := &logBuffer{}
		done := make(chan error, 1)
		go func() {
			done <- app.Run(ctx, []string{"-target=normalizer"}, nil, logs,
				app.WithTargets(target("normalizer", svc, nil)),
				app.WithListen(func(string) (net.Listener, error) { return l, nil }))
		}()
		a := newAdmin(t, l)
		synctest.Wait()

		if code, _ := a.get("/healthz"); code != http.StatusOK {
			t.Errorf("/healthz = %d khi đang chạy, muốn 200", code)
		}
		if code, _ := a.get("/readyz"); code != http.StatusServiceUnavailable {
			t.Errorf("/readyz = %d trước khi target sẵn sàng, muốn 503", code)
		}
		close(svc.ready)
		synctest.Wait()
		if code, _ := a.get("/readyz"); code != http.StatusOK {
			t.Errorf("/readyz = %d khi target đã sẵn sàng, muốn 200", code)
		}
		if _, body := a.get("/metrics"); !strings.Contains(body, `siem_build_info{target="normalizer",version="dev"} 1`) {
			t.Errorf("/metrics thiếu siem_build_info = 1:\n%s", body)
		}
		if got := logs.messages(); !slices.Contains(got, "ready") {
			t.Errorf("log chưa có dòng ready sau khi target sẵn sàng: %v", got)
		}

		cancel() // SIGTERM
		synctest.Wait()
		if !svc.stopped.Load() {
			t.Fatalf("ctx của target chưa bị huỷ sau SIGTERM")
		}
		if code, _ := a.get("/readyz"); code != http.StatusServiceUnavailable {
			t.Errorf("/readyz = %d khi đang tắt, muốn 503", code)
		}
		select {
		case err := <-done:
			t.Fatalf("Run trả về (%v) trước khi target làm xong việc dở", err)
		default:
		}
		close(svc.release)
		if err := <-done; err != nil {
			t.Errorf("Run sau khi tắt êm = %v, muốn nil", err)
		}
		if diff := cmp.Diff([]string{"starting", "ready", "stopped"}, logs.messages()); diff != "" {
			t.Errorf("các mốc vòng đời trong log (-muốn +nhận):\n%s", diff)
		}
		if !svc.closed.Load() {
			t.Errorf("Close của target chưa được gọi")
		}
	})
}

// Target treo khi tắt: Run trả lỗi đúng sau shutdown_timeout, nêu tên target, mã thoát 1.
func TestRun_ShutdownTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		svc := newFakeService()
		close(svc.ready)
		done := run(ctx, newPipeListener(), []string{"-target=event-sink"}, []string{"SIEM_SHUTDOWN_TIMEOUT=30s"},
			target("event-sink", svc, nil))
		synctest.Wait()

		start := time.Now()
		cancel()
		err := <-done
		if elapsed := time.Since(start); elapsed != 30*time.Second {
			t.Errorf("Run trả về sau %v, muốn đúng 30s", elapsed)
		}
		if got := app.ExitCode(err); got != 1 {
			t.Errorf("ExitCode = %d, muốn 1 (err = %v)", got, err)
		}
		if err == nil || !strings.Contains(err.Error(), "event-sink") {
			t.Errorf("lỗi %v không nêu target treo", err)
		}
		close(svc.release) // cho goroutine của target thoát trước khi bong bóng đóng
	})
}

// Một target trả lỗi thì cả tiến trình tắt: target khác bị huỷ ctx, Run trả lỗi đó.
func TestRun_TargetFailureStopsProcess(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		boom := errors.New("boom")
		bad, good := newFakeService(), newFakeService()
		bad.runErr = boom
		close(bad.ready)
		close(good.ready)
		close(good.release)
		done := run(t.Context(), newPipeListener(), []string{"-target=all"}, nil,
			target("normalizer", bad, nil), target("event-sink", good, nil))
		err := <-done
		if !errors.Is(err, boom) {
			t.Errorf("Run = %v, muốn bọc lỗi của target", err)
		}
		if !good.stopped.Load() || !good.closed.Load() {
			t.Errorf("target còn lại chưa bị dừng (%v) và đóng (%v)", good.stopped.Load(), good.closed.Load())
		}
	})
}

func TestRun_NewFailureClosesCreatedTargets(t *testing.T) {
	t.Parallel()
	first := newFakeService()
	boom := errors.New("kafka unreachable")
	failing := app.Target{Name: "event-sink", New: func(context.Context, app.Deps) (app.Service, error) { return nil, boom }}
	err := app.Run(t.Context(), []string{"-target=all"}, nil, io.Discard,
		app.WithTargets(target("normalizer", first, nil), failing),
		app.WithListen(func(string) (net.Listener, error) { return newPipeListener(), nil }))
	if !errors.Is(err, boom) || app.ExitCode(err) != 1 {
		t.Errorf("Run = %v (mã %d), muốn bọc lỗi New, mã 1", err, app.ExitCode(err))
	}
	if !first.closed.Load() {
		t.Errorf("target đã tạo chưa được đóng khi target sau lỗi")
	}
}

// Bảng target thật của Phase 1 khởi động được với -target=all: không trùng tên target
// hay tên metric giữa các target (quy-tac-code mục 10).
func TestRun_RealTargetsStartAndStop(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		l := newPipeListener()
		done := make(chan error, 1)
		go func() {
			done <- app.Run(ctx, []string{"-target=all"}, nil, io.Discard,
				app.WithListen(func(string) (net.Listener, error) { return l, nil }))
		}()
		synctest.Wait()
		if code, _ := newAdmin(t, l).get("/readyz"); code != http.StatusOK {
			t.Errorf("/readyz = %d với -target=all, muốn 200", code)
		}
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run(-target=all) = %v, muốn nil", err)
		}
	})
}

// -list-targets in tên target, mỗi dòng một tên, không cần cấu hình (F-10 đọc danh sách này).
func TestRun_ListTargets(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if err := app.Run(t.Context(), []string{"-list-targets"}, []string{"SIEM_LOG_LEVEL=loud"}, &out); err != nil {
		t.Fatalf("Run(-list-targets) = %v", err)
	}
	want := "alert-case\ndetection-scheduler\nevent-sink\ningest-gateway\nnormalizer\n"
	if diff := cmp.Diff(want, out.String()); diff != "" {
		t.Errorf("Run(-list-targets) (-muốn +nhận):\n%s", diff)
	}
}
