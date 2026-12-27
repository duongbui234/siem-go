package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/platform/health"
)

// Seam: app.Run(ctx, args, env, …) với target giả.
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

// lines trả các dòng log thô.
func (b *logBuffer) lines() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Collect(strings.Lines(b.buf.String()))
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
	hangs   bool          // Close chỉ trả về khi ctx của nó hết hạn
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

func (s *fakeService) Close(ctx context.Context) error {
	s.closed.Store(true)
	if s.hangs {
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}

func target(name string, s *fakeService, newCalled *atomic.Bool) app.Target {
	return app.Target{Name: name, New: func(context.Context, app.Deps) (app.Service, error) {
		if newCalled != nil {
			newCalled.Store(true)
		}
		return s, nil
	}}
}

// withInstall thêm mục install.* hợp lệ vào trước env: mọi tiến trình siem-go đòi mục này, mà các
// test ở đây thử chuyện khác.
func withInstall(env ...string) []string {
	return append([]string{
		"SIEM_INSTALL_ID=6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10", "SIEM_INSTALL_PROFILE=lab",
		"SIEM_INSTALL_DESIGN_EPS=5", "SIEM_INSTALL_DESIGN_LOG_BYTES=310",
	}, env...)
}

// run chạy app.Run trong goroutine riêng và trả kênh nhận lỗi của nó.
func run(ctx context.Context, l *pipeListener, args, env []string, targets ...app.Target) <-chan error {
	return runLogged(ctx, l, io.Discard, args, env, targets...)
}

// runLogged như run nhưng ghi log vào w. env được thêm mục install.* của withInstall.
func runLogged(ctx context.Context, l *pipeListener, w io.Writer, args, env []string, targets ...app.Target) <-chan error {
	done := make(chan error, 1)
	go func() {
		done <- app.Run(ctx, args, withInstall(env...), w,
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

// Không có chứng chỉ mà đòi nghe ngoài loopback: mã 2, chưa cổng nào mở, chưa target nào được tạo,
// nên token không bao giờ đi trên mạng ở dạng rõ (T-21).
func TestIngest_PlainNonLoopbackRefused_T21(t *testing.T) {
	t.Parallel()
	var newCalled, listened atomic.Bool
	env := withInstall("SIEM_INGEST_HTTP_ADDR=0.0.0.0:8444")
	// Nếu phép chặn hỏng thì tiến trình chạy tiếp: cắt nó sau một giây để bài đỏ bằng một câu rõ.
	svc := newFakeService()
	close(svc.release)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	err := app.Run(ctx, []string{"-target=ingest"}, env, io.Discard,
		app.WithTargets(target("ingest", svc, &newCalled)),
		app.WithListen(func(string) (net.Listener, error) { listened.Store(true); return newPipeListener(), nil }))
	if got := app.ExitCode(err); got != 2 || err == nil || !strings.Contains(err.Error(), "ingest.http_addr") {
		t.Fatalf("Run = %v (mã %d), muốn mã 2 và nêu ingest.http_addr", err, got)
	}
	if listened.Load() || newCalled.Load() {
		t.Errorf("đã mở cổng (%v) hoặc tạo target (%v) dù cấu hình sai", listened.Load(), newCalled.Load())
	}
}

// TestRun_MissingInstallIsUsageError: thiếu mục install.* thì không khởi động, mã 2, lỗi nêu mọi
// mục thiếu một lượt và không tạo target nào.
func TestRun_MissingInstallIsUsageError(t *testing.T) {
	t.Parallel()
	var newCalled atomic.Bool
	err := app.Run(t.Context(), []string{"-target=normalizer"}, nil, io.Discard,
		app.WithTargets(target("normalizer", newFakeService(), &newCalled)),
		app.WithListen(func(string) (net.Listener, error) {
			t.Errorf("cổng quản trị được mở dù thiếu cấu hình")
			return newPipeListener(), nil
		}))
	if got := app.ExitCode(err); got != 2 {
		t.Fatalf("ExitCode = %d, muốn 2 (err = %v)", got, err)
	}
	for _, key := range []string{"SIEM_INSTALL_ID", "SIEM_INSTALL_PROFILE", "SIEM_INSTALL_DESIGN_EPS", "SIEM_INSTALL_DESIGN_LOG_BYTES"} {
		if !strings.Contains(err.Error(), key) {
			t.Errorf("lỗi %q không nêu %s", err, key)
		}
	}
	if newCalled.Load() {
		t.Error("target được tạo dù thiếu cấu hình")
	}
}

// Vòng đời đầy đủ: /readyz chỉ 200 khi target sẵn sàng, về 503 ngay khi bắt đầu tắt,
// trước khi target làm xong việc dở (quy-tac-code mục 6).
func TestRun_LifecycleProbes(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		l := newPipeListener()
		svc := newFakeService()
		logs := &logBuffer{}
		done := make(chan error, 1)
		go func() {
			done <- app.Run(ctx, []string{"-target=normalizer"}, withInstall(), logs,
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
		if diff := cmp.Diff([]string{"starting", "installation", "ready", "stopped"}, logs.messages()); diff != "" {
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
		logs := &logBuffer{}
		done := runLogged(t.Context(), newPipeListener(), logs, []string{"-target=all"}, nil,
			target("normalizer", bad, nil), target("event-sink", good, nil))
		err := <-done
		if !errors.Is(err, boom) {
			t.Errorf("Run = %v, muốn bọc lỗi của target", err)
		}
		// Lỗi đã trả về cho main in ra; log thêm ERROR là báo một lỗi hai lần (quy-tac-code mục 3).
		for _, line := range logs.lines() {
			if strings.Contains(line, `"level":"ERROR"`) {
				t.Errorf("Run vừa trả lỗi vừa log ERROR: %s", line)
			}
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
	err := app.Run(t.Context(), []string{"-target=all"}, withInstall(), io.Discard,
		app.WithTargets(target("normalizer", first, nil), failing),
		app.WithListen(func(string) (net.Listener, error) { return newPipeListener(), nil }))
	if !errors.Is(err, boom) || app.ExitCode(err) != 1 {
		t.Errorf("Run = %v (mã %d), muốn bọc lỗi New, mã 1", err, app.ExitCode(err))
	}
	if !first.closed.Load() {
		t.Errorf("target đã tạo chưa được đóng khi target sau lỗi")
	}
}

// Normalizer cần bản chụp nguồn: thiếu chỗ lưu nó trên đĩa hay đường tới PostgreSQL là dùng sai (mã
// 2), nêu hết một lượt, trước khi mở cổng quản trị (LLD 03 mục 4.4).
func TestRun_NormalizerWithoutSnapshotConfigFails(t *testing.T) {
	t.Parallel()
	dsn := "SIEM_POSTGRES_DSN=postgres://siem_app:p@127.0.0.1:1/siem" //nolint:gosec // G101: DSN giả trỏ vào cổng không ai nghe
	for _, tt := range []struct {
		name string
		env  []string
		want []string
	}{
		{name: "thiếu cả hai", want: []string{"state_dir (SIEM_STATE_DIR)", "postgres.dsn (SIEM_POSTGRES_DSN)"}},
		{name: "thiếu state_dir", env: []string{dsn}, want: []string{"state_dir (SIEM_STATE_DIR)"}},
		{name: "thiếu postgres.dsn", env: []string{"SIEM_STATE_DIR=/nonexistent"}, want: []string{"postgres.dsn (SIEM_POSTGRES_DSN)"}},
		{name: "postgres.dsn hỏng", env: []string{"SIEM_STATE_DIR=/nonexistent", "SIEM_POSTGRES_DSN=postgres://%zz"}, want: []string{"postgres dsn"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env := withInstall(append([]string{"SIEM_KAFKA_BROKERS=127.0.0.1:1"}, tt.env...)...)
			err := app.Run(t.Context(), []string{"-target=normalizer"}, env, io.Discard,
				app.WithListen(func(string) (net.Listener, error) {
					t.Errorf("cổng quản trị được mở dù cấu hình thiếu")
					return newPipeListener(), nil
				}))
			if app.ExitCode(err) != 2 {
				t.Fatalf("Run(-target=normalizer) = %v (mã %d), muốn mã 2", err, app.ExitCode(err))
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("lỗi %q không nêu %s", err, w)
				}
			}
		})
	}
}

// TestRun_JobsBadRulesIsUsageError: bộ luật sai hay rỗng thì không khởi động, mã 2, lỗi nêu thư mục
// và chỗ sai; chưa cổng nào được mở.
func TestRun_JobsBadRulesIsUsageError(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.yaml"), []byte("cooldown: 1h\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{dir: "x.yaml:1: cooldown: not supported yet", t.TempDir(): "no rule files"} {
		err := app.Run(t.Context(), []string{"-target=jobs"}, withInstall("SIEM_JOBS_RULES_DIR="+name), io.Discard,
			app.WithListen(func(string) (net.Listener, error) {
				t.Errorf("cổng quản trị được mở dù target không tạo được")
				return newPipeListener(), nil
			}))
		if app.ExitCode(err) != 2 || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), name) {
			t.Errorf("Run = %v (mã %d), muốn mã 2 nêu %q và %s", err, app.ExitCode(err), want, name)
		}
	}
}

// TestRun_JobsHalfArchiveIsUsageError: khai dở mục archive.* thì jobs không khởi động, mã 2, lỗi nêu khoá còn thiếu:
// người vận hành đã định có bản lưu, nên không được chạy như thể họ không cần.
func TestRun_JobsHalfArchiveIsUsageError(t *testing.T) {
	t.Parallel()
	env := withInstall(
		"SIEM_JOBS_RULES_DIR=../../content/rules", "SIEM_ARCHIVE_ENDPOINT=kho.test", "SIEM_ARCHIVE_REGION=r",
		"SIEM_ARCHIVE_ACCESS_KEY=a", "SIEM_ARCHIVE_SECRET_KEY=BI-MAT", "SIEM_ARCHIVE_RECIPIENT=age1x",
	)
	err := app.Run(t.Context(), []string{"-target=jobs"}, env, io.Discard,
		app.WithListen(func(string) (net.Listener, error) {
			t.Errorf("cổng quản trị được mở dù cấu hình dở")
			return newPipeListener(), nil
		}))
	if app.ExitCode(err) != 2 || !strings.Contains(err.Error(), "archive.bucket (SIEM_ARCHIVE_BUCKET)") || strings.Contains(err.Error(), "BI-MAT") {
		t.Errorf("Run = %v (mã %d), muốn mã 2 nêu archive.bucket và không nêu khoá", err, app.ExitCode(err))
	}
}

// TestRun_JobsArchiveMisconfigured: bản lưu đã khai đủ mà không chạy được, vì thiếu cổng HTTP của ClickHouse hay khoá công
// khai không đọc được, thì jobs cũng dừng với mã 2 và nêu đúng khoá phải sửa.
func TestRun_JobsArchiveMisconfigured(t *testing.T) {
	t.Parallel()
	base := []string{
		"SIEM_JOBS_RULES_DIR=../../content/rules", "SIEM_CLICKHOUSE_ADDR=127.0.0.1:1", "SIEM_KAFKA_BROKERS=127.0.0.1:1",
		"SIEM_POSTGRES_DSN=postgres://127.0.0.1:1/siem", "SIEM_JOBS_CLICKHOUSE_PASSWORD=x", "SIEM_SINK_CLICKHOUSE_PASSWORD=x",
		"SIEM_ARCHIVE_ENDPOINT=kho.test", "SIEM_ARCHIVE_REGION=r", "SIEM_ARCHIVE_BUCKET=kho", "SIEM_ARCHIVE_ACCESS_KEY=a", "SIEM_ARCHIVE_SECRET_KEY=BI-MAT",
	}
	const key = "SIEM_ARCHIVE_RECIPIENT=age10wqf89jg9twrddxkjzkkq5ckq7p0k605sd32x5w7y3cn8qwdte7q54lzjj"
	for _, tt := range []struct {
		name, want string
		env        []string
	}{
		{"thiếu cổng HTTP", "clickhouse.http_url (SIEM_CLICKHOUSE_HTTP_URL)", []string{key, "SIEM_STATE_DIR=/tmp"}},
		{"cổng HTTP sai dạng", "clickhouse http url", []string{key, "SIEM_STATE_DIR=/tmp", "SIEM_CLICKHOUSE_HTTP_URL=http://u:MAT-KHAU@kho:8123"}},
		{"khoá công khai hỏng", "archive.recipient", []string{"SIEM_ARCHIVE_RECIPIENT=age1x", "SIEM_STATE_DIR=/tmp", "SIEM_CLICKHOUSE_HTTP_URL=http://127.0.0.1:1"}},
		{"thiếu state_dir", "state_dir (SIEM_STATE_DIR)", []string{key, "SIEM_CLICKHOUSE_HTTP_URL=http://127.0.0.1:1"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := app.Run(t.Context(), []string{"-target=jobs"}, withInstall(append(slices.Clone(base), tt.env...)...), io.Discard,
				app.WithListen(func(string) (net.Listener, error) {
					t.Errorf("cổng quản trị được mở dù bản lưu không chạy được")
					return newPipeListener(), nil
				}))
			if app.ExitCode(err) != 2 || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), "BI-MAT") || strings.Contains(err.Error(), "MAT-KHAU") {
				t.Errorf("Run = %v (mã %d), muốn mã 2 nêu %q và không nêu bí mật", err, app.ExitCode(err), tt.want)
			}
		})
	}
}

// api thiếu cấu hình thì không khởi động, và lỗi nêu trường thiếu. api không dùng Kafka nên không đòi
// broker, và api.token để trống được (không có token tĩnh nào). postgres.dsn có đặt cũng không thay
// được api.postgres_dsn: đó là tài khoản siem_app, mà api phải đăng nhập bằng siem_api (ADR-0046).
func TestRun_APIWithoutConfigFails(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		env  []string
	}{
		{name: "không cấu hình gì"},
		{name: "chỉ có postgres.dsn", env: []string{"SIEM_POSTGRES_DSN=postgres://siem_app:p@127.0.0.1:1/siem"}}, //nolint:gosec // G101: DSN giả trỏ vào cổng không ai nghe
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := app.Run(t.Context(), []string{"-target=api"}, withInstall(tt.env...), io.Discard,
				app.WithListen(func(string) (net.Listener, error) {
					t.Errorf("cổng quản trị được mở dù target không tạo được")
					return newPipeListener(), nil
				}))
			if err == nil || app.ExitCode(err) != 1 {
				t.Fatalf("Run(-target=api) = %v (mã %d), muốn lỗi mã 1", err, app.ExitCode(err))
			}
			if !strings.Contains(err.Error(), "api.postgres_dsn") {
				t.Errorf("lỗi %q không nêu api.postgres_dsn", err)
			}
			for _, extra := range []string{"api.token", "kafka"} {
				if strings.Contains(err.Error(), extra) {
					t.Errorf("lỗi %q đòi %s, mà api khởi động được không cần nó", err, extra)
				}
			}
		})
	}
}

// -list-targets in tên target, mỗi dòng một tên, không cần cấu hình (F-10 đọc danh sách này).
func TestRun_ListTargets(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if err := app.Run(t.Context(), []string{"-list-targets"}, []string{"SIEM_LOG_LEVEL=loud"}, &out); err != nil {
		t.Fatalf("Run(-list-targets) = %v", err)
	}
	want := "api\nevent-sink\ningest\njobs\nnormalizer\n"
	if diff := cmp.Diff(want, out.String()); diff != "" {
		t.Errorf("Run(-list-targets) (-muốn +nhận):\n%s", diff)
	}
}

// Close của target cũng nằm trong hạn tắt: target đóng treo thì Run vẫn trả về đúng hạn
// (quy-tac-code mục 5, 6).
func TestRun_CloseIsBoundedByShutdownTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		svc := newFakeService()
		svc.hangs = true
		close(svc.ready)
		done := run(ctx, newPipeListener(), []string{"-target=event-sink"}, []string{"SIEM_SHUTDOWN_TIMEOUT=10s"},
			target("event-sink", svc, nil))
		synctest.Wait()

		start := time.Now()
		cancel()
		time.Sleep(4 * time.Second) // target làm việc dở 4 s, Close còn 6 s
		close(svc.release)
		err := <-done
		if elapsed := time.Since(start); elapsed != 10*time.Second {
			t.Errorf("Run trả về sau %v, muốn đúng 10s (Close treo bị cắt ở hạn tắt)", elapsed)
		}
		if app.ExitCode(err) != 1 || !strings.Contains(err.Error(), "timed out") {
			t.Errorf("Run = %v, muốn lỗi quá hạn tắt, mã 1", err)
		}
	})
}

// Mỗi dòng log có đúng một khoá target: dòng của tiến trình mang giá trị -target, dòng của
// một target mang tên target đó.
func TestRun_LogsCarryOneTargetKey(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		logs := &logBuffer{}
		chatty := app.Target{Name: "normalizer", New: func(ctx context.Context, d app.Deps) (app.Service, error) {
			d.Logger.InfoContext(ctx, "created")
			svc := newFakeService()
			close(svc.ready)
			close(svc.release)
			return svc, nil
		}}
		done := runLogged(ctx, newPipeListener(), logs, []string{"-target=all"}, nil, chatty)
		synctest.Wait()
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("Run = %v", err)
		}
		var got []string
		for _, line := range logs.lines() {
			if n := strings.Count(line, `"target":`); n != 1 {
				t.Errorf("dòng log có %d khoá target, muốn 1: %s", n, line)
			}
			var rec struct{ Msg, Target string }
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				t.Fatalf("dòng log không phải JSON: %s", line)
			}
			got = append(got, rec.Msg+"="+rec.Target)
		}
		want := []string{"starting=all", "installation=all", "created=normalizer", "ready=all", "stopped=all"}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("msg=target của từng dòng (-muốn +nhận):\n%s", diff)
		}
	})
}

// Mốc "stopped" ghi thời lượng tắt (từ lúc nhận tín hiệu tới khi xong), không phải thời gian
// sống của tiến trình.
func TestRun_StoppedLogsShutdownDuration(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		logs := &logBuffer{}
		svc := newFakeService()
		close(svc.ready)
		done := runLogged(ctx, newPipeListener(), logs, []string{"-target=normalizer"}, nil, target("normalizer", svc, nil))
		time.Sleep(time.Hour) // tiến trình chạy một giờ
		cancel()
		time.Sleep(7 * time.Second) // việc dở mất 7 s
		close(svc.release)
		if err := <-done; err != nil {
			t.Fatalf("Run = %v", err)
		}
		lines := logs.lines()
		var rec struct {
			Msg      string
			Duration time.Duration
		}
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &rec); err != nil || rec.Msg != "stopped" {
			t.Fatalf("dòng log cuối = %s, muốn mốc stopped", lines[len(lines)-1])
		}
		if rec.Duration != 7*time.Second {
			t.Errorf("stopped duration = %v, muốn 7s", rec.Duration)
		}
	})
}

// Mỗi tiến trình nói ngay lúc chạy nó nghĩ mình thuộc bản cài nào; kiểu một máy còn nói rõ, ở mức
// WARN, rằng mất máy là mất dữ liệu (LLD 02 mục 7).
func TestRun_InstallationLine(t *testing.T) {
	t.Parallel()
	type line struct {
		Level    string `json:"level"`
		ID       string `json:"install_id"`
		Profile  string `json:"install_profile"`
		EPS      int    `json:"design_eps"`
		LogBytes int    `json:"design_log_bytes"`
		Prefix   string `json:"topic_prefix"`
		Note     string `json:"note"`
	}
	const note = "this install cannot survive the loss of a machine"
	for _, tt := range []struct{ profile, level, note string }{
		{"single", "WARN", note},
		{"lab", "INFO", ""},
		{"cluster", "INFO", ""},
	} {
		t.Run(tt.profile, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				logs := &logBuffer{}
				svc := newFakeService()
				close(svc.ready)
				close(svc.release)
				done := runLogged(ctx, newPipeListener(), logs, []string{"-target=normalizer"},
					[]string{"SIEM_INSTALL_PROFILE=" + tt.profile, "SIEM_KAFKA_TOPIC_PREFIX=a-"},
					target("normalizer", svc, nil))
				synctest.Wait()
				cancel()
				if err := <-done; err != nil {
					t.Fatalf("Run = %v", err)
				}
				var got []line
				for _, raw := range logs.lines() {
					var rec struct{ Msg string }
					if err := json.Unmarshal([]byte(raw), &rec); err != nil || rec.Msg != "installation" {
						continue
					}
					var l line
					if err := json.Unmarshal([]byte(raw), &l); err != nil {
						t.Fatalf("dòng installation không đọc được: %v: %s", err, raw)
					}
					got = append(got, l)
				}
				want := []line{{
					Level: tt.level, ID: "6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10", Profile: tt.profile,
					EPS: 5, LogBytes: 310, Prefix: "a-", Note: tt.note,
				}}
				if diff := cmp.Diff(want, got); diff != "" {
					t.Errorf("dòng installation (-muốn +nhận):\n%s", diff)
				}
			})
		})
	}
}

// TestRun_UnknownEnvWarns: biến SIEM_* lạ không chặn khởi động nhưng để lại đúng một dòng WARN nêu
// tên, để người gõ sai thấy; giá trị không được vào log vì có thể là bí mật.
func TestRun_UnknownEnvWarns(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		logs := &logBuffer{}
		svc := newFakeService()
		close(svc.ready)
		close(svc.release)
		done := runLogged(ctx, newPipeListener(), logs, []string{"-target=normalizer"},
			[]string{"SIEM_ADMIN_ADR=gia-tri-bi-mat", "SIEM_PASSWORD_SIEM_APP=p"}, target("normalizer", svc, nil))
		synctest.Wait()
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("Run = %v, muốn nil", err)
		}
		type line struct {
			Level   string   `json:"level"`
			EnvVars []string `json:"env_vars"`
		}
		var got []line
		for _, raw := range logs.lines() {
			if strings.Contains(raw, "gia-tri-bi-mat") {
				t.Errorf("giá trị của biến lạ vào log: %s", raw)
			}
			var l line
			if err := json.Unmarshal([]byte(raw), &l); err != nil {
				t.Fatalf("dòng log không phải JSON: %s", raw)
			}
			if l.EnvVars != nil {
				got = append(got, l)
			}
		}
		want := []line{{Level: "WARN", EnvVars: []string{"SIEM_ADMIN_ADR"}}}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("dòng cảnh báo biến lạ (-muốn +nhận):\n%s", diff)
		}
	})
}

// Cổng quản trị chết giữa chừng thì tiến trình tắt với lỗi, không chạy tiếp mà thiếu /readyz
// và /metrics (bộ điều phối không còn biết nó sống hay chết).
func TestRun_AdminServerFailureStopsProcess(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newPipeListener()
		svc := newFakeService()
		close(svc.ready)
		close(svc.release)
		done := run(t.Context(), l, []string{"-target=normalizer"}, nil, target("normalizer", svc, nil))
		synctest.Wait()
		_ = l.Close() // listener hỏng: Serve trả net.ErrClosed
		synctest.Wait()
		select {
		case err := <-done:
			if app.ExitCode(err) != 1 || !strings.Contains(err.Error(), "admin") {
				t.Errorf("Run = %v, muốn lỗi nêu cổng quản trị, mã 1", err)
			}
		default:
			t.Fatalf("Run vẫn chạy sau khi cổng quản trị chết")
		}
		if !svc.stopped.Load() || !svc.closed.Load() {
			t.Errorf("target chưa được dừng (%v) và đóng (%v)", svc.stopped.Load(), svc.closed.Load())
		}
	})
}
