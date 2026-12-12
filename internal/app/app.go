// Package app là vòng đời của binary mini-siem: chọn target theo -target, đọc cấu hình,
// tạo target, mở cổng quản trị, chạy và tắt êm (ADR-0005, LLD 06-12 mục 2, 3).
//
// app là gói duy nhất được import mọi internal/<container> (F-01) và không chứa nghiệp vụ.
package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/duongbui234/mini-siem/internal/platform/config"
	"github.com/duongbui234/mini-siem/internal/platform/health"
	"github.com/duongbui234/mini-siem/internal/platform/logging"
)

// version là phiên bản của bản build, đặt bằng -ldflags "-X …/internal/app.version=v0.1.0".
var version = "dev"

// allTargets là giá trị -target chạy mọi target trong một tiến trình (lab, test e2e).
const allTargets = "all"

// Service là một target đang chạy.
type Service interface {
	// Run chạy tới khi ctx bị huỷ, làm xong việc dở theo đúng ngữ nghĩa Ack và commit
	// (dùng context.WithoutCancel với hạn riêng), rồi trả về. Gọi p.SetReady(true) khi
	// sẵn sàng nhận việc. Trả lỗi khi chưa bị huỷ nghĩa là target hỏng: cả tiến trình tắt.
	Run(ctx context.Context, p *health.Probe) error
	// Close đóng kết nối của target; app gọi sau khi Run đã trả về.
	Close() error
}

// Target là một dòng trong bảng target.
type Target struct {
	// Name là tên kebab, khớp thuộc tính "target" trong docs/kien-truc/workspace.dsl (F-10).
	Name string
	// New tạo target và mở kết nối của riêng nó; chỉ được gọi cho target đang chạy (ADR-0005).
	New func(ctx context.Context, d Deps) (Service, error)
}

// Deps là phần dùng chung mà app trao cho target.
type Deps struct {
	Config  config.Config
	Logger  *slog.Logger
	Metrics *prometheus.Registry
}

// UsageError là lỗi do người chạy truyền sai cờ hay cấu hình; main thoát mã 2.
type UsageError struct{ Err error }

func (e *UsageError) Error() string { return e.Err.Error() }
func (e *UsageError) Unwrap() error { return e.Err }

// ExitCode trả mã thoát cho lỗi của Run: 0 khi nil, 2 khi dùng sai, 1 với mọi lỗi khác.
func ExitCode(err error) int {
	var usage *UsageError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &usage):
		return 2
	default:
		return 1
	}
}

type options struct {
	targets []Target
	listen  func(addr string) (net.Listener, error)
}

// Option chỉnh Run; dùng trong test để thay bảng target và cổng quản trị.
type Option func(*options)

// WithTargets thay bảng target mặc định.
func WithTargets(ts ...Target) Option { return func(o *options) { o.targets = ts } }

// WithListen thay cách mở cổng quản trị.
func WithListen(f func(addr string) (net.Listener, error)) Option {
	return func(o *options) { o.listen = f }
}

// Run là toàn bộ đời một tiến trình mini-siem. ctx bị huỷ khi nhận SIGTERM hoặc SIGINT.
// args là đối số dòng lệnh (không gồm tên chương trình), env dạng "KEY=value",
// stdout nhận log JSON và đầu ra của -list-targets.
func Run(ctx context.Context, args, env []string, stdout io.Writer, opts ...Option) error {
	o := options{targets: defaultTargets(), listen: func(addr string) (net.Listener, error) {
		var lc net.ListenConfig
		return lc.Listen(ctx, "tcp", addr)
	}}
	for _, opt := range opts {
		opt(&o)
	}

	fs := flag.NewFlagSet("mini-siem", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // lỗi cờ trả về qua UsageError, main in ra stderr
	targetFlag := fs.String("target", "", "target to run, or "+allTargets)
	configPath := fs.String("config", "", "optional YAML config file; SIEM_* environment variables override it")
	list := fs.Bool("list-targets", false, "print registered target names and exit")
	if err := fs.Parse(args); err != nil {
		return &UsageError{Err: err}
	}
	if *list {
		for _, name := range targetNames(o.targets) {
			if _, err := fmt.Fprintln(stdout, name); err != nil {
				return fmt.Errorf("write target list: %w", err)
			}
		}
		return nil
	}
	selected, err := selectTargets(o.targets, *targetFlag)
	if err != nil {
		return &UsageError{Err: err}
	}
	cfg, err := config.Load(env, *configPath)
	if err != nil {
		return &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
	}

	instanceID, err := uuid.NewV7()
	if err != nil {
		return fmt.Errorf("generate instance id: %w", err)
	}
	log := logging.New(stdout, cfg.LogLevel(), *targetFlag, instanceID.String())
	log.InfoContext(ctx, "starting", logging.KeyConfig, cfg)

	buildInfo := prometheus.NewGauge(prometheus.GaugeOpts{
		Name:        "siem_build_info",
		Help:        "Build version and target of this process; value is always 1.",
		ConstLabels: prometheus.Labels{"version": version, "target": *targetFlag},
	})
	buildInfo.Set(1)
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		buildInfo,
	)

	p := &process{log: log, checker: health.NewChecker(func() { log.InfoContext(ctx, "ready") })}
	if err := p.create(ctx, selected, Deps{Config: cfg, Logger: log, Metrics: reg}); err != nil {
		return err
	}
	l, err := o.listen(cfg.Admin.Addr)
	if err != nil {
		p.closeAll(ctx, nil)
		return fmt.Errorf("listen admin %s: %w", cfg.Admin.Addr, err)
	}
	srv := p.serveAdmin(ctx, l, reg)
	start := time.Now()
	err = p.run(ctx, cfg.ShutdownTimeout)
	_ = srv.Close() // cổng quản trị không còn ai cần sau khi tắt; lỗi đóng không đổi kết quả
	log.InfoContext(ctx, "stopped", logging.KeyDuration, time.Since(start))
	return err
}

// process giữ các target đang chạy trong một lần Run.
type process struct {
	log      *slog.Logger
	checker  *health.Checker
	services []running
}

type running struct {
	name string
	svc  Service
}

type result struct {
	name string
	err  error
}

// create gọi New của từng target theo thứ tự; lỗi thì đóng các target đã tạo.
func (p *process) create(ctx context.Context, ts []Target, d Deps) error {
	for _, t := range ts {
		td := d
		td.Logger = d.Logger.With(logging.KeyTarget, t.Name)
		svc, err := t.New(ctx, td)
		if err != nil {
			p.closeAll(ctx, nil)
			return fmt.Errorf("create target %s: %w", t.Name, err)
		}
		p.services = append(p.services, running{name: t.Name, svc: svc})
	}
	return nil
}

func (p *process) serveAdmin(ctx context.Context, l net.Listener, reg *prometheus.Registry) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("/healthz", p.checker.Handler())
	mux.Handle("/readyz", p.checker.Handler())
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.log.ErrorContext(ctx, "admin server stopped", logging.KeyError, err)
		}
	}()
	return srv
}

// run chạy mọi target tới khi ctx bị huỷ hoặc một target trả về, rồi tắt theo LLD 06-12 mục 2.2.
func (p *process) run(ctx context.Context, timeout time.Duration) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan result, len(p.services))
	// Đăng ký đủ probe trước khi chạy target nào: nếu không, target đầu báo sẵn sàng khi
	// probe của target sau chưa có, và /readyz (cùng mốc "ready") bật sớm.
	probes := make([]*health.Probe, len(p.services))
	for i, r := range p.services {
		probes[i] = p.checker.Probe(r.name)
	}
	for i, r := range p.services {
		go func() { results <- result{name: r.name, err: r.svc.Run(runCtx, probes[i])} }()
	}

	var errs []error
	done := map[string]bool{}
	select {
	case <-ctx.Done():
	case r := <-results:
		// Target trả về khi chưa ai yêu cầu tắt là target hỏng, kể cả khi lỗi là nil.
		done[r.name] = true
		err := r.err
		if err == nil {
			err = errors.New("exited before shutdown")
		}
		errs = append(errs, fmt.Errorf("target %s: %w", r.name, err))
		p.log.ErrorContext(ctx, "target failed, shutting down", logging.KeyTarget, r.name, logging.KeyError, err)
	}

	// Bước 1–2: /readyz 503 trước, rồi mới huỷ ctx để target ngừng nhận việc.
	p.checker.ShuttingDown()
	cancel()

	// Bước 3–5: chờ target làm xong việc dở, tối đa timeout.
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for len(done) < len(p.services) {
		select {
		case r := <-results:
			done[r.name] = true
			if r.err != nil {
				errs = append(errs, fmt.Errorf("target %s: %w", r.name, r.err))
			}
		case <-timer.C:
			hung := p.pending(done)
			p.log.ErrorContext(ctx, "shutdown timed out", logging.KeyTarget, strings.Join(hung, ","))
			errs = append(errs, fmt.Errorf("shutdown timed out after %s waiting for %s", timeout, strings.Join(hung, ",")))
			p.closeAll(ctx, done)
			return errors.Join(errs...)
		}
	}
	p.closeAll(ctx, done)
	return errors.Join(errs...)
}

// pending trả tên target chưa trả về.
func (p *process) pending(done map[string]bool) []string {
	var names []string
	for _, r := range p.services {
		if !done[r.name] {
			names = append(names, r.name)
		}
	}
	return names
}

// closeAll đóng target. Với only khác nil, chỉ đóng target đã trả về: đóng kết nối dưới chân
// một target còn đang chạy có thể làm nó commit dở dang.
func (p *process) closeAll(ctx context.Context, only map[string]bool) {
	for _, r := range p.services {
		if only != nil && !only[r.name] {
			continue
		}
		if err := r.svc.Close(); err != nil {
			p.log.WarnContext(ctx, "close target", logging.KeyTarget, r.name, logging.KeyError, err)
		}
	}
}

func targetNames(ts []Target) []string {
	names := make([]string, 0, len(ts))
	for _, t := range ts {
		names = append(names, t.Name)
	}
	slices.Sort(names)
	return names
}

func selectTargets(ts []Target, name string) ([]Target, error) {
	valid := strings.Join(append(targetNames(ts), allTargets), ", ")
	switch name {
	case "":
		return nil, fmt.Errorf("-target is required; valid targets: %s", valid)
	case allTargets:
		return ts, nil
	}
	for _, t := range ts {
		if t.Name == name {
			return []Target{t}, nil
		}
	}
	return nil, fmt.Errorf("unknown target %q; valid targets: %s", name, valid)
}
