// Package app là vòng đời của binary siem-go: chọn target theo -target, đọc cấu hình,
// tạo target, mở cổng quản trị, chạy và tắt êm (ADR-0005).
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
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/live"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/platform/buildinfo"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// allTargets là giá trị -target chạy mọi target trong một tiến trình (lab, test e2e).
const allTargets = "all"

// Service là một target đang chạy.
type Service interface {
	// Run chạy tới khi ctx bị huỷ, làm xong việc dở theo đúng ngữ nghĩa Ack và commit
	// (dùng context.WithoutCancel với hạn riêng), rồi trả về. ctx bị huỷ sau khoảng vẫn nhận việc,
	// không phải ngay lúc SIGTERM; muốn biết sớm thì nghe p.Draining. Gọi p.SetReady(true) khi đã khởi
	// động và mở cổng của mình, kể cả khi hệ ngoài chưa trả lời; trạng thái hệ ngoài báo bằng
	// p.SetDependency. Trả lỗi khi chưa bị huỷ nghĩa là target hỏng: cả tiến trình tắt.
	Run(ctx context.Context, p *health.Probe) error
	// Close đóng kết nối của target; app gọi sau khi Run đã trả về.
	Close(ctx context.Context) error
}

// Target là một dòng trong bảng target.
type Target struct {
	// Name là tên kebab, khớp bảng target trong docs/kien-truc.md mục 3.1 (F-10).
	Name string
	// New tạo target và mở kết nối của riêng nó; chỉ được gọi cho target đang chạy (ADR-0005). ctx ở đây bị huỷ ngay lúc
	// SIGTERM, sớm hơn ctx của Run: đừng giữ nó cho việc nền, không thì việc đó dừng trong lúc target còn đang nhận.
	New func(ctx context.Context, d Deps) (Service, error)
	// Topics trả những topic target đọc hay ghi, để Guard canh chúng bị tạo lại. nil: không dùng Kafka.
	Topics func(kafkax.Names) []string
	// Sources: target cần bản chụp nguồn. Chỉ khi có target như vậy thì tiến trình đòi state_dir,
	// postgres.dsn và chạy bản chụp.
	Sources bool
	// Parsers: target cần bản chụp parser người dùng. Chỉ target cũng đặt Sources mới đặt cờ này: hai bản chụp cần cùng
	// state_dir và postgres.dsn, mà Sources đã kiểm.
	Parsers bool
	// Rules: target cần bản chụp luật tức thời. Tiến trình có target như vậy đòi state_dir và postgres.dsn.
	Rules bool
	// Counted là loại mà tiến trình chạy target này được đếm trong siem.instances; rỗng: không ai cần biết có mấy bản.
	Counted live.Target
	// Drains: target có cổng nằm sau máy cân bằng tải, nên khi được yêu cầu tắt, cả tiến trình nhận việc thêm
	// shutdown_drain_delay rồi mới huỷ ctx của target (LLD 15c mục 3.5).
	Drains bool
	// StoreAccount trả tài khoản ClickHouse mà target đọc kho bằng nó, để app kiểm kho mang đúng mã bản cài
	// (storecheck.go); nil: target không đọc kho, hay tự kiểm (event-sink). Mật khẩu rỗng nghĩa là lần chạy này
	// không đụng tới kho.
	StoreAccount func(config.Config) (user string, password logging.Secret)
}

// Deps là phần dùng chung mà app trao cho target.
type Deps struct {
	Config  config.Config
	Logger  *slog.Logger
	Metrics *prometheus.Registry
	// Topics là tên topic đã ghép kafka.topic_prefix. app ghép một lần, target không tự ghép.
	Topics kafkax.Names
	// accepted đếm bản ghi mang mã lạ được cho qua, nhãn target; Gate dùng.
	accepted *prometheus.CounterVec
	// KafkaDial, ClickHouseDial, PostgresDial thay cách nối tới ba hệ ngoài; nil là mặc định. Chỉ test
	// đặt (WithKafkaDial, WithClickHouseDial, WithPostgresDial).
	KafkaDial      func(ctx context.Context, network, addr string) (net.Conn, error)
	ClickHouseDial func(ctx context.Context, network, addr string) (net.Conn, error)
	PostgresDial   func(ctx context.Context, network, addr string) (net.Conn, error)
	// Parsers thêm hay thay parser của normalizer; WrapEvaluator bọc bộ tính luật của jobs. Chỉ test
	// đặt (WithParser, WithRuleEvaluator), để đi các đường lỗi không tạo được từ ngoài.
	Parsers       []parsers.Parser
	WrapEvaluator func(detect.Evaluator) detect.Evaluator
	// ready đóng khi Guard đã kiểm xong topic; nil khi không target nào dùng Kafka.
	ready <-chan struct{}
	// sources là bản chụp nguồn và tệp chặn khẩn của tiến trình; nil khi không target nào cần.
	sources *sourceSnapshot
	// userParsers là bản chụp parser người dùng; nil khi không target nào cần.
	userParsers *parserSnapshot
	// rules là bản chụp luật tức thời; nil khi không target nào cần.
	rules *ruleSnapshot
	// live đếm các bản đang sống; nil khi không target nào được đếm. Target hỏi qua writers.
	live *live.Counter
}

// Kafka trả cấu hình client Kafka của một target, clientID là tên target hiện ở log của broker.
// Client tạo từ cấu hình này chưa đọc, chưa ghi bản ghi nào trước khi topic được kiểm. Khoá
// instance đi vào mọi consumer; mỗi target một nhóm nên -target=all dùng chung một tên được.
func (d Deps) Kafka(clientID string) kafkax.Config {
	return kafkax.Config{
		Brokers: d.Config.Kafka.Brokers, ClientID: clientID, InstanceID: d.Config.Instance,
		Dial: d.KafkaDial, Ready: d.ready,
	}
}

// Gate trả cửa kiểm mã bản cài cho bên đọc tên target; số bản ghi được cho qua đếm theo nhãn đó.
func (d Deps) Gate(target string) *install.Gate {
	return install.NewGate(d.Config.Install.UUID(), d.Config.Install.Accepted(), d.accepted.WithLabelValues(target))
}

// Group trả tên nhóm đọc của một target, đã ghép tiền tố của bản cài.
func (d Deps) Group(name string) string { return kafkax.Group(d.Config.Kafka.TopicPrefix, name) }

// UsageError là lỗi do người chạy truyền sai cờ hay cấu hình; main thoát mã 2.
type UsageError struct{ Err error }

// Error trả thông điệp của lỗi bên trong.
func (e *UsageError) Error() string { return e.Err.Error() }

// Unwrap cho errors.Is và errors.As nhìn vào lỗi bên trong.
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
	targets        []Target
	listen         func(addr string) (net.Listener, error)
	kafkaDial      func(ctx context.Context, network, addr string) (net.Conn, error)
	clickhouseDial func(ctx context.Context, network, addr string) (net.Conn, error)
	postgresDial   func(ctx context.Context, network, addr string) (net.Conn, error)
	parsers        []parsers.Parser
	wrapEvaluator  func(detect.Evaluator) detect.Evaluator
}

// Option chỉnh Run; dùng trong test để thay bảng target và cổng quản trị.
type Option func(*options)

// WithTargets thay bảng target mặc định.
func WithTargets(ts ...Target) Option { return func(o *options) { o.targets = ts } }

// WithListen thay cách mở cổng quản trị.
func WithListen(f func(addr string) (net.Listener, error)) Option {
	return func(o *options) { o.listen = f }
}

// WithKafkaDial thay cách nối tới broker của mọi client Kafka. Chỉ test dùng, để làm nghẽn hay
// cắt kết nối giữa chừng: client nối thẳng tới địa chỉ broker quảng bá, nên một proxy đặt ở
// kafka.brokers không chen vào được.
func WithKafkaDial(f func(ctx context.Context, network, addr string) (net.Conn, error)) Option {
	return func(o *options) { o.kafkaDial = f }
}

// WithClickHouseDial thay cách nối tới ClickHouse của event-sink và jobs. Chỉ test dùng, để cắt kho
// của đúng một tiến trình: ClickHouse của lab dùng chung nên không dừng container được.
func WithClickHouseDial(f func(ctx context.Context, network, addr string) (net.Conn, error)) Option {
	return func(o *options) { o.clickhouseDial = f }
}

// WithPostgresDial thay cách nối tới PostgreSQL của mọi pool trong tiến trình. Chỉ test dùng, như
// WithClickHouseDial.
func WithPostgresDial(f func(ctx context.Context, network, addr string) (net.Conn, error)) Option {
	return func(o *options) { o.postgresDial = f }
}

// WithParser thêm hay thay parser cùng tên của normalizer. Chỉ test dùng, để cài một parser panic và
// đi đúng đường lỗi đó của cả chương trình.
func WithParser(p parsers.Parser) Option {
	return func(o *options) { o.parsers = append(o.parsers, p) }
}

// WithRuleEvaluator bọc bộ tính luật của jobs. Chỉ test dùng, để làm một luật panic: không dữ liệu nào
// làm bộ tính thật panic theo ý được.
func WithRuleEvaluator(wrap func(detect.Evaluator) detect.Evaluator) Option {
	return func(o *options) { o.wrapEvaluator = wrap }
}

// Run là toàn bộ đời một tiến trình siem-go. ctx bị huỷ khi nhận SIGTERM hoặc SIGINT.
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

	fs := flag.NewFlagSet("siem-go", flag.ContinueOnError)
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
	if env, err = config.WithSecretFiles(env); err != nil {
		return &UsageError{Err: err}
	}
	cfg, err := config.Load(env, *configPath)
	if err != nil {
		return &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
	}
	// Mọi target cần mã và kiểu cài (LLD 02 mục 3.2): thiếu thì dừng trước khi mở cổng hay kết nối.
	if err := cfg.MissingInstall(true); err != nil {
		return &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
	}

	instanceID, err := uuid.NewV7()
	if err != nil {
		return fmt.Errorf("generate instance id: %w", err)
	}
	// base không có khoá target: dòng của tiến trình mang giá trị -target, dòng của từng
	// target mang tên target đó, mỗi dòng đúng một khoá.
	base := logging.New(stdout, cfg.LogLevel(), instanceID.String())
	log := base.With(logging.KeyTarget, *targetFlag)
	log.InfoContext(ctx, "starting", logging.KeyConfig, cfg)
	if unknown := config.UnknownEnv(env); len(unknown) > 0 {
		log.WarnContext(ctx, "ignoring unknown SIEM_ environment variables", logging.KeyEnvVars, unknown)
	}
	logInstallation(ctx, log, cfg)

	buildInfo := prometheus.NewGauge(prometheus.GaugeOpts{
		Name:        "siem_build_info",
		Help:        "Build version and target of this process; value is always 1.",
		ConstLabels: prometheus.Labels{"version": buildinfo.Version(), "target": *targetFlag},
	})
	buildInfo.Set(1)
	accepted := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "siem_install_id_accepted_total",
		Help: "Records of another install that were processed because their id is in install.accept_ids, by target.",
	}, []string{"target"})
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		buildInfo,
		accepted,
	)

	deps := Deps{
		Config: cfg, Logger: base, Metrics: reg,
		Topics: kafkax.NewNames(cfg.Kafka.TopicPrefix), accepted: accepted,
		KafkaDial: o.kafkaDial, ClickHouseDial: o.clickhouseDial, PostgresDial: o.postgresDial,
		Parsers: o.parsers, WrapEvaluator: o.wrapEvaluator,
	}
	p := &process{log: log, timeout: cfg.ShutdownTimeout, checker: health.NewChecker(func() { log.InfoContext(ctx, "ready") })}
	if slices.ContainsFunc(selected, func(t Target) bool { return t.Drains }) {
		p.drainDelay = cfg.ShutdownDrainDelay
	}
	p.checker.SetInstall(string(cfg.Install.Profile), installNote(cfg.Install.Profile))
	reg.MustRegister(p.checker) // siem_dependency_up
	// Guard dựng trước target, vì mọi client Kafka của target phải mang kênh Ready của nó từ đầu.
	guard, err := topicGuard(selected, deps, log)
	if err != nil {
		return fmt.Errorf("create topic guard: %w", err)
	}
	// watchers chạy cạnh các target; một cái trả lỗi là cả tiến trình tắt.
	var watchers []func(context.Context) error
	if guard != nil {
		deps.ready = guard.Ready()
		// Lúc Kafka chết từ đầu thì chưa target nào đọc hay ghi: chỉ Guard biết.
		guard.OnKafka(p.reportKafka)
		watchers = append(watchers, func(ctx context.Context) error {
			if err := guard.Run(ctx); err != nil {
				return fmt.Errorf("topic guard: %w (install.profile=%s)", err, cfg.Install.Profile)
			}
			return nil
		})
	}
	var sources *sourceSnapshot
	if slices.ContainsFunc(selected, func(t Target) bool { return t.Sources }) {
		if sources, err = openSourceSnapshot(ctx, cfg, deps.PostgresDial, log, reg); err != nil {
			return err
		}
		defer sources.close() // sau p.run: mọi target và vòng làm mới đã dừng
		deps.sources = sources
	}
	var userParsers *parserSnapshot
	if slices.ContainsFunc(selected, func(t Target) bool { return t.Parsers }) {
		if userParsers, err = openParserSnapshot(ctx, cfg, deps.PostgresDial, log, reg); err != nil {
			return err
		}
		defer userParsers.close()
		deps.userParsers = userParsers
	}
	var rules *ruleSnapshot
	if slices.ContainsFunc(selected, func(t Target) bool { return t.Rules }) {
		if rules, err = openRuleSnapshot(ctx, cfg, deps.PostgresDial, log, reg); err != nil {
			return err
		}
		defer rules.close()
		deps.rules = rules
	}
	instances, err := openLive(ctx, selected, deps, instanceID, log, reg)
	if err != nil {
		return err
	}
	if instances != nil {
		defer instances.close() // sau p.run: vòng nhịp đã dừng
		deps.live, p.leaving = instances.Counter, instances.Leave
		watchers = append(watchers, instances.Run)
	}
	if err := p.create(ctx, selected, deps); err != nil {
		return err
	}
	if sources != nil {
		// Đăng ký trước khi cổng quản trị mở, để /readyz không lần nào 200 khi chưa có bản chụp.
		watchers = append(watchers, sources.watch(p.checker.Probe(snapshotProbe)))
	}
	if userParsers != nil {
		watchers = append(watchers, userParsers.watch(p.checker.Probe(parserProbe)))
	}
	if rules != nil {
		watchers = append(watchers, rules.watch(p.checker.Probe(ruleProbe)))
	}
	watchers = append(watchers, storeChecks(selected, deps)...)
	l, err := o.listen(cfg.Admin.Addr)
	if err != nil {
		p.closeCreated(ctx)
		return fmt.Errorf("listen admin %s: %w", cfg.Admin.Addr, err)
	}
	adm := serveAdmin(l, p.checker, reg)
	err = p.run(ctx, adm.failed, watchers...)
	adm.stop()
	log.InfoContext(ctx, "stopped", logging.KeyDuration, time.Since(p.stopping))
	return err
}

// installNote là câu /readyz nói kèm cho kiểu cài không chịu được mất máy; rỗng cho kiểu khác.
func installNote(profile install.Profile) string {
	if profile == install.Single {
		return "this installation does not survive losing its machine"
	}
	return ""
}

// logInstallation ghi một dòng cho biết tiến trình nghĩ mình đang ở bản cài nào, để người vận
// hành thấy ngay khi trỏ nhầm cấu hình. Kiểu một máy ghi ở mức WARN kèm câu nói rõ cái giá: chỉ
// có một bản sao, nên mất máy là mất dữ liệu.
func logInstallation(ctx context.Context, log *slog.Logger, cfg config.Config) {
	in := cfg.Install
	line := []any{
		logging.KeyInstallID, in.ID, logging.KeyProfile, in.Profile,
		logging.KeyDesignEPS, in.DesignEPS, logging.KeyLogBytes, in.DesignLogBytes,
		logging.KeyTopicPrefix, cfg.Kafka.TopicPrefix,
	}
	if in.Profile != install.Single {
		log.InfoContext(ctx, "installation", line...)
		return
	}
	log.WarnContext(ctx, "installation", append(line, logging.KeyNote, "this install cannot survive the loss of a machine")...)
}

// topicGuard dựng Guard cho hợp các topic của ts, với cấu hình mỗi topic phải có theo kiểu cài và
// tải thiết kế; nil khi không target nào dùng Kafka. Một Guard cho cả tiến trình: một topic yếu
// hay bị tạo lại thì mọi target cùng dừng. Chỉ kiểm topic của target đang chạy, để một target
// không chết vì topic nó không đụng tới. Lỗi khi một target khai topic không có trong danh sách
// của sản phẩm: bỏ qua nó là để một topic không ai kiểm. Chưa khai broker nào cũng trả nil: không
// client nào tạo được thiếu broker, và New của target báo khoá đó cùng mọi khoá khác còn thiếu.
func topicGuard(ts []Target, d Deps, log *slog.Logger) (*kafkax.Guard, error) {
	used := map[string]bool{}
	for _, t := range ts {
		if t.Topics == nil {
			continue
		}
		for _, name := range t.Topics(d.Topics) {
			used[name] = true
		}
	}
	if len(used) == 0 || len(d.Config.Kafka.Brokers) == 0 {
		return nil, nil
	}
	in := d.Config.Install
	var want []kafkax.TopicSpec
	for _, s := range kafkax.Topics(d.Topics, in.Profile, kafkax.Load{EPS: in.DesignEPS, LogBytes: in.DesignLogBytes}) {
		if used[s.Name] {
			want = append(want, s)
		}
	}
	if len(want) != len(used) {
		return nil, fmt.Errorf("a target uses a topic that is not in the product topic list: %v", slices.Sorted(maps.Keys(used)))
	}
	return kafkax.NewGuard(d.Kafka("topic-guard"), want, log)
}

// errExitedEarly là lỗi của target hay watcher trả nil trước khi ctx của nó bị huỷ.
var errExitedEarly = errors.New("exited before shutdown")

// process giữ các target đang chạy trong một lần Run.
type process struct {
	log      *slog.Logger
	checker  *health.Checker
	timeout  time.Duration // hạn tắt êm, gồm cả drainDelay, chờ việc dở lẫn Close
	services []running
	stopping time.Time // lúc bắt đầu tắt; mốc "stopped" ghi thời lượng tính từ đây
	// drainDelay là khoảng vẫn nhận việc sau khi được yêu cầu tắt; 0 khi không target nào được chọn có cờ Drains.
	drainDelay time.Duration
	// leaving được gọi ngay khi bắt đầu tắt, trước khi target nào ngừng nhận việc; nil là không có ai cần biết. Không được chặn.
	// Chỗ của live.Counter.Leave (LLD 15b mục 3.2).
	leaving func()
}

type running struct {
	name  string
	svc   Service
	log   *slog.Logger // logger đã gắn target của riêng target này
	probe *health.Probe
	kafka bool // target có khai topic, tức có dùng Kafka
}

type result struct {
	name string
	err  error
}

// create gọi New của từng target theo thứ tự; lỗi thì đóng các target đã tạo.
func (p *process) create(ctx context.Context, ts []Target, d Deps) error {
	base := d.Logger
	for _, t := range ts {
		td := d
		td.Logger = base.With(logging.KeyTarget, t.Name)
		svc, err := t.New(ctx, td)
		if err != nil {
			p.closeCreated(ctx)
			return fmt.Errorf("create target %s: %w", t.Name, err)
		}
		// Probe đăng ký ngay khi target được tạo, tức là đủ trước khi target nào chạy: nếu không,
		// target đầu báo sẵn sàng lúc probe của target sau chưa có, và /readyz (cùng mốc "ready")
		// bật sớm.
		p.services = append(p.services, running{name: t.Name, svc: svc, log: td.Logger, probe: p.checker.Probe(t.Name), kafka: t.Topics != nil})
	}
	return nil
}

// reportKafka ghi trạng thái Kafka mà Guard thấy lúc khởi động cho mọi target dùng Kafka. Sau khi
// topic đạt, Guard thôi báo và mỗi target tự báo từ lần đọc, ghi của nó. Chỉ gọi sau create; đọc
// p.services, không đổi nó.
func (p *process) reportKafka(up bool) {
	for _, r := range p.services {
		if r.kafka {
			r.probe.SetDependency(health.Kafka, up)
		}
	}
}

// closeCreated đóng mọi target đã tạo khi Run bỏ dở trước lúc chạy, trong hạn tắt.
func (p *process) closeCreated(ctx context.Context) {
	p.stopping = time.Now()
	closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.timeout)
	defer cancel()
	all := map[string]bool{}
	for _, r := range p.services {
		all[r.name] = true
	}
	p.closeReturned(closeCtx, all)
}

// adminServer là cổng quản trị đang phục vụ, có chủ: stop đóng nó và chờ goroutine Serve thoát.
type adminServer struct {
	srv    *http.Server
	failed <-chan error // nhận lỗi khi Serve dừng mà không do stop
	served chan struct{}
}

// serveAdmin mở /healthz, /readyz và /metrics trên l, phục vụ ở goroutine riêng tới khi stop. Run gọi sau
// khi mọi target đã tạo xong. Không chặn; l thuộc về máy chủ trả ra từ đây.
func serveAdmin(l net.Listener, c *health.Checker, reg *prometheus.Registry) *adminServer {
	mux := http.NewServeMux()
	mux.Handle("/healthz", c.Handler())
	mux.Handle("/readyz", c.Handler())
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	failed := make(chan error, 1)
	a := &adminServer{
		srv:    &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second},
		failed: failed,
		served: make(chan struct{}),
	}
	go func() {
		defer close(a.served)
		if err := a.srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
			failed <- err
		}
	}()
	return a
}

// stop đóng cổng quản trị và chờ goroutine Serve thoát. Đóng ngay, không chờ yêu cầu dở:
// sau khi tắt không còn ai cần /readyz, và lỗi đóng không đổi kết quả của Run.
func (a *adminServer) stop() {
	_ = a.srv.Close()
	<-a.served
}

// exits gom kết quả của mọi thứ chạy trong run: target, watcher và cổng quản trị. Mỗi kết quả chỉ tới một lần, nên ai nhận
// cũng phải ghi lại ở đây, không thì bước sau chờ mãi một thứ đã trả về. Chỉ goroutine của run đụng tới.
type exits struct {
	admin   <-chan error
	watched chan error
	results chan result
	waiting int             // số watcher chưa trả về
	done    map[string]bool // target đã trả về
	errs    []error
}

// until chờ tới khi stop đóng (trả true) hay có thứ hỏng trước đó (ghi lỗi rồi trả false). Dùng hai lần: lúc chạy bình
// thường, và trong khoảng vẫn nhận việc. Ở cả hai, runCtx chưa bị huỷ, nên target trả về là target hỏng dù lỗi là nil.
//
// draining là đang ở khoảng vẫn nhận việc: khi đó watcher trả nil là chuyện bình thường (vòng nhịp sống xoá dòng của nó rồi
// đi), và không được cắt ngắn khoảng chờ.
func (e *exits) until(stop <-chan struct{}, draining bool) bool {
	for {
		select {
		case <-stop:
			return true
		case err := <-e.admin:
			e.errs = append(e.errs, fmt.Errorf("admin server: %w", err))
		case err := <-e.watched:
			e.waiting--
			if err == nil {
				if draining {
					continue
				}
				err = fmt.Errorf("background check: %w", errExitedEarly)
			}
			e.errs = append(e.errs, err)
		case r := <-e.results:
			if r.err == nil {
				r.err = errExitedEarly
			}
			e.returned(r)
		}
		return false
	}
}

// returned ghi một target đã trả về, cùng lỗi của nó nếu có.
func (e *exits) returned(r result) {
	e.done[r.name] = true
	if r.err != nil {
		e.errs = append(e.errs, fmt.Errorf("target %s: %w", r.name, r.err))
	}
}

// run chạy mọi target và watcher (Guard topic, vòng làm mới bản chụp) tới khi ctx bị huỷ, một target trả về, cổng quản trị
// chết, hay một watcher trả về; rồi tắt theo thứ tự (LLD 15c mục 3.5):
//
//  1. /readyz 503 và leaving: máy cân bằng tải và các bản khác biết bản này sắp đi.
//  2. Vẫn nhận việc thêm drainDelay, để máy cân bằng tải kịp thôi gửi tới. Chỉ khi được yêu cầu tắt: tắt vì lỗi thì phần
//     còn lại có thể đang hỏng, giữ nó nhận thêm việc là sai. Có thứ hỏng giữa chừng thì thôi chờ.
//  3. Huỷ runCtx, chờ target làm xong việc dở và watcher trả về, rồi đóng.
//
// Target và watcher nhận runCtx, tách khỏi ctx: là con của ctx thì chúng dừng ngay lúc SIGTERM và bước 2 không có tác dụng gì.
// Hạn p.timeout tính từ lúc bắt đầu tắt, gồm cả drainDelay và Close. Lỗi chỉ được trả về, không log: main in nó ra
// (quy-tac-code mục 3).
func (p *process) run(ctx context.Context, adminFailed <-chan error, watchers ...func(context.Context) error) error {
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	e := &exits{
		admin: adminFailed, waiting: len(watchers), done: map[string]bool{},
		results: make(chan result, len(p.services)),
		// Không có watcher thì không ai gửi vào kênh: nhánh select của nó không bao giờ chạy.
		watched: make(chan error, len(watchers)),
	}
	for _, r := range p.services {
		go func() { e.results <- result{name: r.name, err: r.svc.Run(runCtx, r.probe)} }()
	}
	for _, w := range watchers {
		go func() { e.watched <- w(runCtx) }()
	}

	var delay time.Duration
	if asked := e.until(ctx.Done(), false); asked {
		delay = p.drainDelay
	}

	p.stopping = time.Now()
	stopCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), p.timeout)
	defer stop()
	p.checker.ShuttingDown()
	if p.leaving != nil {
		p.leaving()
	}
	p.log.InfoContext(stopCtx, "shutting down", logging.KeyDelay, delay)
	if delay > 0 {
		drained, stopDrain := context.WithTimeout(stopCtx, delay)
		e.until(drained.Done(), true) // hỏng giữa chừng thì lỗi đã nằm trong e.errs, và bước sau vẫn là huỷ
		stopDrain()
	}
	cancel()

	for e.waiting > 0 || len(e.done) < len(p.services) {
		select {
		case r := <-e.results:
			e.returned(r)
		case err := <-e.watched:
			e.waiting--
			if err != nil { // lỗi nó thấy đúng lúc tắt vẫn đáng báo
				e.errs = append(e.errs, err)
			}
		case <-stopCtx.Done():
			// Goroutine của target treo còn chạy, nhưng tiến trình thoát ngay sau khi Run trả về.
			e.errs = append(e.errs, fmt.Errorf("shutdown timed out after %s waiting for %s", p.timeout, strings.Join(p.pending(e), ",")))
			p.closeReturned(stopCtx, e.done)
			return errors.Join(e.errs...)
		}
	}
	p.closeReturned(stopCtx, e.done)
	if err := stopCtx.Err(); err != nil {
		e.errs = append(e.errs, fmt.Errorf("shutdown timed out after %s closing targets", p.timeout))
	}
	return errors.Join(e.errs...)
}

// pending trả tên những thứ chưa trả về: từng target, và một mục chung cho các watcher.
func (p *process) pending(e *exits) []string {
	var names []string
	for _, r := range p.services {
		if !e.done[r.name] {
			names = append(names, r.name)
		}
	}
	if e.waiting > 0 {
		names = append(names, fmt.Sprintf("%d background check(s)", e.waiting))
	}
	return names
}

// closeReturned đóng các target trong returned, theo thứ tự tạo. Target còn đang chạy không bị
// đóng: đóng kết nối dưới chân nó có thể làm nó commit dở dang. Lỗi đóng chỉ log WARN: Run
// đã có kết quả của nó, và một kết nối đóng không sạch không đổi được kết quả đó.
func (p *process) closeReturned(ctx context.Context, returned map[string]bool) {
	for _, r := range p.services {
		if !returned[r.name] {
			continue
		}
		if err := r.svc.Close(ctx); err != nil {
			r.log.WarnContext(ctx, "close target", logging.KeyError, err)
		}
	}
}

// targetNames trả tên mọi target của ts, xếp theo chữ cái: cho -list-targets và câu báo lỗi.
func targetNames(ts []Target) []string {
	names := make([]string, 0, len(ts))
	for _, t := range ts {
		names = append(names, t.Name)
	}
	slices.Sort(names)
	return names
}

// selectTargets trả các target mà -target=name chọn: một cái theo tên, hay tất cả khi name là "all". Trống
// hay không có trong bảng thì lỗi kể ra mọi tên hợp lệ.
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
