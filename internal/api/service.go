package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/coverage"
	"github.com/duongbui234/siem-go/internal/dashboard"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/clientaddr"
	"github.com/duongbui234/siem-go/internal/platform/connlimit"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
	"github.com/duongbui234/siem-go/internal/platform/tlsconf"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
	"github.com/duongbui234/siem-go/internal/sigma"
)

const (
	// httpDrain là hạn chờ yêu cầu REST dở khi tắt; mỗi yêu cầu tối đa 5 s ở PostgreSQL, nên tổng
	// thời gian tắt nằm trong shutdown_timeout mặc định 30 s.
	httpDrain = 10 * time.Second
	// Các hạn dưới đây để một client chậm hay ác ý không giữ kết nối và bộ nhớ mãi (T-22).
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 10 * time.Second
	writeTimeout      = 30 * time.Second
	idleTimeout       = 60 * time.Second
	maxHeaderBytes    = 16 << 10
	// maxConnections là trần số kết nối cùng lúc của cổng, kể cả kết nối đang bắt tay, bằng trần của mỗi cửa nhận
	// (T-22). Cổng mở được ra mạng khi có TLS, nên hạn đọc một mình không đủ: kẻ mở thật nhiều kết nối vẫn giữ bấy
	// nhiêu goroutine và bộ đệm.
	maxConnections = 1024

	// Nhịp và hạn của việc chờ PostgreSQL lúc khởi động, như của event-sink chờ kho.
	verifyMinBackoff = time.Second
	verifyMaxBackoff = 30 * time.Second
	verifyTimeout    = 10 * time.Second

	// cursorPurpose tách khoá ký con trỏ khỏi mọi khoá khác dẫn xuất từ khoá bản cài. Đổi chuỗi này là mọi con trỏ
	// đang giữ thành hỏng.
	cursorPurpose = "siem-go cursor v1"
)

// Config là cấu hình của target api.
type Config struct {
	// Install là mã và kiểu cài trong cấu hình; verify so nó với bảng siem.install. Bắt buộc.
	Install install.Identity
	// LogBytes là cỡ một dòng log mà bản cài khai (install.design_log_bytes). Trang nguồn dùng nó để ước số sự kiện mỗi giây
	// của nguồn chưa gửi gì; 0 thì không ước.
	LogBytes int
	// PostgresDSN là DSN của role siem_api, role riêng của target này (ADR-0046). Bắt buộc.
	PostgresDSN logging.Secret
	// PostgresDial thay cách nối tới PostgreSQL; nil là mặc định. Chỉ test đặt.
	PostgresDial func(ctx context.Context, network, addr string) (net.Conn, error)
	// ListenAddr là host:port của REST và trang web. Không có TLSCert, TLSKey thì chỉ loopback (config kiểm).
	ListenAddr string
	// TLSCert, TLSKey là tệp PEM của chứng chỉ và khoá; cả hai trống thì cổng chạy HTTP. Đọc một lần trong New: hỏng là
	// target không khởi động.
	TLSCert, TLSKey string
	// TrustedProxies là api.trusted_proxies: địa chỉ của từng máy cân bằng tải được khai hộ địa chỉ người dùng (T-30).
	// Rỗng là không tin ai. Đọc trong New: một mục sai là target không khởi động.
	TrustedProxies []string
	// InstallKey là khoá của bản cài (SIEM_INSTALL_KEY). Bắt buộc: khoá ký con trỏ phân trang dẫn xuất từ nó, nên bản
	// api nào cũng đọc được con trỏ của bản kia.
	InstallKey logging.Secret
	// LegacyToken báo cấu hình còn khai token tĩnh đã bỏ, để in một dòng nhắc. Giá trị của nó không đi đâu cả.
	LegacyToken bool
	// Web dựng phần trang trình duyệt; nil thì cổng chỉ có REST. app đưa vào.
	Web func(WebDeps) (Web, error)
	// Events mở kho sự kiện cho câu tìm, bằng tài khoản ClickHouse siem_search; report nhận kết quả mỗi lần hỏi kho.
	// Bắt buộc: thiếu mật khẩu thì app để trống và api không khởi động (LLD 08 mục 3.2). Không được chờ kho trả lời.
	// db là pool siem_api của target, để kho đọc được các giờ có bản trùng cho đường đếm nhanh.
	Events func(report func(up bool), db *pgxpool.Pool) (EventStore, error)
	// Sources dựng kho nguồn trên pool siem_api; nil thì không có đường /v1/sources. Bắt buộc khi có Web: phần trang
	// luôn có trang nguồn.
	Sources func(db *pgxpool.Pool) SourceStore
	// Parsers dựng kho parser của trang "Parser" trên pool siem_api. Bắt buộc khi có Web, như Sources.
	Parsers func(db *pgxpool.Pool) ParserStore
	// Pages chứa các trang dashboard đi kèm dưới thư mục dashboards/ (content.Dashboards). nil là không trang nào. Một
	// tệp sai làm New lỗi.
	Pages fs.FS
	// Profiles chứa ba trang hồ sơ dưới thư mục profiles/ (content.Profiles). nil là không trang hồ sơ nào.
	Profiles fs.FS
	// UserPages dựng kho trang người dùng trên pool siem_api (ADR-0063). Bắt buộc khi có Web; nil thì chỉ có trang đi kèm.
	UserPages func(db *pgxpool.Pool) dashboard.UserPages
	// Samples chạy mẫu của một luật lúc người dùng lưu nó (rulesample.Runner()), cho cả REST lẫn trang; rỗng thì chỉ
	// kiểm dạng của mẫu.
	Samples detect.Runner
	// Health dựng chỗ đọc số của trang sức khoẻ trên pool siem_api. Bắt buộc khi có Web.
	Health func(db *pgxpool.Pool) HealthStore
	// Certs ghi tình trạng chứng chỉ của cổng vào chỗ jobs đọc (LLD 10 mục 3.4), đọc nó qua status, tới khi ctx bị huỷ.
	// Run gọi trong goroutine riêng và chỉ khi cổng có TLS; nil thì không ghi. db là pool siem_api của target.
	Certs func(ctx context.Context, db *pgxpool.Pool, status func() []tlsconf.PortStatus)
}

// EventStore là kho sự kiện mà câu tìm đọc.
type EventStore struct {
	Store query.Store
	// Lookup đọc một sự kiện cho trang xem sự kiện.
	Lookup search.Lookup
	// Progress gắn hàm nhận tiến độ đọc vào context của một câu; nil thì không đếm.
	Progress func(ctx context.Context, fn func(rows, total uint64)) context.Context
	// Backtest thử một luật trên dữ liệu cũ; nil thì POST /v1/rules/{id}/test trả 500.
	Backtest search.BacktestFunc
	// Tables đọc bảng tra cho câu tìm dùng "lookup" hay "inputlookup" (search.Config.Tables).
	Tables func(ctx context.Context, names []string) (query.Tables, error)
	// SourceErrors đếm sự kiện hỏng của từng nguồn cho trang nguồn; nil thì không hiện số đó.
	SourceErrors SourceErrorsFunc
	// Seen đọc lịch sử lần đầu thấy cho ô "seen" của trang hồ sơ; bắt buộc khi có trang hồ sơ mang ô đó.
	Seen  dashboard.SeenReader
	Close func() error // đóng kết nối tới kho
}

// WebDeps là những gì target api đưa cho phần trang để dựng nó.
type WebDeps struct {
	DB      *pgxpool.Pool         // pool siem_api của target
	Denials *audit.Folder         // chung với phần kiểm quyền, để trần của dòng "bị từ chối" là của cả tiến trình
	Metrics prometheus.Registerer // nơi phần trang đăng ký metric của nó
	Log     *slog.Logger
	// Rules là bàn làm việc với luật, trên cùng kho và cùng dịch vụ câu tìm với REST.
	Rules *RuleDesk
	// Exceptions là bàn làm việc với ngoại lệ; khác bản của REST ở chỗ đọc được cảnh báo để xem trước.
	Exceptions *ExceptionDesk
	// Searches là dịch vụ câu tìm mà target đang chạy, cùng một cái với REST.
	Searches *search.Service
	// Sources là bàn làm việc với nguồn, cùng một cái với REST.
	Sources *SourceDesk
	// Parsers là bàn làm việc với parser; chỉ trang dùng, REST chưa có đường parser.
	Parsers *ParserDesk
	// Dashboards mở và ghi trang dashboard, cùng một dịch vụ với REST, nên hai bên dùng chung kết quả. REST chỉ nhận
	// phần đọc của nó.
	Dashboards WebDashboards
	// Health là bàn đọc sức khoẻ.
	Health *HealthDesk
	// Coverage là bàn đọc độ phủ ATT&CK, cùng một cái với REST.
	Coverage Coverage
	// TLS là true khi cổng chạy TLS, để phần trang đặt cookie Secure.
	TLS bool
}

// validate kiểm cấu hình trong New, trước khi mở cổng hay kết nối nào. Gom mọi trường thiếu vào một
// lỗi để người vận hành sửa một lượt. Chỉ kiểm có hay không, không thử kết nối.
func (c Config) validate() error {
	var errs []error
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"install.id", c.Install.ID != uuid.Nil},
		{"install.profile", c.Install.Profile.Valid()},
		{"api.postgres_dsn", c.PostgresDSN != ""},
		{"install.key (SIEM_INSTALL_KEY)", c.InstallKey != ""},
		{"api.clickhouse_password (SIEM_API_CLICKHOUSE_PASSWORD)", c.Events != nil},
		// Kiểm ở đây chứ không để phần trang kiểm: một con trỏ nil bọc trong interface không bằng nil, nên thiếu kho thì
		// trang vẫn dựng được rồi hỏng ở lần mở đầu tiên.
		{"a source store when there are web pages", c.Web == nil || c.Sources != nil},
		{"a parser store when there are web pages", c.Web == nil || c.Parsers != nil},
		{"a health store when there are web pages", c.Web == nil || c.Health != nil},
		{"a dashboard page store when there are web pages", c.Web == nil || c.UserPages != nil},
	} {
		if !f.set {
			errs = append(errs, fmt.Errorf("%s is required for api", f.name))
		}
	}
	return errors.Join(errs...)
}

// Service là target api.
type Service struct {
	log      *slog.Logger
	addr     string
	handler  *Handler
	pool     *pgxpool.Pool
	denials  *audit.Folder // chạy trong Run; ghi nốt khi tắt
	install  install.Identity
	keys     *auth.Authenticator // tra khoá API
	searches *search.Service     // chạy câu tìm nền trong Run
	// dashboards chạy ô của trang; Close đóng nó trước khi đóng kho.
	dashboards *dashboard.Service
	events     func() error // đóng kho sự kiện
	// tls là cấu hình TLS của cổng; nil thì cổng chạy HTTP trên loopback.
	tls *tls.Config
	// certs giữ chứng chỉ mà tls hỏi ở mỗi lần bắt tay; Run đọc lại tệp của nó. nil khi tls nil.
	certs *tlsconf.Watcher
	// reportCerts là Config.Certs; nil thì không ghi tình trạng chứng chỉ.
	reportCerts func(ctx context.Context, db *pgxpool.Pool, status func() []tlsconf.PortStatus)
	// clients nói máy cân bằng tải nào được khai hộ địa chỉ người dùng; Run bọc handler bằng nó.
	clients clientaddr.Config
	// maxConns là trần số kết nối cùng lúc của cổng; New đặt maxConnections, chỉ test hạ nó trước khi gọi Run.
	maxConns int
	// verified bật khi verify đã thấy đúng bản cài và đủ bảng; REST trả 503 tới lúc đó.
	verified atomic.Bool
	// probe là nơi báo trạng thái PostgreSQL; đặt trong Run, trước khi cổng nhận yêu cầu nào.
	probe atomic.Pointer[health.Probe]
	bound atomic.Pointer[net.Addr] // địa chỉ đang nghe, đặt trong Run
}

// New tạo pool PostgreSQL mà chưa kết nối, đăng ký metric và dựng handler. Chưa mở cổng và chưa hỏi
// PostgreSQL: việc đó ở Run, để PostgreSQL đang chết không làm cả tiến trình không khởi động được.
func New(ctx context.Context, cfg Config, log *slog.Logger, reg prometheus.Registerer) (_ *Service, err error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	var pages []dashboard.Page
	if cfg.Pages != nil {
		// Đọc trước khi mở gì: trang đi cùng binary, tệp sai thì dừng ngay.
		if pages, err = dashboard.Load(cfg.Pages, "dashboards"); err != nil {
			return nil, err
		}
	}
	var profiles []dashboard.Page
	if cfg.Profiles != nil {
		if profiles, err = dashboard.LoadProfiles(cfg.Profiles, "profiles"); err != nil {
			return nil, err
		}
	}
	trusted, err := clientaddr.ParseProxies(cfg.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("api.trusted_proxies: %w", err)
	}
	cursorKey, err := secretbox.Derive(cfg.InstallKey, cursorPurpose)
	if err != nil {
		return nil, fmt.Errorf("install.key (SIEM_INSTALL_KEY): %w", err)
	}
	installKey, err := secretbox.ParseKey(cfg.InstallKey)
	if err != nil {
		return nil, fmt.Errorf("install.key (SIEM_INSTALL_KEY): %w", err)
	}
	if cfg.LegacyToken {
		log.WarnContext(ctx, "api.token is no longer used; create a key with siemctl apikey create and remove it")
	}
	// Đọc chứng chỉ trước khi mở gì: khoá sai quyền hay không khớp thì dừng ngay, không để lại kết nối dở. Khai một nửa
	// đã bị config từ chối; ở đây Load cũng hỏng.
	var certs *tlsconf.Watcher
	var tlsConfig *tls.Config
	var covers func(string) bool
	if cfg.TLSCert != "" || cfg.TLSKey != "" {
		if certs, err = tlsconf.Load(tlsconf.Files{Cert: cfg.TLSCert, Key: cfg.TLSKey}); err != nil {
			return nil, fmt.Errorf("api tls: %w", err)
		}
		tlsConfig = certs.HTTP()
		// Hỏi chứng chỉ đang dùng ở mỗi yêu cầu: đổi sang chứng chỉ có thêm tên thì Host đó vào được ngay.
		covers = func(host string) bool { return certs.Leaf().VerifyHostname(host) == nil }
	}
	pool, err := pgdb.NewPool(ctx, cfg.PostgresDSN, pgdb.Dialer(cfg.PostgresDial))
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			pool.Close()
		}
	}()
	s := &Service{
		log: log, addr: cfg.ListenAddr, pool: pool, install: cfg.Install, tls: tlsConfig, certs: certs, reportCerts: cfg.Certs,
		maxConns: maxConnections,
		denials:  audit.NewFolder(audit.Writer(pool), log),
	}
	s.keys = auth.NewAuthenticator(pool, s.denials, installKey, nil) // REST không cho ai đăng nhập

	seconds := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "siem_alert_api_request_seconds",
		Help:    "Duration of REST requests by status code and route; 499 means the client left before the response.",
		Buckets: prometheus.DefBuckets,
	}, []string{"code", "route"})
	streams := prometheus.NewGauge(prometheus.GaugeOpts{Name: "siem_sse_streams", Help: "Search progress streams this process holds open."})
	s.clients = clientaddr.Config{Trusted: trusted, Log: log, Invalid: prometheus.NewCounter(prometheus.CounterOpts{
		Name: "siem_api_forwarded_invalid_total",
		Help: "Web and REST requests from a trusted proxy whose X-Forwarded-For was missing or unreadable; they carry the address of the proxy.",
	})}
	collectors := []prometheus.Collector{seconds, streams, s.clients.Invalid, audit.Collector()}
	if certs != nil {
		collectors = append(collectors, certs.NotAfterMetric(tlsconf.PortWeb))
	}
	for _, c := range collectors {
		if err := reg.Register(c); err != nil {
			return nil, fmt.Errorf("register api metric: %w", err)
		}
	}
	// Luật đi kèm đọc từ chính binary chứ không nhận qua cấu hình: không lắp thiếu được, mà thiếu thì web sửa luật đi kèm
	// tại chỗ.
	shippedRules, err := shippedRuleIDs()
	if err != nil {
		return nil, err
	}
	// Kho luật SigmaHQ: một bản chung cho REST và trang, dịch khi có người mở lần đầu.
	library := builtinLibrary(log)
	// Bảng ATT&CK đọc từ binary cùng lý do: thiếu nó là bản build hỏng.
	attack, err := coverage.LoadAttack(content.Attack)
	if err != nil {
		return nil, err
	}
	events, err := cfg.Events(s.reportEvents, pool)
	if err != nil {
		return nil, fmt.Errorf("api event store: %w", err)
	}
	s.events = events.Close
	defer func() {
		if err != nil {
			err = errors.Join(err, s.events())
		}
	}()
	limits := search.DefaultLimits(cfg.Install.Profile)
	s.searches, err = search.New(search.Config{
		DB: pool, Store: events.Store, Lookup: events.Lookup, Owners: s.keys, Progress: events.Progress, Backtest: events.Backtest,
		Tables: events.Tables, Denials: s.denials, Limits: limits, Log: log, Metrics: reg,
	})
	if err != nil {
		return nil, err
	}
	coverageDesk := NewCoverageDesk(NewRules(pool), func(ctx context.Context) (CoverageSnapshot, error) {
		return coverage.Read(ctx, pool)
	}, attack, log)
	var userPages dashboard.UserPages
	if cfg.UserPages != nil {
		userPages = cfg.UserPages(pool)
	}
	s.dashboards, err = dashboard.New(dashboard.Config{
		Users: userPages, Denials: s.denials,
		Pages: pages, Profiles: profiles, Reader: search.Reader{Store: events.Store, Limits: limits}, Seen: events.Seen,
		Audit: auditRecorder{pool},
		// Làn nền: ít hơn câu tìm một chỗ, để trang không chiếm hết số câu của tài khoản kho (LLD 11b mục 2.5).
		Lane: max(1, limits.Running-1), Log: log, Metrics: reg,
	})
	if err != nil {
		return nil, err
	}
	var sources *SourceDesk
	if cfg.Sources != nil {
		sources = NewSourceDesk(cfg.Sources(pool), events.SourceErrors, cfg.LogBytes, s.denials)
	}
	var parsers *ParserDesk
	if cfg.Parsers != nil {
		parsers = NewParserDesk(cfg.Parsers(pool), s.denials)
	}
	var healthDesk *HealthDesk
	if cfg.Health != nil {
		healthDesk = NewHealthDesk(cfg.Health(pool), cfg.Install.Profile)
	}
	var web Web
	if cfg.Web != nil {
		deps := WebDeps{
			DB: pool, Denials: s.denials, Metrics: reg, Log: log, Searches: s.searches,
			Rules: NewRuleDesk(NewRules(pool), s.searches, s.denials, ShippedRules(shippedRules), SampleRunner(cfg.Samples),
				SigmaLibrary(library)),
			Exceptions: NewExceptionDesk(NewExceptions(pool), NewRules(pool), alert.NewStore(pool), s.denials),
			Sources:    sources,
			Parsers:    parsers,
			Dashboards: s.dashboards,
			Health:     healthDesk,
			Coverage:   coverageDesk,
			TLS:        tlsConfig != nil,
		}
		if web, err = cfg.Web(deps); err != nil {
			return nil, fmt.Errorf("build the web pages: %w", err)
		}
	}
	s.handler, err = NewHandler(HandlerConfig{
		Web: web, Key: s.keys.Key, CursorKey: cursorKey,
		Alerts: alert.NewStore(pool), Rules: NewRules(pool), ShippedRules: shippedRules, Samples: cfg.Samples, Library: library, Exceptions: NewExceptions(pool), Searches: s.searches, Triage: NewTriage(pool), Denials: s.denials, Log: log, Seconds: seconds,
		Sources: sources, Health: healthDesk, Dashboards: s.dashboards, Coverage: coverageDesk, Ready: s.verified.Load, StoreUp: s.reportStore, Streams: streams, CertCovers: covers,
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

// builtinLibrary trả kho luật đi kèm binary, dịch ở lần gọi đầu rồi nhớ. Một tiến trình chỉ dựng một cái, chung cho
// REST và trang. Dịch xong log một dòng số đo (LLD 13 mục 7); không log nội dung luật.
func builtinLibrary(log *slog.Logger) Library {
	return sync.OnceValues(func() (*sigma.Catalog, error) {
		started := time.Now()
		sources, err := sigma.Builtin()
		if err != nil {
			log.Error("cannot read the log source table of the rule library", logging.KeyError, err)
			return nil, err
		}
		c, err := sigma.Load(content.Sigma, sources)
		if err != nil {
			log.Error("cannot read the rule library", logging.KeyError, err)
			return nil, err
		}
		r := c.Report()
		log.Info("loaded the rule library", logging.KeyRelease, r.Release, logging.KeyCount, r.Translated,
			logging.KeySkipped, r.Files-r.Translated, logging.KeyDuration, time.Since(started))
		return c, nil
	})
}

// shippedRuleIDs trả mã các luật nhúng trong binary (content.Rules). Lỗi nghĩa là bản build hỏng.
func shippedRuleIDs() ([]string, error) {
	rules, err := detect.Shipped(content.Rules, "rules")
	if err != nil {
		return nil, err
	}
	return slices.Sorted(maps.Keys(rules)), nil
}

// reportStore ghi vào /readyz và metric dependency kết quả lần đọc PostgreSQL gần nhất. /readyz vẫn
// 200 khi PostgreSQL chết (ADR-0029): api còn trả lời được, bằng 503 có lời giải thích. Gọi đồng
// thời được.
func (s *Service) reportStore(up bool) {
	if p := s.probe.Load(); p != nil {
		p.SetDependency(health.Postgres, up)
	}
}

// reportEvents ghi vào /readyz và metric dependency kết quả lần hỏi ClickHouse gần nhất của câu tìm. ClickHouse chết
// không làm api hết sẵn sàng: cảnh báo vẫn đọc được, còn câu tìm thì failed kèm lý do. Gọi đồng thời được.
func (s *Service) reportEvents(up bool) {
	if p := s.probe.Load(); p != nil {
		p.SetDependency(health.ClickHouse, up)
	}
}

// checkStore kiểm kho một lần: database đúng bản cài, đọc được bảng cảnh báo, khoá API và bảng kiểm toán.
func (s *Service) checkStore(ctx context.Context) error {
	if err := install.Check(ctx, s.pool, s.install); err != nil {
		return err
	}
	if err := s.handler.Check(ctx); err != nil {
		return fmt.Errorf("check alert schema: %w", err)
	}
	if err := s.keys.CheckKeys(ctx); err != nil {
		return fmt.Errorf("check key schema: %w", err)
	}
	if _, err := audit.List(ctx, s.pool, 1); err != nil {
		return fmt.Errorf("check audit schema: %w", err)
	}
	if err := s.searches.Check(ctx); err != nil {
		return fmt.Errorf("check search schema: %w", err)
	}
	return nil
}

// verify hỏi PostgreSQL tới khi nó trả lời rồi kiểm nó (checkStore) trước khi phục vụ dữ liệu nào.
// PostgreSQL chưa trả lời thì chờ 1, 2, 4… tối đa 30 giây một lần. Trả nil khi đạt hoặc ctx bị huỷ
// (người gọi xét ctx); lỗi khi chờ không làm nó khá hơn: nhầm database, chưa migrate, sai quyền.
func (s *Service) verify(ctx context.Context) error {
	for backoff := verifyMinBackoff; ; backoff = min(backoff*2, verifyMaxBackoff) {
		qctx, cancel := context.WithTimeout(ctx, verifyTimeout)
		err := s.checkStore(qctx)
		cancel()
		switch {
		case ctx.Err() != nil:
			return nil
		case err == nil:
			s.verified.Store(true)
			s.reportStore(true)
			return nil
		case errclass.Of(err) != errclass.Transient:
			return err
		}
		s.reportStore(false)
		s.log.WarnContext(ctx, "dependency unavailable, retrying", logging.KeyDependency, health.Postgres,
			logging.KeyError, err, logging.KeyRetryIn, backoff)
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}

// Addr trả địa chỉ REST đang nghe; nil trước khi Run báo sẵn sàng.
func (s *Service) Addr() net.Addr {
	if a := s.bound.Load(); a != nil {
		return *a
	}
	return nil
}

// Run mở cổng REST, kiểm PostgreSQL (verify) rồi phục vụ tới khi ctx bị huỷ. Cổng mở trước khi
// kiểm: target đã khởi động, REST trả 503 có lời giải thích thay vì từ chối kết nối. Kho bị từ chối
// hay cổng chết thì Run trả lỗi.
func (s *Service) Run(ctx context.Context, p *health.Probe) error {
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp", s.addr)
	if err != nil {
		return fmt.Errorf("listen api %s: %w", s.addr, err)
	}
	s.probe.Store(p)
	addr := l.Addr()
	s.bound.Store(&addr)
	// Trần kết nối nằm dưới TLS, nên kết nối đang bắt tay cũng được tính.
	l = connlimit.Listener(l, s.maxConns)
	if s.tls != nil {
		// Bọc listener chứ không ServeTLS: ServeTLS tự bật HTTP/2, mà cổng này chỉ chào HTTP/1.1 (tlsconf.HTTP). Bắt tay
		// chạy trong goroutine của từng kết nối, dưới hạn đọc của server.
		l = tls.NewListener(l, s.tls)
	}
	srv := &http.Server{
		// Địa chỉ người dùng ở trong, ngay trên handler: log, kiểm toán và bộ chặn thấy cùng một địa chỉ.
		Handler:           health.CloseWhenDraining(p.Draining(), clientaddr.Handler(s.clients, s.handler)),
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	srv.RegisterOnShutdown(s.handler.StopStreams) // luồng tiến độ không tự xong, mà Shutdown chờ mọi handler

	// Bộ gộp dòng kiểm toán chạy bằng ctx riêng, chỉ bị huỷ khi Run sắp trả về, tức sau khi cổng đã xử lý xong yêu
	// cầu cuối, nên lần bị từ chối cuối cùng vẫn được ghi.
	foldCtx, stopFold := context.WithCancel(context.WithoutCancel(ctx))
	folded := make(chan struct{})
	go func() {
		defer close(folded)
		s.denials.Run(foldCtx)
	}()
	defer func() {
		stopFold()
		<-folded
	}()

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if s.certs != nil {
		// Hai goroutine dừng theo runCtx và được chờ trước khi Run trả về, để Close không đóng pool dưới chân chúng.
		var certLoops sync.WaitGroup
		defer func() {
			cancel()
			certLoops.Wait()
		}()
		certLoops.Go(func() { s.certs.Run(runCtx, s.log) })
		if s.reportCerts != nil {
			certLoops.Go(func() {
				s.reportCerts(runCtx, s.pool, func() []tlsconf.PortStatus { return s.certs.Of(tlsconf.PortWeb) })
			})
		}
	}
	served := make(chan error, 1)
	go func() {
		err := srv.Serve(l)
		cancel() // cổng chết thì thôi chờ
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		served <- err
	}()
	s.log.InfoContext(ctx, "api listening", logging.KeyAddr, addr.String(), logging.KeyTLS, s.tls != nil,
		logging.KeyProxies, len(s.clients.Trusted))
	p.SetReady(true)

	// Câu tìm chỉ được nhận sau khi kho đã kiểm đạt. searched đóng khi mọi câu đang chạy đã về hàng chờ.
	searched := make(chan error, 1)
	verifyErr := s.verify(runCtx)
	if verifyErr == nil && runCtx.Err() == nil {
		go func() { searched <- s.searches.Run(runCtx) }()
		<-runCtx.Done()
	} else {
		searched <- nil
	}
	cancel()
	stopCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), httpDrain)
	defer stop()
	if err := srv.Shutdown(stopCtx); err != nil {
		_ = srv.Close() // quá hạn: cắt nốt kết nối còn treo để handler thoát
		s.log.WarnContext(ctx, "api drain timed out", logging.KeyError, err)
	}
	searchErr := <-searched
	if err := <-served; err != nil {
		return errors.Join(fmt.Errorf("serve api: %w", err), verifyErr, searchErr)
	}
	return errors.Join(verifyErr, searchErr)
}

// Close dừng các ô đang tính, rồi đóng pool PostgreSQL và kho sự kiện. Run đã trả về nên không còn yêu cầu hay câu tìm
// nào dở; chỉ ô dashboard tính ngoài yêu cầu, nên nó được huỷ và chờ trước khi kho đóng.
func (s *Service) Close(context.Context) error {
	s.dashboards.Close()
	s.pool.Close()
	return s.events()
}
