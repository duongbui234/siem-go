package detect

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Config là cấu hình của target jobs. Mọi trường bắt buộc, trừ Instance, PostgresDial và WrapEvaluator.
type Config struct {
	Install     install.Identity // so với bảng siem.install trước khi ghi gì
	PostgresDSN logging.Secret   // DSN của role siem_app
	Rules       []Rule           // từ LoadDir
	Events      EventStore       // kho sự kiện; app đưa hiện thực đọc bằng tài khoản chỉ đọc
	// Instance là tên cố định của tiến trình (khoá instance). Đặt thì nó là tên giữ quyền, và quyền
	// của lần chạy trước được nhận lại ngay lúc khởi động. Rỗng: tên ngẫu nhiên.
	Instance string
	// PostgresDial thay cách nối tới PostgreSQL; nil là mặc định. Chỉ test đặt.
	PostgresDial func(ctx context.Context, network, addr string) (net.Conn, error)
	// WrapEvaluator bọc bộ tính cửa sổ; nil là dùng nguyên. Chỉ test đặt, để làm một luật panic.
	WrapEvaluator func(Evaluator) Evaluator
}

// validate kiểm cấu hình trong New, gom mọi trường thiếu vào một lỗi.
func (c Config) validate() error {
	var errs []error
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"install.id", c.Install.ID != uuid.Nil},
		{"install.profile", c.Install.Profile.Valid()},
		{"postgres.dsn", c.PostgresDSN != ""},
		{"a rule", len(c.Rules) > 0},
		{"an event store", c.Events != nil},
	} {
		if !f.set {
			errs = append(errs, fmt.Errorf("%s is required for jobs", f.name))
		}
	}
	return errors.Join(errs...)
}

// Service là target jobs: chạy bộ luật theo lịch. Nhiều bản chạy cùng lúc được; quyền ở PostgreSQL
// giữ cho mỗi luật chỉ một bản chạy.
type Service struct {
	instance string // Config.Instance
	log      *slog.Logger
	pool     *pgxpool.Pool
	install  install.Identity
	rules    []Rule
	events   EventStore
	metrics  *Metrics
	wrap     func(Evaluator) Evaluator // Config.WrapEvaluator
}

// New tạo pool PostgreSQL mà chưa kết nối và đăng ký metric. PostgreSQL được hỏi trong Run, để nó
// đang chết không làm cả tiến trình không khởi động được.
func New(ctx context.Context, cfg Config, log *slog.Logger, reg prometheus.Registerer) (*Service, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	metrics, err := NewMetrics(reg)
	if err != nil {
		return nil, err
	}
	pool, err := pgdb.NewPool(ctx, cfg.PostgresDSN, pgdb.Dialer(cfg.PostgresDial))
	if err != nil {
		return nil, err
	}
	return &Service{
		log: log, pool: pool, install: cfg.Install, rules: cfg.Rules, events: cfg.Events, metrics: metrics,
		instance: cfg.Instance, wrap: cfg.WrapEvaluator,
	}, nil
}

// Run chạy vòng lập lịch tới khi ctx huỷ. Sẵn sàng ngay: jobs không có cổng nào phải chờ, và
// PostgreSQL chết chỉ hiện ở phần phụ thuộc của /readyz (ADR-0029). Trả lỗi khi database không phải
// của bản cài này hay chưa migrate.
func (s *Service) Run(ctx context.Context, p *health.Probe) error {
	p.SetReady(true)
	store := NewPostgresState(s.pool, s.install.ID)
	owner := s.instance
	if owner == "" {
		owner = ownerName()
	}
	evaluator := NewEvaluator(s.events)
	if s.wrap != nil {
		evaluator = s.wrap(evaluator)
	}
	return NewScheduler(SchedulerConfig{
		Rules: s.rules, Store: store, Evaluator: evaluator, Owner: owner, Reclaim: s.instance != "",
		Log: s.log, Metrics: s.metrics,
		Verify: func(ctx context.Context) error {
			if err := install.Check(ctx, s.pool, s.install); err != nil {
				return err
			}
			if _, err := store.Marks(ctx, nil); err != nil {
				return fmt.Errorf("check rule schema: %w", err)
			}
			return nil
		},
		Report: func(up bool) { p.SetDependency(health.Postgres, up) },
	}).Run(ctx)
}

// Close đóng pool PostgreSQL. Run đã trả về nên không còn lần chạy nào dở.
func (s *Service) Close(context.Context) error {
	s.pool.Close()
	return nil
}

// ownerName là tên của tiến trình này trong lease_owner: tên máy, số tiến trình và 8 ký tự ngẫu
// nhiên, để hai bản không bao giờ trùng và người vận hành vẫn đọc ra được máy nào.
func ownerName() string {
	host, err := os.Hostname()
	if err != nil {
		host = "unknown"
	}
	var b [4]byte
	_, _ = rand.Read(b[:]) // từ Go 1.24 rand.Read không trả lỗi
	return fmt.Sprintf("%s-%d-%x", host, os.Getpid(), b)
}
