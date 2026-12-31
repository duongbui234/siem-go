package detect

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Config là cấu hình của target jobs. Mọi trường bắt buộc, trừ Tables, Instance, PostgresDial, WrapEvaluator và WrapLoad.
// Signals cũng bắt buộc: thiếu nó thì mỗi lần khớp mất dấu mà không ai hay.
type Config struct {
	Install     install.Identity // so với bảng siem.install trước khi ghi gì
	PostgresDSN logging.Secret   // DSN của role siem_app
	Events      EventStore       // kho sự kiện; app đưa hiện thực đọc bằng tài khoản chỉ đọc
	Tell        Tell             // báo về cảnh báo mới
	Signals     SignalSink       // ghi tín hiệu của luật ra kho sự kiện
	// Tables đọc bảng tra để gắn thử luật tức thời cần nó (Loader.WithTables); nil là không gắn thử.
	Tables TableShapes
	// Instance là tên cố định của tiến trình (khoá instance). Đặt thì nó là tên giữ quyền, và quyền
	// của lần chạy trước được nhận lại ngay lúc khởi động. Rỗng: tên ngẫu nhiên.
	Instance string
	// PostgresDial thay cách nối tới PostgreSQL; nil là mặc định. Chỉ test đặt.
	PostgresDial func(ctx context.Context, network, addr string) (net.Conn, error)
	// WrapEvaluator bọc bộ tính cửa sổ; nil là dùng nguyên. Chỉ test đặt, để làm một luật panic.
	WrapEvaluator func(Evaluator) Evaluator
	// WrapLoad bọc việc đọc bộ luật từ bảng; nil là dùng nguyên. Chỉ test đặt, để chạy một luật dày hơn trần 10 giây.
	WrapLoad func(func(context.Context) ([]Rule, error)) func(context.Context) ([]Rule, error)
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
		{"an event store", c.Events != nil},
		{"a way to tell about alerts", c.Tell != nil},
		{"a way to write signals", c.Signals != nil},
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
	events   EventStore
	tell     Tell
	signals  SignalSink
	tables   TableShapes // Config.Tables
	metrics  *Metrics
	wrap     func(Evaluator) Evaluator                                                         // Config.WrapEvaluator
	wrapLoad func(func(context.Context) ([]Rule, error)) func(context.Context) ([]Rule, error) // Config.WrapLoad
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
		log: log, pool: pool, install: cfg.Install, events: cfg.Events, tell: cfg.Tell, signals: cfg.Signals, metrics: metrics,
		instance: cfg.Instance, wrap: cfg.WrapEvaluator, wrapLoad: cfg.WrapLoad, tables: cfg.Tables,
	}, nil
}

// Run chạy vòng lập lịch tới khi ctx huỷ. Sẵn sàng ngay: jobs không có cổng nào phải chờ, và
// PostgreSQL chết chỉ hiện ở phần phụ thuộc của /readyz (ADR-0029). Trả lỗi khi database không phải
// của bản cài này hay chưa migrate.
func (s *Service) Run(ctx context.Context, p *health.Probe) error {
	p.SetReady(true)
	store := NewPostgresState(s.pool, s.install.ID, s.tell)
	evaluator := NewEvaluator(s.events, WithGatheredUpTo(GatheredUpTo(s.pool)))
	if s.wrap != nil {
		evaluator = s.wrap(evaluator)
	}
	load := NewLoader(s.pool).WithTables(s.tables).Load
	if s.wrapLoad != nil {
		load = s.wrapLoad(load)
	}
	return NewScheduler(SchedulerConfig{
		Load: load, Store: store, Evaluator: evaluator, Owner: lease.Owner(s.instance), Reclaim: s.instance != "",
		Log: s.log, Metrics: s.metrics, Signals: s.signals,
		Verify: func(ctx context.Context) error {
			if err := install.Check(ctx, s.pool, s.install); err != nil {
				return err
			}
			if _, err := store.Marks(ctx, nil); err != nil {
				return fmt.Errorf("check rule schema: %w", err)
			}
			if _, err := List(ctx, s.pool); err != nil {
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
