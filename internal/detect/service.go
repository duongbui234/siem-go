package detect

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Config là cấu hình của target jobs. Mọi trường bắt buộc.
type Config struct {
	Install     install.Identity // so với bảng siem.install trước khi ghi gì
	PostgresDSN logging.Secret   // DSN của role siem_app
	Rules       []Rule           // từ LoadDir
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
	log     *slog.Logger
	pool    *pgxpool.Pool
	install install.Identity
	rules   []Rule
	markAge *prometheus.GaugeVec
}

// New tạo pool PostgreSQL mà chưa kết nối và đăng ký metric. PostgreSQL được hỏi trong Run, để nó
// đang chết không làm cả tiến trình không khởi động được.
func New(ctx context.Context, cfg Config, log *slog.Logger, reg prometheus.Registerer) (*Service, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	markAge := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "siem_detect_mark_age_seconds",
		Help: "Age of each rule's mark: how far behind ingest time the rule has been evaluated.",
	}, []string{"rule"})
	if err := reg.Register(markAge); err != nil {
		return nil, fmt.Errorf("register jobs metric: %w", err)
	}
	pool, err := pgdb.NewPool(ctx, cfg.PostgresDSN)
	if err != nil {
		return nil, err
	}
	return &Service{log: log, pool: pool, install: cfg.Install, rules: cfg.Rules, markAge: markAge}, nil
}

// Run chạy vòng lập lịch tới khi ctx huỷ. Sẵn sàng ngay: jobs không có cổng nào phải chờ, và
// PostgreSQL chết chỉ hiện ở phần phụ thuộc của /readyz (ADR-0029). Trả lỗi khi database không phải
// của bản cài này hay chưa migrate.
func (s *Service) Run(ctx context.Context, p *health.Probe) error {
	p.SetReady(true)
	store := NewPostgresState(s.pool)
	return NewScheduler(SchedulerConfig{
		Rules: s.rules, Store: store, Evaluator: markOnly{}, Owner: ownerName(), Log: s.log, MarkAge: s.markAge,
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

// markOnly là lần tính khi chưa có bộ tính cửa sổ: không hỏi kho sự kiện, chỉ dời mốc tới giờ đánh
// dấu. Không cảnh báo nào được tạo.
type markOnly struct{}

// Evaluate trả mốc mới bằng giờ đánh dấu.
func (markOnly) Evaluate(_ context.Context, _ Rule, _, now time.Time) (Result, error) {
	return Result{CoveredUntil: now}, nil
}
