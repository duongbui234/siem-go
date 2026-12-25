package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sync/errgroup"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/retention"
	"github.com/duongbui234/siem-go/internal/source"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// Target jobs gồm hai phần chạy cạnh nhau: bộ chạy luật (detect) và vòng việc nền (lease.Runner). app là
// nơi duy nhất biết cả hai cùng những kho mà việc nền cần, nên chúng được ghép ở đây.

// jobsService là target jobs đã ghép.
type jobsService struct {
	rules  *detect.Service
	runner *lease.Runner
	probe  atomic.Pointer[health.Probe] // đặt ở đầu Run; clickhouse đọc từ goroutine bất kỳ
	pool   *pgxpool.Pool                // của vòng việc nền; bộ chạy luật có pool riêng
	events io.Closer
}

// newJobs tạo target jobs: đọc bộ luật rồi dựng bộ chạy luật và vòng việc nền. Bộ luật sai là lỗi cấu
// hình (mã thoát 2), và với -target=all thì cả tiến trình không khởi động: chạy mà thiếu một luật là một
// điểm mù không ai thấy.
func newJobs(ctx context.Context, d Deps) (Service, error) {
	rules, err := detect.LoadDir(d.Config.Jobs.RulesDir)
	if err != nil {
		return nil, &UsageError{Err: err}
	}
	// Không ping: ClickHouse chết lúc khởi động thì luật đứng mốc và thử lại, tiến trình vẫn chạy.
	client, err := chquery.OpenLazy(chquery.Config{
		Addr: d.Config.ClickHouse.Addr, Database: d.Config.ClickHouse.Database,
		Username: d.Config.Jobs.ClickHouseUser, Password: d.Config.Jobs.ClickHousePassword, Dial: d.ClickHouseDial,
	})
	if err != nil {
		return nil, fmt.Errorf("jobs event store: %w", err)
	}
	s := &jobsService{events: client}
	events := storage.NewEvents(client.Reporting(s.clickhouse))
	identity := install.Identity{ID: d.Config.Install.UUID(), Profile: d.Config.Install.Profile}
	s.rules, err = detect.New(ctx, detect.Config{
		Install:      identity,
		PostgresDSN:  d.Config.Postgres.DSN,
		PostgresDial: d.PostgresDial,
		Rules:        rules,
		Events:       events,
		Instance:     d.Config.Instance,

		WrapEvaluator: d.WrapEvaluator,
	}, d.Logger, d.Metrics)
	if err != nil {
		return nil, errors.Join(err, client.Close())
	}
	// Pool riêng, để một lượt ghi hàng nghìn cảnh báo không làm việc nền hụt nhịp gia hạn.
	if s.pool, err = pgdb.NewPool(ctx, d.Config.Postgres.DSN, pgdb.Dialer(d.PostgresDial)); err != nil {
		return nil, errors.Join(err, s.rules.Close(ctx), client.Close())
	}
	s.runner, err = lease.NewRunner(lease.RunnerConfig{
		DB: s.pool, Owner: lease.Owner(d.Config.Instance), Reclaim: d.Config.Instance != "", Log: d.Logger,
		Jobs:   []lease.Job{retentionCheck(source.NewStore(s.pool, nil), events, d.Logger)},
		Verify: func(ctx context.Context) error { return install.Check(ctx, s.pool, identity) },
	}, d.Metrics)
	if err != nil {
		return nil, errors.Join(err, s.Close(ctx))
	}
	return s, nil
}

// clickhouse đưa kết quả mỗi lần đọc kho, từ luật lẫn từ việc nền, vào phần phụ thuộc của /readyz (TD-32).
func (s *jobsService) clickhouse(up bool) {
	if p := s.probe.Load(); p != nil {
		p.SetDependency(health.ClickHouse, up)
	}
}

// Run chạy hai phần tới khi ctx huỷ; một phần hỏng thì phần kia cũng dừng. Bộ chạy luật báo sẵn sàng cho
// cả target.
func (s *jobsService) Run(ctx context.Context, p *health.Probe) error {
	s.probe.Store(p)
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error { return s.rules.Run(ctx, p) })
	g.Go(func() error {
		if err := s.runner.Run(ctx); err != nil {
			return fmt.Errorf("background jobs: %w", err)
		}
		return nil
	})
	return g.Wait()
}

// Close đóng hai pool PostgreSQL và kết nối kho. Run đã trả về nên không còn việc nào dở.
func (s *jobsService) Close(ctx context.Context) error {
	s.pool.Close()
	return errors.Join(s.rules.Close(ctx), s.events.Close())
}

// Chu kỳ của việc canh hạn giữ log (LLD 05 mục 3.13). Kho chết thì hỏi lại sau 5 phút chứ không đợi tới
// ngày mai.
const (
	retentionEvery = 24 * time.Hour
	retentionRetry = 5 * time.Minute
)

// retentionCheck là việc nền so hạn giữ đã khai với hạn mà kho đang thật sự áp dụng, mỗi ngày một lần (ca
// nano số 6). Lệch là sự cố gấp: log đang bị xoá sớm, hay không bao giờ bị xoá, mà không gì khác báo ra.
func retentionCheck(classes *source.Store, events *storage.Events, log *slog.Logger) lease.Job {
	return lease.Job{
		Name: retention.CheckJob, Period: retentionEvery, Retry: retentionRetry,
		Run: func(ctx context.Context, _ *lease.Held) (lease.Outcome, error) {
			declared, err := classes.Retention(ctx)
			if err != nil {
				return lease.Outcome{}, err
			}
			kept, err := events.Kept(ctx)
			if err != nil {
				return lease.Outcome{}, err
			}
			var out lease.Outcome
			for _, d := range retention.Check(declared, kept) {
				log.ErrorContext(ctx, "stored logs do not follow the declared retention", logging.KeyReason, d.Key)
				out.Problems = append(out.Problems, lease.Problem{Key: d.Key, Urgent: true, Text: d.Text})
			}
			return out, nil
		},
	}
}
