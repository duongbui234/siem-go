// Package alertcase là target alert-case (ADR-0005): đọc topic alert, lưu cảnh báo vào
// PostgreSQL đúng một lần cho mỗi lần phát, và phục vụ GET /v1/alerts. Vụ việc và thông báo
// không thuộc gói này.
package alertcase

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/alertcase/api"
	"github.com/duongbui234/siem-go/internal/alertcase/consume"
	"github.com/duongbui234/siem-go/internal/alertcase/store"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Group là tên gốc của nhóm đọc; app ghép tiền tố của bản cài vào trước.
const Group = "alert-case"

const (
	// httpDrain là hạn chờ yêu cầu REST dở khi tắt; mỗi yêu cầu tối đa 5 s ở PostgreSQL.
	httpDrain = 10 * time.Second
	// Các hạn dưới đây để một client chậm hay ác ý không giữ kết nối và bộ nhớ mãi (T-22).
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 10 * time.Second
	writeTimeout      = 30 * time.Second
	idleTimeout       = 60 * time.Second
	maxHeaderBytes    = 16 << 10

	// Nhịp và hạn của việc chờ PostgreSQL lúc khởi động, như của event-sink chờ kho (LLD 02 mục 5).
	verifyMinBackoff = time.Second
	verifyMaxBackoff = 30 * time.Second
	verifyTimeout    = 10 * time.Second
)

// Config là cấu hình của target alert-case.
type Config struct {
	Kafka kafkax.Config
	// Install là mã và kiểu cài trong cấu hình; New so nó với bảng siem.install. Bắt buộc.
	Install install.Identity
	// Gate kiểm mã bản cài của từng cảnh báo đọc được. Bắt buộc.
	Gate *install.Gate
	// PostgresDSN là DSN của role siem_app. Bắt buộc.
	PostgresDSN logging.Secret
	// ListenAddr là host:port của REST.
	ListenAddr string
	// APIToken là token tĩnh của REST (TD-04). Bắt buộc.
	APIToken logging.Secret
	// Topic, Group là tên thật, đã ghép tiền tố. Bắt buộc, không có mặc định.
	Topic, Group string
}

// validate kiểm cấu hình trong New, trước khi mở cổng hay kết nối nào. Gom mọi trường thiếu vào một
// lỗi để người vận hành sửa một lượt. Chỉ kiểm có hay không, không thử kết nối.
func (c Config) validate() error {
	var errs []error
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"kafka.brokers", len(c.Kafka.Brokers) > 0},
		{"install.id", c.Install.ID != uuid.Nil},
		{"install.profile", c.Install.Profile.Valid()},
		{"install gate", c.Gate != nil},
		{"alertcase.postgres_dsn (or postgres.dsn)", c.PostgresDSN != ""},
		{"alertcase.api_token", c.APIToken != ""},
		{"alert topic name", c.Topic != ""},
		{"alert-case group name", c.Group != ""},
	} {
		if !f.set {
			errs = append(errs, fmt.Errorf("%s is required for alert-case", f.name))
		}
	}
	return errors.Join(errs...)
}

// Service là target alert-case.
type Service struct {
	log     *slog.Logger
	addr    string
	handler *api.Handler
	loop    *consume.Loop
	kafka   *kafkax.Consumer
	pool    *pgxpool.Pool
	stopLag func()
	install install.Identity
	// verified bật khi verify đã thấy đúng bản cài và đủ bảng; REST trả 503 tới lúc đó.
	verified atomic.Bool
	bound    atomic.Pointer[net.Addr] // địa chỉ đang nghe, đặt trong Run
}

// verify hỏi PostgreSQL tới khi nó trả lời rồi kiểm nó trước khi phục vụ hay ghi gì: đúng bản cài
// (LLD 02 mục 3.3), đọc được bảng cảnh báo. PostgreSQL chưa trả lời thì chờ 1, 2, 4… tối đa 30
// giây một lần, như event-sink chờ kho. Trả nil khi đạt hoặc ctx bị huỷ (người gọi xét ctx); lỗi
// khi chờ không làm nó khá hơn: nhầm database, chưa chạy migrate, sai quyền.
func (s *Service) verify(ctx context.Context, p *health.Probe) error {
	for backoff := verifyMinBackoff; ; backoff = min(backoff*2, verifyMaxBackoff) {
		qctx, cancel := context.WithTimeout(ctx, verifyTimeout)
		err := checkInstall(qctx, s.pool, s.install)
		if err == nil {
			if err = s.handler.Check(qctx); err != nil {
				err = fmt.Errorf("check alertcase schema: %w", err)
			}
		}
		cancel()
		switch {
		case ctx.Err() != nil:
			return nil
		case err == nil:
			s.verified.Store(true)
			p.SetDependency(health.Postgres, true)
			return nil
		case errclass.Of(err) != errclass.Transient:
			return err
		}
		p.SetDependency(health.Postgres, false)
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

// New tạo pool PostgreSQL mà chưa kết nối, đăng ký metric và tạo client Kafka. Chưa mở cổng, chưa
// hỏi PostgreSQL và chưa đọc Kafka: việc đó ở Run, để PostgreSQL đang chết không làm cả tiến trình
// không khởi động được (LLD 02 mục 3.11).
func New(ctx context.Context, cfg Config, log *slog.Logger, reg prometheus.Registerer) (_ *Service, err error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if cfg.Kafka.ClientID == "" {
		cfg.Kafka.ClientID = "alert-case"
	}

	pool, err := pgdb.NewPool(ctx, cfg.PostgresDSN)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			pool.Close()
		}
	}()
	st := store.New(pool)
	s := &Service{log: log, addr: cfg.ListenAddr, pool: pool, install: cfg.Install}

	seconds := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "siem_alert_api_request_seconds",
		Help:    "Duration of REST requests by status code; 499 means the client left before the response.",
		Buckets: prometheus.DefBuckets,
	}, []string{"code"})
	if err := reg.Register(seconds); err != nil {
		return nil, fmt.Errorf("register alert api metric: %w", err)
	}
	h, err := api.New(api.Config{Token: cfg.APIToken, Alerts: st, Log: log, Seconds: seconds, Ready: s.verified.Load})
	if err != nil {
		return nil, err
	}

	m, err := consume.NewMetrics(reg)
	if err != nil {
		return nil, err
	}
	stopLag, err := kafkax.RegisterLag(reg, cfg.Kafka, cfg.Group)
	if err != nil {
		return nil, err
	}
	cons, err := kafkax.NewConsumer(cfg.Kafka, cfg.Group, cfg.Topic)
	if err != nil {
		stopLag()
		return nil, err
	}
	s.handler, s.loop = h, consume.NewLoop(cons, st, cfg.Gate, m, log)
	s.kafka, s.stopLag = cons, stopLag
	return s, nil
}

// checkInstall từ chối khởi động khi database chưa được cài hay thuộc bản cài khác: ghi cảnh báo
// vào database của bản cài khác trộn hai bộ dữ liệu không tách lại được.
func checkInstall(ctx context.Context, q install.Querier, want install.Identity) error {
	stored, found, err := install.Load(ctx, q)
	if err != nil {
		return err
	}
	if !found {
		return errors.New("this database has no install id: run siemctl migrate up")
	}
	if err := want.Verify(stored); err != nil {
		return fmt.Errorf("install identity does not match the database: %w", err)
	}
	return nil
}

// Addr trả địa chỉ REST đang nghe; nil trước khi Run báo sẵn sàng.
func (s *Service) Addr() net.Addr {
	if a := s.bound.Load(); a != nil {
		return *a
	}
	return nil
}

// Run mở cổng REST, chờ và kiểm PostgreSQL (verify), rồi phục vụ REST và đọc topic alert tới khi
// ctx bị huỷ. Cổng mở trước khi kiểm: target đã khởi động, REST trả 503 có lời giải thích thay vì
// từ chối kết nối. Một trong hai phần hỏng thì phần kia cũng dừng và Run trả lỗi: target chạy nửa
// vời khó thấy hơn target chết.
func (s *Service) Run(ctx context.Context, p *health.Probe) error {
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp", s.addr)
	if err != nil {
		return fmt.Errorf("listen alert api %s: %w", s.addr, err)
	}
	addr := l.Addr()
	s.bound.Store(&addr)
	srv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	served := make(chan error, 1)
	go func() {
		err := srv.Serve(l)
		cancel() // cổng chết thì dừng cả consumer
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		served <- err
	}()
	// REST đóng song song với consumer chứ không nối tiếp, để tổng thời gian tắt nằm trong
	// shutdown_timeout mặc định 30 s.
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		<-runCtx.Done()
		stopCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), httpDrain)
		defer stop()
		if err := srv.Shutdown(stopCtx); err != nil {
			_ = srv.Close() // quá hạn: cắt nốt kết nối còn treo để handler thoát
			s.log.WarnContext(ctx, "alert api drain timed out", logging.KeyError, err)
		}
	}()
	s.log.InfoContext(ctx, "alert api listening", logging.KeyAddr, addr.String())
	p.SetReady(true)

	loopErr := s.verify(runCtx, p)
	if loopErr == nil && runCtx.Err() == nil {
		loopErr = s.loop.Run(runCtx, p) // về khi ctx huỷ, cổng chết hoặc gặp lỗi nhóm Bug
	}
	cancel()
	<-drained
	if err := <-served; err != nil {
		return errors.Join(fmt.Errorf("serve alert api: %w", err), loopErr)
	}
	return loopErr
}

// Close rời consumer group trong hạn của ctx rồi đóng kết nối Kafka và PostgreSQL. Run đã trả về
// nên không còn giao dịch nào dở.
func (s *Service) Close(ctx context.Context) error {
	s.kafka.Close(ctx)
	s.stopLag()
	s.pool.Close()
	return nil
}
