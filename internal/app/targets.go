package app

import (
	"context"

	"github.com/duongbui234/mini-siem/internal/alertcase"
	"github.com/duongbui234/mini-siem/internal/ingest"
	"github.com/duongbui234/mini-siem/internal/normalize"
	"github.com/duongbui234/mini-siem/internal/platform/health"
	"github.com/duongbui234/mini-siem/internal/platform/kafkax"
	"github.com/duongbui234/mini-siem/internal/sink"
	"github.com/duongbui234/mini-siem/internal/storage/chquery"
)

func newIngestGateway(ctx context.Context, d Deps) (Service, error) {
	return ingest.New(ctx, d.Config, d.Logger, d.Metrics)
}

// defaultTargets là bảng target của Phase 1. Bảng khai báo tường minh thay vì init() tự đăng ký
// (quy-tac-code mục 6): nhìn một chỗ thấy đủ target, và F-10 so được với workspace.dsl.
// Ticket 04–09 thay New của từng dòng bằng hàm tạo trong internal/<container>.
func defaultTargets() []Target {
	return []Target{
		{Name: "ingest-gateway", New: newIngestGateway},
		{Name: "normalizer", New: newNormalizer},
		{Name: "event-sink", New: newEventSink},
		{Name: "detection-scheduler", New: newIdle}, // ticket 08
		{Name: "alert-case", New: newAlertCase},
	}
}

// idle là thân tạm của target chưa viết: sẵn sàng ngay rồi chờ tắt.
type idle struct{}

func newIdle(context.Context, Deps) (Service, error) { return idle{}, nil }

func (idle) Run(ctx context.Context, p *health.Probe) error {
	p.SetReady(true)
	<-ctx.Done()
	return nil
}

func (idle) Close(context.Context) error { return nil }

// newNormalizer tạo target normalizer (LLD 06-5 mục 2) từ cấu hình chung.
func newNormalizer(_ context.Context, d Deps) (Service, error) {
	return normalize.New(normalize.Config{
		Kafka:        kafkax.Config{Brokers: d.Config.Kafka.Brokers, ClientID: "normalizer"},
		RegistryFile: d.Config.Normalizer.RegistryFile,
	}, d.Logger, d.Metrics)
}

// newAlertCase tạo target alert-case (LLD 06-7 mục 3) từ cấu hình chung.
func newAlertCase(ctx context.Context, d Deps) (Service, error) {
	c := d.Config.Alertcase
	dsn := c.PostgresDSN
	if dsn == "" {
		dsn = d.Config.Postgres.DSN
	}
	return alertcase.New(ctx, alertcase.Config{
		Kafka:       kafkax.Config{Brokers: d.Config.Kafka.Brokers, ClientID: "alert-case"},
		PostgresDSN: dsn,
		ListenAddr:  c.ListenAddr,
		APIToken:    c.APIToken,
		APITenant:   c.APITenant,
	}, d.Logger, d.Metrics)
}

// newEventSink tạo target event-sink (LLD 06-5 mục 3) từ cấu hình chung.
func newEventSink(_ context.Context, d Deps) (Service, error) {
	return sink.New(sink.Config{
		Kafka: kafkax.Config{Brokers: d.Config.Kafka.Brokers, ClientID: "event-sink"},
		ClickHouse: chquery.Config{
			Addr: d.Config.ClickHouse.Addr, Database: d.Config.ClickHouse.Database,
			Username: d.Config.Sink.ClickHouseUser, Password: d.Config.Sink.ClickHousePassword,
		},
		InstanceID: d.InstanceID,
	}, d.Logger, d.Metrics)
}
