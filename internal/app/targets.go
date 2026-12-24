package app

import (
	"context"

	"github.com/duongbui234/siem-go/internal/alertcase"
	"github.com/duongbui234/siem-go/internal/ingest"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/sink"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// newIngest tạo target ingest: cửa nhận syslog TLS, ghi vào topic ingest.raw của bản cài.
func newIngest(ctx context.Context, d Deps) (Service, error) {
	dir := &sourceDirectory{sources: d.sources.holder, blocked: d.sources.blocked}
	return ingest.New(ctx, d.Config.Ingest, d.Config.Install.UUID(), d.Kafka("ingest"), d.Topics.IngestRaw, dir, d.Logger, d.Metrics)
}

// defaultTargets là bảng target mặc định. Bảng khai báo tường minh thay vì init() tự đăng ký
// (quy-tac-code mục 6): nhìn một chỗ thấy đủ target, và F-10 so được với docs/kien-truc.md.
// jobs còn là thân rỗng.
func defaultTargets() []Target {
	return []Target{
		{Name: "ingest", New: newIngest, Sources: true, Topics: func(n kafkax.Names) []string {
			return []string{n.IngestRaw}
		}},
		{Name: "normalizer", New: newNormalizer, Sources: true, Topics: func(n kafkax.Names) []string {
			return []string{n.IngestRaw, n.EventsNorm, n.IngestRawDLQ}
		}},
		{Name: "event-sink", New: newEventSink, Topics: func(n kafkax.Names) []string {
			return []string{n.EventsNorm, n.EventsNormDLQ}
		}},
		{Name: "jobs", New: newIdle},
		{Name: "alert-case", New: newAlertCase, Topics: func(n kafkax.Names) []string {
			return []string{n.Alert}
		}},
	}
}

// idle là thân tạm của target chưa viết: sẵn sàng ngay rồi chờ tắt.
type idle struct{}

// newIdle tạo thân rỗng; không mở kết nối nào và không bao giờ lỗi.
func newIdle(context.Context, Deps) (Service, error) { return idle{}, nil }

// Run báo sẵn sàng ngay rồi chặn tới khi ctx huỷ, để -target=all vẫn đủ probe cho /readyz.
func (idle) Run(ctx context.Context, p *health.Probe) error {
	p.SetReady(true)
	<-ctx.Done()
	return nil
}

// Close không có gì để đóng.
func (idle) Close(context.Context) error { return nil }

// newNormalizer tạo target normalizer từ cấu hình chung và bản chụp nguồn của tiến trình.
func newNormalizer(_ context.Context, d Deps) (Service, error) {
	return normalize.New(normalize.Config{
		Kafka:       d.Kafka("normalizer"),
		Gate:        d.Gate("normalizer"),
		Table:       &sourceTable{holder: d.sources.holder},
		Group:       d.Group(normalize.Group),
		InputTopic:  d.Topics.IngestRaw,
		OutputTopic: d.Topics.EventsNorm,
		DLQTopic:    d.Topics.IngestRawDLQ,
	}, d.Logger, d.Metrics)
}

// newAlertCase tạo target alert-case từ cấu hình chung.
func newAlertCase(ctx context.Context, d Deps) (Service, error) {
	c := d.Config.Alertcase
	dsn := c.PostgresDSN
	if dsn == "" {
		dsn = d.Config.Postgres.DSN
	}
	return alertcase.New(ctx, alertcase.Config{
		Kafka:       d.Kafka("alert-case"),
		Install:     install.Identity{ID: d.Config.Install.UUID(), Profile: d.Config.Install.Profile},
		Gate:        d.Gate("alert-case"),
		Topic:       d.Topics.Alert,
		Group:       d.Group(alertcase.Group),
		PostgresDSN: dsn,
		ListenAddr:  c.ListenAddr,
		APIToken:    c.APIToken,
	}, d.Logger, d.Metrics)
}

// newEventSink tạo target event-sink từ cấu hình chung.
func newEventSink(_ context.Context, d Deps) (Service, error) {
	return sink.New(sink.Config{
		Kafka:    d.Kafka("event-sink"),
		Gate:     d.Gate("event-sink"),
		Group:    d.Group(sink.Group),
		Topic:    d.Topics.EventsNorm,
		DLQTopic: d.Topics.EventsNormDLQ,
		ClickHouse: chquery.Config{
			Addr: d.Config.ClickHouse.Addr, Database: d.Config.ClickHouse.Database,
			Username: d.Config.Sink.ClickHouseUser, Password: d.Config.Sink.ClickHousePassword,
		},
	}, d.Logger, d.Metrics)
}
