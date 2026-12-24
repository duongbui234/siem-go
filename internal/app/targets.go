package app

import (
	"context"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/ingest"
	"github.com/duongbui234/siem-go/internal/normalize"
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
		{Name: "jobs", New: newJobs},
		{Name: "api", New: newAPI},
	}
}

// newJobs tạo target jobs: đọc bộ luật rồi dựng vòng chạy luật. Bộ luật sai là lỗi cấu hình (mã
// thoát 2), và với -target=all thì cả tiến trình không khởi động: chạy mà thiếu một luật là một điểm
// mù không ai thấy.
func newJobs(ctx context.Context, d Deps) (Service, error) {
	rules, err := detect.LoadDir(d.Config.Jobs.RulesDir)
	if err != nil {
		return nil, &UsageError{Err: err}
	}
	return detect.New(ctx, detect.Config{
		Install:     install.Identity{ID: d.Config.Install.UUID(), Profile: d.Config.Install.Profile},
		PostgresDSN: d.Config.Postgres.DSN,
		Rules:       rules,
	}, d.Logger, d.Metrics)
}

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

// newAPI tạo target api từ cấu hình chung. api không dùng Kafka, chỉ PostgreSQL.
func newAPI(ctx context.Context, d Deps) (Service, error) {
	c := d.Config.API
	dsn := c.PostgresDSN
	if dsn == "" {
		dsn = d.Config.Postgres.DSN
	}
	return api.New(ctx, api.Config{
		Install:     install.Identity{ID: d.Config.Install.UUID(), Profile: d.Config.Install.Profile},
		PostgresDSN: dsn,
		ListenAddr:  c.ListenAddr,
		Token:       c.Token,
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
