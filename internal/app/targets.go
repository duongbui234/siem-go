package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/dashboard"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/ingest"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/live"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
	"github.com/duongbui234/siem-go/internal/platform/tlsconf"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/reconcile"
	"github.com/duongbui234/siem-go/internal/rulesample"
	"github.com/duongbui234/siem-go/internal/sink"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/web"
)

// ingestQueue nói ingest canh hàng đợi nào: phần của ingest.raw mà normalizer chưa đọc. Chỉ ingest canh chỗ
// trống của ổ đĩa: đó là cửa duy nhất log mới đi vào.
func ingestQueue(d Deps) kafkax.FillConfig {
	return kafkax.FillConfig{
		Kafka: d.Kafka("ingest"), Topic: d.Topics.IngestRaw, Readers: []string{d.Group(normalize.Group)}, Disk: true, Dir: d.Config.StateDir,
		Writers: d.writers(live.Ingest),
	}
}

// normalizerQueue nói normalizer canh hàng đợi nào: phần của events.norm mà event-sink chưa ghi vào kho. Nó
// không dừng vì ổ đĩa: phần đã nhận mà không vào kho thì Kafka không bao giờ được dọn (LLD 05 mục 3.6).
//
// Topic này có hai loại bên ghi: normalizer, và jobs với tín hiệu của luật. Vì vậy số bên ghi không bao giờ dưới 2.
func normalizerQueue(d Deps) kafkax.FillConfig {
	return kafkax.FillConfig{
		Kafka: d.Kafka("normalizer"), Topic: d.Topics.EventsNorm, Readers: []string{d.Group(sink.Group)}, Dir: d.Config.StateDir,
		Writers: d.writers(live.Normalizer, live.Jobs),
	}
}

// newIngest tạo target ingest: hai cửa nhận, ghi vào topic ingest.raw của bản cài.
func newIngest(ctx context.Context, d Deps) (Service, error) {
	dir := &sourceDirectory{sources: d.sources.holder, blocked: d.sources.blocked}
	fill, err := kafkax.NewFill(ingestQueue(d), d.Logger, d.Metrics)
	if err != nil {
		return nil, fmt.Errorf("ingest: %w", err)
	}
	policy := ingest.Policy{Live: d.writers(live.Ingest), ByteLimit: dir.ByteLimit, Recycle: dir.Recycle}
	gateway, err := ingest.New(ctx, d.Config.Ingest, d.Config.Install.UUID(), d.Kafka("ingest"), d.Topics.IngestRaw, fill, dir, policy, d.Logger, d.Metrics)
	if err != nil {
		return nil, err
	}
	// Một kết nối là đủ: chỉ vòng ghi số lô dùng. pgx nối lúc cần, nên PostgreSQL chết không chặn cổng nhận khởi động.
	db, err := pgdb.NewPool(ctx, d.Config.Postgres.DSN, pgdb.MaxConns(1), pgdb.Dialer(d.PostgresDial))
	if err != nil {
		return nil, errors.Join(fmt.Errorf("ingest: %w", err), gateway.Close(ctx))
	}
	return countedIngest{Gateway: gateway, db: db, instance: lease.Owner(d.Config.Instance), log: d.Logger}, nil
}

// defaultTargets là bảng target mặc định. Bảng khai báo tường minh thay vì init() tự đăng ký
// (quy-tac-code mục 6): nhìn một chỗ thấy đủ target, và F-10 so được với docs/kien-truc.md.
func defaultTargets() []Target {
	return []Target{
		{Name: "ingest", Counted: live.Ingest, Drains: true, New: newIngest, Sources: true, Topics: func(n kafkax.Names) []string {
			return []string{n.IngestRaw}
		}},
		{Name: "normalizer", Counted: live.Normalizer, New: newNormalizer, Sources: true, Parsers: true, Topics: func(n kafkax.Names) []string {
			return []string{n.IngestRaw, n.EventsNorm, n.IngestRawDLQ}
		}},
		{Name: "event-sink", New: newEventSink, Topics: func(n kafkax.Names) []string {
			return []string{n.EventsNorm, n.EventsNormDLQ}
		}},
		// matcher đọc events.norm bằng nhóm riêng và ghi tín hiệu vào alert (LLD 12). Nó không nằm trong Readers của
		// normalizerQueue: matcher chậm không được làm normalizer dừng ghi cho kho.
		{Name: "matcher", New: newMatcher, Rules: true, Topics: func(n kafkax.Names) []string {
			return []string{n.EventsNorm, n.Alert}
		}},
		// jobs đọc tín hiệu của matcher ở alert, đối soát events.norm, và đọc bù thì dòng kho từ chối đi vào topic lỗi.
		// Đối soát một topic sai cấu hình là canh một thứ đang mất.
		{Name: "jobs", Counted: live.Jobs, New: newJobs, Topics: func(n kafkax.Names) []string {
			return []string{n.EventsNorm, n.EventsNormDLQ, n.Alert}
		}, StoreAccount: func(c config.Config) (string, logging.Secret) {
			return c.Jobs.ClickHouseUser, c.Jobs.ClickHousePassword
		}},
		{Name: "api", Drains: true, New: newAPI, StoreAccount: func(c config.Config) (string, logging.Secret) {
			return c.API.ClickHouseUser, c.API.ClickHousePassword
		}},
	}
}

// newNormalizer tạo target normalizer từ cấu hình chung và bản chụp nguồn của tiến trình.
func newNormalizer(ctx context.Context, d Deps) (Service, error) {
	if d.userParsers == nil {
		return nil, errNoParserSnapshot
	}
	var opts []normalize.Option
	for _, p := range d.Parsers {
		opts = append(opts, normalize.WithParser(p))
	}
	// Tệp GeoIP thiếu hay hỏng chỉ được ghi log: chuẩn hoá vẫn chạy, sự kiện thiếu vị trí (INV-15).
	geo, err := newGeoIP(d)
	if err != nil {
		return nil, fmt.Errorf("normalizer: %w", err)
	}
	opts = append(opts, normalize.WithGeoIP(geo.store))
	fill, err := kafkax.NewFill(normalizerQueue(d), d.Logger, d.Metrics)
	if err != nil {
		return nil, fmt.Errorf("normalizer: %w", err)
	}
	service, err := normalize.New(normalize.Config{
		Fill:        fill,
		Kafka:       d.Kafka("normalizer"),
		Gate:        d.Gate("normalizer"),
		Table:       &sourceTable{holder: d.sources.holder},
		Parsers:     parserTable{holder: d.userParsers.holder},
		Group:       d.Group(normalize.Group),
		InputTopic:  d.Topics.IngestRaw,
		OutputTopic: d.Topics.EventsNorm,
		DLQTopic:    d.Topics.IngestRawDLQ,
	}, d.Logger, d.Metrics, opts...)
	if err != nil {
		return nil, err
	}
	// Một kết nối là đủ: chỉ vòng ghi số dòng bỏ dùng. pgx nối lúc cần, nên PostgreSQL chết không chặn khởi động.
	db, err := pgdb.NewPool(ctx, d.Config.Postgres.DSN, pgdb.MaxConns(1), pgdb.Dialer(d.PostgresDial))
	if err != nil {
		return nil, errors.Join(fmt.Errorf("normalizer: %w", err), service.Close(ctx))
	}
	return countedNormalizer{Service: service, db: db, geo: geo, instance: lease.Owner(d.Config.Instance), log: d.Logger}, nil
}

// chainEvery là quãng trang kiểm toán giữ kết quả kiểm chuỗi trước khi đọc lại cả bảng (LLD 09 mục 3.10).
const chainEvery = time.Minute

// backtester là bộ thử luật của api: đọc sự kiện từ events, ngoại lệ từ db, bảng tra qua tables.
func backtester(events detect.EventStore, db detect.DB, tables func(context.Context, []string) (query.Tables, error)) detect.Backtester {
	b := detect.NewBacktester(events, db)
	b.Tables = tables
	return b
}

// newAPI tạo target api từ cấu hình chung. api không dùng Kafka: nó dùng PostgreSQL, khoá bản cài, và đọc ClickHouse
// cho câu tìm.
func newAPI(ctx context.Context, d Deps) (Service, error) {
	c := d.Config.API
	var events func(func(bool), *pgxpool.Pool) (api.EventStore, error)
	if c.ClickHousePassword != "" {
		events = func(report func(bool), db *pgxpool.Pool) (api.EventStore, error) {
			tables, err := lookupTables(db)
			if err != nil {
				return api.EventStore{}, err
			}
			// Không ping: ClickHouse chết thì câu tìm failed kèm lý do, phần còn lại của api vẫn chạy.
			client, err := chquery.OpenLazy(chquery.Config{
				Addr: d.Config.ClickHouse.Addr, Database: d.Config.ClickHouse.Database,
				Username: c.ClickHouseUser, Password: c.ClickHousePassword, Dial: d.ClickHouseDial,
			})
			if err != nil {
				return api.EventStore{}, err
			}
			kept := storage.NewEvents(client.Reporting(report))
			// Câu gom đếm thẳng các giờ mà duplicate-scan của jobs thấy không trùng. Kiểu cụm có nhiều bản sao ClickHouse, ảnh
			// của bản này không nói gì về bản kia, nên ở đó luôn bỏ trùng cả khoảng.
			var marks storage.Marks
			if d.Config.Install.Profile != install.Cluster {
				marks = reconcile.Marks{DB: db, Log: d.Logger}
			}
			return api.EventStore{
				Store: query.Store{Scanner: kept, Aggregator: kept.ForSearch(marks)}, Lookup: kept, Seen: kept,
				Progress: chquery.WithProgress, Close: client.Close,
				// Trang nguồn đếm sự kiện hỏng bằng tài khoản của câu tìm, rồi api lọc theo phạm vi người xem.
				SourceErrors: func(ctx context.Context, within time.Duration) (map[string]api.SourceErrorCount, error) {
					counted, err := kept.SourceErrors(ctx, within)
					out := make(map[string]api.SourceErrorCount, len(counted))
					for id, c := range counted {
						out[id] = api.SourceErrorCount(c)
					}
					return out, err
				},
				// Thử luật đọc như jobs đọc (cùng bằng chứng của nhóm), bằng tài khoản của câu tìm.
				Backtest: backtester(kept, db, tables).Run,
				Tables:   tables,
			}, nil
		}
	}
	instance := lease.Owner(d.Config.Instance)
	return api.New(ctx, api.Config{
		Events:   events,
		Install:  install.Identity{ID: d.Config.Install.UUID(), Profile: d.Config.Install.Profile},
		LogBytes: d.Config.Install.DesignLogBytes,
		// Không rơi về postgres.dsn: đó là tài khoản siem_app, ghi được dữ liệu của mọi target (ADR-0046).
		PostgresDSN:    c.PostgresDSN,
		PostgresDial:   d.PostgresDial,
		ListenAddr:     c.ListenAddr,
		TLSCert:        c.TLSCert,
		TLSKey:         c.TLSKey,
		TrustedProxies: c.TrustedProxies,
		InstallKey:     d.Config.Install.Key,
		LegacyToken:    c.Token != "",
		Sources:        func(db *pgxpool.Pool) api.SourceStore { return sourceAdmin{db} },
		Parsers:        func(db *pgxpool.Pool) api.ParserStore { return parserAdmin{db} },
		Health: func(db *pgxpool.Pool) api.HealthStore {
			return healthReader{db: db, oidc: d.Config.OIDC.Enabled(), events: d.Config.Archive.Endpoint != ""}
		},
		Pages:     content.Dashboards,
		Profiles:  content.Profiles,
		UserPages: func(db *pgxpool.Pool) dashboard.UserPages { return dashboardPages{db} },
		Samples:   rulesample.Runner(),
		Certs: func(ctx context.Context, db *pgxpool.Pool, status func() []tlsconf.PortStatus) {
			reportCerts(ctx, db, instance, status, d.Logger)
		},
		// Trang web và REST là một target: cùng cổng, cùng pool, cùng một bảng đường (LLD 07 mục 3.2).
		Web: func(deps api.WebDeps) (api.Web, error) {
			// Khoá bản cài khoá bí mật của kênh và khoá TOTP của người trước khi cất; api không đọc lại được bí mật của kênh
			// (migration 00035).
			key, err := secretbox.ParseKey(d.Config.Install.Key)
			if err != nil {
				return nil, fmt.Errorf("install key: %w", err)
			}
			signIn, err := signInOptions(d.Config)
			if err != nil {
				return nil, err
			}
			if d.Config.OIDC.Enabled() {
				warnNoEmergency(ctx, auth.NewStore(deps.DB), deps.Log)
				report, err := refreshReport(deps.Metrics, deps.Log)
				if err != nil {
					return nil, err
				}
				signIn = append(signIn, auth.OnRefresh(report))
			}
			feeds, err := newFeedAdmin(deps.DB, key)
			if err != nil {
				return nil, err
			}
			return web.New(web.Config{
				Feeds:    feeds,
				Channels: channelAdmin{db: deps.DB, key: key},
				Auth:     auth.NewAuthenticator(deps.DB, deps.Denials, key, EmergencyAlarm(deps.Log), signIn...), Alerts: alert.NewStore(deps.DB),
				Triage: api.NewTriage(deps.DB), History: audit.NewReader(deps.DB), Searches: deps.Searches,
				Chain: audit.NewChecker(deps.DB, chainEvery), People: auth.NewDirectory(deps.DB, deps.Denials),
				Rules: deps.Rules, Exceptions: deps.Exceptions, Sources: deps.Sources, Parsers: deps.Parsers, Health: deps.Health, Dashboards: deps.Dashboards, Coverage: deps.Coverage,
				InstallID: d.Config.Install.UUID(), Metrics: deps.Metrics, Log: deps.Log,
				Secure: deps.TLS,
			})
		},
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
			Username: d.Config.Sink.ClickHouseUser, Password: d.Config.Sink.ClickHousePassword, Dial: d.ClickHouseDial,
		},
	}, d.Logger, d.Metrics)
}
