package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/archive"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/coverage"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/match"
	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/notify"
	"github.com/duongbui234/siem-go/internal/platform/egress"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/offsets"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/reconcile"
	"github.com/duongbui234/siem-go/internal/recovery"
	"github.com/duongbui234/siem-go/internal/retention"
	"github.com/duongbui234/siem-go/internal/sink"
	"github.com/duongbui234/siem-go/internal/sink/writer"
	"github.com/duongbui234/siem-go/internal/source"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// Target jobs gồm các phần chạy cạnh nhau: bộ chạy luật theo lịch (detect), bộ đọc topic alert của luật tức thời, và
// vòng việc nền (lease.Runner). app là nơi duy nhất biết chúng cùng những kho mà việc nền cần, nên chúng được ghép ở đây.

// lookupSourceUser là tài khoản mà dictionary đọc bảng nguồn; tên cố định như trong accounts.sql.
const lookupSourceUser = "siem_lookup_source"

// jobsService là target jobs đã ghép.
type jobsService struct {
	rules  *detect.Service
	alerts *alertReader // đường của luật tức thời: topic alert tới cảnh báo
	runner *lease.Runner
	queues []*kafkax.Fill               // phép đo của hai hàng đợi; Run chạy chúng
	norm   *kafkax.Fill                 // phép đo của events.norm, nơi jobs ghi tín hiệu
	bell   *notify.Heartbeat            // nil khi chưa khai chuông canh
	sender *notify.Service              // gửi sự cố và cảnh báo ra ngoài
	probe  atomic.Pointer[health.Probe] // đặt ở đầu Run; clickhouse đọc từ goroutine bất kỳ
	closer closer                       // mọi kết nối của phần việc nền
}

// closer đóng những gì đã mở, theo thứ tự ngược. Dùng cho cả lúc tắt lẫn lúc dựng dở mà hỏng, nên một kết
// nối mới chỉ phải khai cách đóng ở một chỗ.
type closer []func() error

// add ghi thêm một thứ vừa mở.
func (c *closer) add(undo func() error) { *c = append(*c, undo) }

// Close đóng tất cả, kể cả khi có cái lỗi.
func (c closer) Close() error {
	var errs []error
	for _, undo := range slices.Backward(c) {
		errs = append(errs, undo())
	}
	return errors.Join(errs...)
}

// quiet đổi một hàm đóng không báo lỗi thành dạng closer nhận.
func quiet(undo func()) func() error {
	return func() error {
		undo()
		return nil
	}
}

// newJobs tạo target jobs: dựng bộ chạy luật và vòng việc nền. Bộ luật nằm trong PostgreSQL (siemctl migrate up gieo
// từ tệp), nên jobs không đọc tệp nào. Mục archive.* khai dở là lỗi cấu hình (mã thoát 2), và với -target=all thì cả
// tiến trình không khởi động: chạy mà thiếu bản lưu người vận hành tưởng là có là một điểm mù không ai thấy.
func newJobs(ctx context.Context, d Deps) (Service, error) {
	archiving, err := d.Config.Archive.Enabled()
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
	s := &jobsService{}
	s.closer.add(client.Close)
	fail := func(err error) (Service, error) { return nil, errors.Join(err, s.closer.Close()) }
	events := storage.NewEvents(client.Reporting(s.clickhouse))
	// Tài khoản riêng đưa bảng tra vào kho (ADR-0052). Thiếu mật khẩu thì không khởi động: chạy mà không phát hành được
	// là danh sách mới nạp nằm chờ mãi.
	if d.Config.Jobs.LookupClickHousePassword.Reveal() == "" || d.Config.Jobs.LookupSourcePassword.Reveal() == "" {
		return fail(&UsageError{Err: errors.New("jobs.lookup_clickhouse_password and jobs.lookup_source_password must be set " +
			"(siem_lookup_writer and siem_lookup_source, created by siemctl migrate up)")})
	}
	lookups, err := storage.OpenLookups(chquery.Config{
		Addr: d.Config.ClickHouse.Addr, Database: d.Config.ClickHouse.Database,
		Username: d.Config.Jobs.LookupClickHouseUser, Password: d.Config.Jobs.LookupClickHousePassword, Dial: d.ClickHouseDial,
	}, storage.LookupSource{User: lookupSourceUser, Password: d.Config.Jobs.LookupSourcePassword})
	if err != nil {
		return fail(fmt.Errorf("jobs lookup copies: %w", err))
	}
	s.closer.add(lookups.Close)
	// Pool riêng, để một lượt ghi hàng nghìn cảnh báo không làm việc nền hụt nhịp gia hạn.
	pool, err := pgdb.NewPool(ctx, d.Config.Postgres.DSN, pgdb.Dialer(d.PostgresDial))
	if err != nil {
		return fail(err)
	}
	s.closer.add(quiet(pool.Close))
	insp, err := kafkax.NewInspector(d.Kafka("jobs"))
	if err != nil {
		return fail(fmt.Errorf("jobs: %w", err))
	}
	s.closer.add(quiet(insp.Close))
	kafka := reportingKafka{insp, d.Kafka("jobs"), s.kafkaUp}
	rec, err := s.newReconciler(d, events, pool, kafka)
	if err != nil {
		return fail(err)
	}
	classes := source.NewStore(pool, nil)
	shapes, err := lookupShapes(pool)
	if err != nil {
		return fail(err)
	}
	background := []lease.Job{
		retentionCheck(classes, events, d.Logger), rec.Job(), reconcile.WatermarkJob(pool), recovery.WALJob(pool, d.Logger), detect.CheckJob(pool, d.Logger, shapes), notify.CheckJob(pool),
		emergencyCheck(auth.NewStore(pool), d.Config.OIDC.Enabled(), time.Now),
		apiKeyIdleCheck(auth.NewStore(pool), time.Now),
		monitor.CertsJob(monitor.CertsConfig{DB: pool, Senders: certSenders(classes)}),
		monitor.GeoIPJob(pool),
		parserCheck(pool), rawDLQCheck(kafka, d.Topics.IngestRawDLQ, time.Now),
		detect.MatcherCheckJob(kafka, detect.Stream{Group: d.Group(match.Group), Topic: d.Topics.EventsNorm},
			detect.Stream{Group: d.Group(alertGroup), Topic: d.Topics.Alert}, time.Now),
	}
	early, err := s.earlyWarnings(d, events, pool, classes, kafka)
	if err != nil {
		return fail(err)
	}
	background = append(background, early...)
	format, err := formatCheck(pool, events, classes)
	if err != nil {
		return fail(err)
	}
	background = append(background, format)
	// Tín hiệu của luật và dòng kiểm toán đi vào events.norm như log. Phép đo hàng đợi của topic đó, vốn chỉ để xem, giờ còn đếm byte jobs
	// tự ghi và chặn khi đầy.
	producer, err := kafkax.NewProducer(d.Kafka("jobs"), s.norm.Hook())
	if err != nil {
		return fail(fmt.Errorf("jobs: %w", err))
	}
	s.closer.add(quiet(producer.Close))
	identity := install.Identity{ID: d.Config.Install.UUID(), Profile: d.Config.Install.Profile}
	norm := &normWriter{topic: d.Topics.EventsNorm, queue: s.norm, producer: producer, retention: classes.Retention}
	s.rules, err = detect.New(ctx, detect.Config{
		Install:      identity,
		PostgresDSN:  d.Config.Postgres.DSN,
		PostgresDial: d.PostgresDial,
		Events:       events,
		Tell:         TellAlerts,
		Signals:      &findingSink{install: identity.ID, norm: norm},
		Instance:     d.Config.Instance,
		Tables:       shapes,

		WrapEvaluator: d.WrapEvaluator,
	}, d.Logger, d.Metrics)
	if err != nil {
		return fail(err)
	}
	s.closer.add(func() error { return s.rules.Close(context.WithoutCancel(ctx)) })
	// Dò lùi đọc kho bằng một luồng, để một lượt quét nhiều ngày không lấy nhân của luật theo lịch và câu tìm.
	retroTables, err := newRetroLists(pool)
	if err != nil {
		return fail(err)
	}
	background = append(background, s.rules.Retro(events.Background(), retroTables).Job())
	s.alerts, err = newAlertReader(alertReaderConfig{
		Kafka: d.Kafka("jobs"), Group: d.Group(alertGroup), Topic: d.Topics.Alert, Gate: d.Gate("jobs"),
		Apply: s.rules.Realtime(), Inspector: insp, Metrics: d.Metrics, Log: d.Logger,
	})
	if err != nil {
		return fail(fmt.Errorf("jobs: %w", err))
	}
	s.closer.add(quiet(func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), alertCommitTimeout)
		defer cancel()
		s.alerts.close(cctx)
	}))
	duplicates, err := reconcile.DuplicateJob(events, pool, d.Metrics)
	if err != nil {
		return fail(err)
	}
	export, err := auditExportJob(audit.NewExporter(audit.ExportConfig{
		DB: pool, Write: (&auditCopier{install: identity.ID, norm: norm}).write, Restored: tellRestored,
		Place: newCopyPlace(d.Config.Archive.Endpoint).at, Log: d.Logger,
	}), d.Metrics)
	if err != nil {
		return fail(err)
	}
	publish, err := lookupPublishJob(pool, lookupWarehouse{lookups}, d.Logger)
	if err != nil {
		return fail(err)
	}
	// Khoá bản cài đã được newSender kiểm dạng; ở đây chỉ cần nó cho khoá của nguồn danh sách tải.
	var installKey *secretbox.Key
	if d.Config.Install.Key != "" {
		k, err := secretbox.ParseKey(d.Config.Install.Key)
		if err != nil {
			return fail(&UsageError{Err: fmt.Errorf("install.key (SIEM_INSTALL_KEY): %w", err)})
		}
		installKey = &k
	}
	downloader, err := feedDownloader(pool, newFeedClient(), installKey, nil, d.Logger)
	if err != nil {
		return fail(err)
	}
	seen, err := coverage.Job(coverage.JobConfig{DB: pool, Warehouse: seenWarehouse{events}, Metrics: d.Metrics})
	if err != nil {
		return fail(err)
	}
	// "Lần đầu thấy" (ADR-0061) gom bằng tài khoản siem_lookup_writer: nó đọc được đúng tám cột của events và ghi được
	// bảng first_seen, không thêm bí mật nào.
	firstSeen, err := detect.NewFirstSeen(detect.FirstSeenConfig{DB: pool, Store: lookups.Seen(), Metrics: d.Metrics, Log: d.Logger})
	if err != nil {
		return fail(err)
	}
	background = append(background, duplicates, export, publish, seen, firstSeen.Job(), feedDownloadJob(downloader), monitor.UDPJob(udpTotals(classes)),
		monitor.QuotaJob(quotaRecent(classes)))
	if archiving {
		arc, err := s.newArchiver(d, events, pool)
		if err != nil {
			return fail(err)
		}
		background = append(background, arc.Job(), arc.AuditJob())
	}
	if d.Config.Probe.Token != "" {
		job, err := s.newProbe(d, events, pool)
		if err != nil {
			return fail(err)
		}
		background = append(background, job)
	}
	issues, err := monitor.New(monitor.Config{
		DB: pool, Jobs: jobNames(background), Log: d.Logger,
		OnStore: []string{retention.CheckJob, reconcile.JobName, reconcile.DuplicateJobName, archive.JobName, monitor.DiskJobName, monitor.SourceJobName, monitor.FormatJobName, coverage.JobName, detect.RetroJobName, detect.FirstSeenJobName},
		OnKafka: []string{reconcile.JobName, monitor.StoreJobName, monitor.SourceJobName, rawDLQCheckName, detect.MatcherCheckName, detect.RetroJobName},
		Tell:    TellIssues,
		// Khai hay không khai bản lưu thì con số cũng vô hại: không có archive-late thì không có gì để che.
		ArchiveEvery: cmp.Or(d.Config.Archive.Every, archive.DefaultEvery),
	}, d.Metrics)
	if err != nil {
		return fail(err)
	}
	background = append(background, issues.Job())
	if s.sender, s.bell, err = newSender(d, pool); err != nil {
		return fail(err)
	}
	s.runner, err = lease.NewRunner(lease.RunnerConfig{
		DB: pool, Owner: lease.Owner(d.Config.Instance), Reclaim: d.Config.Instance != "", Log: d.Logger,
		Jobs:   background,
		Verify: func(ctx context.Context) error { return install.Check(ctx, pool, identity) },
	}, d.Metrics)
	if err != nil {
		return fail(err)
	}
	return s, nil
}

// earlyWarnings dựng bốn việc báo trước khi thành mất log: hàng đợi sắp đầy, log chờ quá lâu mà chưa vào kho, đĩa sắp hết, và nguồn im lặng (LLD 06 mục 3.4, 3.5, 3.6, 3.12). Lỗi khi không tạo được chỗ nhớ mẫu đo trong state_dir.
func (s *jobsService) earlyWarnings(d Deps, events *storage.Events, pool *pgxpool.Pool, classes *source.Store, kafka reportingKafka) ([]lease.Job, error) {
	var queues []monitor.Queue
	var stages []monitor.Stage
	names := kafkax.NewNames("")
	raw, norm := ingestQueue(d), normalizerQueue(d)
	for _, q := range []struct {
		name     string
		cfg      kafkax.FillConfig
		received func(*kafkax.Record) time.Time // nil: giờ Kafka của ingest.raw chính là lúc cửa nhận ghi nó
	}{{names.IngestRaw, raw, nil}, {names.EventsNorm, norm, receivedAt}} {
		q.cfg.Kafka = d.Kafka("jobs")
		if q.cfg.Dir != "" {
			// Thư mục riêng: ingest và normalizer trên cùng máy giữ tệp cùng tên cho phép đo của chúng.
			q.cfg.Dir = filepath.Join(q.cfg.Dir, "jobs")
			if err := os.MkdirAll(q.cfg.Dir, 0o700); err != nil {
				return nil, fmt.Errorf("jobs: %w", err)
			}
		}
		// Không log và không ra số đo: người ghi của topic đã làm cả hai, và ở đây con số thành sự cố.
		fill, err := kafkax.NewFill(q.cfg, slog.New(slog.DiscardHandler), nil)
		if err != nil {
			return nil, err
		}
		s.queues = append(s.queues, fill)
		if q.name == names.EventsNorm {
			s.norm = fill
		}
		queues = append(queues, monitor.Queue{Name: q.name, Status: fill.Status})
		stages = append(stages, monitor.Stage{Name: q.name, Oldest: func(ctx context.Context) (time.Time, bool, error) {
			return kafka.OldestUnread(ctx, q.cfg.Readers[0], q.cfg.Topic, q.received)
		}})
	}
	pipeline, err := monitor.NewPipeline(stages, d.Metrics)
	if err != nil {
		return nil, err
	}
	return []lease.Job{
		monitor.QueueJob(pool, queues), pipeline.StoreJob(pool),
		pipeline.SourceJob(monitor.SilenceConfig{
			DB: pool, Last: events.LastReceived, Sources: WatchedSources(classes), Stopped: func() bool { return queues[0].Status().Stopped },
		}),
		monitor.DiskJob(monitor.DiskConfig{DB: pool, Store: events.Disk, Days: longestRetention(classes), KafkaFree: func() int64 { return queues[0].Status().Usable }}),
	}, nil
}

// seenWarehouse cài coverage.Warehouse trên kho sự kiện: coverage không import storage, nên app đổi kiểu ở đây.
type seenWarehouse struct{ *storage.Events }

// FieldsSeen trả các nhóm của storage dưới kiểu của coverage; hai kiểu cùng trường, nên phép đổi kiểu không chép gì và
// trình biên dịch bắt chỗ hai bên lệch nhau.
func (w seenWarehouse) FieldsSeen(ctx context.Context, ingest query.TimeRange) ([]coverage.Group, error) {
	groups, err := w.Events.FieldsSeen(ctx, ingest)
	if err != nil {
		return nil, err
	}
	out := make([]coverage.Group, len(groups))
	for i, g := range groups {
		out[i] = coverage.Group(g)
	}
	return out, nil
}

// receivedAt đọc lúc cửa nhận nhận log, từ một bản ghi của events.norm. Bản ghi hỏng thì lấy giờ Kafka: nó không vào kho được, và event-sink sẽ đẩy nó ra topic lỗi.
func receivedAt(r *kafkax.Record) time.Time {
	var ev eventv1.NormalizedEvent
	if err := proto.Unmarshal(r.Value, &ev); err != nil || !ev.GetReceivedAt().IsValid() {
		return r.Timestamp
	}
	return ev.GetReceivedAt().AsTime()
}

// longestRetention trả hàm hỏi hạn giữ dài nhất trong các lớp mà nguồn đang dùng; chưa có nguồn nào thì của mọi lớp. Lấy số dài nhất cho cả kho là đoán về phía hết chỗ sớm hơn.
func longestRetention(classes *source.Store) func(context.Context) (int, error) {
	return func(ctx context.Context) (int, error) {
		declared, err := classes.Retention(ctx)
		if err != nil {
			return 0, err
		}
		sources, err := classes.Sources(ctx)
		if err != nil {
			return 0, err
		}
		longest, declaredMax := 0, 0
		for _, c := range declared {
			declaredMax = max(declaredMax, c.Days)
		}
		for _, src := range sources {
			longest = max(longest, declared[src.StorageClass].Days)
		}
		if longest == 0 {
			longest = declaredMax
		}
		return longest, nil
	}
}

// newProbe dựng việc gửi sự kiện thử vào cửa nhận ở probe.url. Địa chỉ hay CA sai là lỗi cấu hình (mã thoát 2): bỏ qua thì người vận hành tưởng đường nhận log đang được canh.
func (s *jobsService) newProbe(d Deps, events *storage.Events, pool *pgxpool.Pool) (lease.Job, error) {
	c := d.Config.Probe
	door, err := monitor.NewHTTPDoor(c.URL, c.CAFile, c.Token)
	if err != nil {
		return lease.Job{}, &UsageError{Err: err}
	}
	s.closer.add(quiet(door.Close))
	p, err := monitor.NewProber(monitor.ProbeConfig{
		Install: d.Config.Install.UUID(), Source: source.Smoke, Door: door, Finder: events, DB: pool, Log: d.Logger,
	}, d.Metrics)
	if err != nil {
		return lease.Job{}, err
	}
	return p.Job(), nil
}

// newSender dựng phần gửi tin ra ngoài. Nó là một vòng riêng chứ không phải việc nền: tin phải đi trong vài giây, và một kênh treo không được giữ kênh khác. Chưa có khoá bản cài thì vẫn chạy: kênh nào có tin sẽ hỏng với lý do nói rõ. Đi cùng nó là chuông canh, nil khi chưa khai.
func newSender(d Deps, pool *pgxpool.Pool) (*notify.Service, *notify.Heartbeat, error) {
	var key *secretbox.Key
	if d.Config.Install.Key != "" {
		k, err := secretbox.ParseKey(d.Config.Install.Key)
		if err != nil {
			return nil, nil, &UsageError{Err: fmt.Errorf("install.key (SIEM_INSTALL_KEY): %w", err)}
		}
		key = &k
	}
	allow, err := egress.ParseAllow(d.Config.Egress.Allow)
	if err != nil {
		return nil, nil, &UsageError{Err: fmt.Errorf("egress.allow: %w", err)}
	}
	out := egress.New(egress.Config{Allow: allow})
	sender, err := notify.New(notify.Config{DB: pool, Key: key, Out: out, Log: d.Logger}, d.Metrics)
	if err != nil || d.Config.Notify.HeartbeatURL == "" {
		return sender, nil, err
	}
	bell, err := notify.NewHeartbeat(notify.HeartbeatConfig{URL: d.Config.Notify.HeartbeatURL, Watch: monitor.JobName, DB: pool, Out: out, Log: d.Logger}, d.Metrics)
	if err != nil {
		return nil, nil, &UsageError{Err: fmt.Errorf("notify.heartbeat_url (SIEM_NOTIFY_HEARTBEAT_URL): %w", err)}
	}
	return sender, bell, nil
}

// udpTotals đọc siem.udp_counts cho việc canh mất gói UDP. Đặt ở đây vì monitor không đọc bảng của source: một gói viết
// SQL cho một bảng.
func udpTotals(store *source.Store) func(context.Context, time.Time, time.Time) ([]monitor.UDPSeen, error) {
	return func(ctx context.Context, since, until time.Time) ([]monitor.UDPSeen, error) {
		totals, err := store.UDPTotals(ctx, since, until)
		if err != nil {
			return nil, err
		}
		out := make([]monitor.UDPSeen, len(totals))
		for i, t := range totals {
			out[i] = monitor.UDPSeen(t)
		}
		return out, nil
	}
}

// quotaRecent đọc siem.quota_hits cho việc canh nguồn gửi quá hạn mức, cùng lý do đặt ở đây như udpTotals.
func quotaRecent(store *source.Store) func(context.Context, time.Duration) ([]monitor.QuotaSeen, error) {
	return func(ctx context.Context, within time.Duration) ([]monitor.QuotaSeen, error) {
		recent, err := store.RecentQuotaHits(ctx, within)
		if err != nil {
			return nil, err
		}
		out := make([]monitor.QuotaSeen, len(recent))
		for i, r := range recent {
			out[i] = monitor.QuotaSeen(r)
		}
		return out, nil
	}
}

// jobNames trả tên các việc nền, cho việc canh sự cố biết bản cài này đang chạy những gì.
func jobNames(jobs []lease.Job) []string {
	names := make([]string, len(jobs))
	for i, j := range jobs {
		names[i] = j.Name
	}
	return names
}

// newReconciler dựng việc đối soát cùng những kết nối riêng của nó: đọc topic và topic lỗi, ghi
// kho bằng tài khoản siem_writer và ghi topic lỗi. Ghi bù đi qua đúng writer của event-sink, nên một dòng bù
// vào kho giống hệt dòng đã mất, và dòng kho từ chối cũng vào topic lỗi như thường.
func (s *jobsService) newReconciler(d Deps, events *storage.Events, pool *pgxpool.Pool, kafka reportingKafka) (*reconcile.Reconciler, error) {
	prod, err := kafkax.NewProducer(kafka.cfg)
	if err != nil {
		return nil, fmt.Errorf("jobs: %w", err)
	}
	s.closer.add(quiet(prod.Close))
	store, err := chquery.OpenInserter(chquery.Config{
		Addr: d.Config.ClickHouse.Addr, Database: d.Config.ClickHouse.Database,
		Username: d.Config.Sink.ClickHouseUser, Password: d.Config.Sink.ClickHousePassword, Dial: d.ClickHouseDial,
	})
	if err != nil {
		return nil, fmt.Errorf("jobs event store writer: %w", err)
	}
	s.closer.add(store.Close)
	gate := d.Gate("jobs")
	return reconcile.New(reconcile.Config{
		Topic: d.Topics.EventsNorm, DLQTopic: d.Topics.EventsNormDLQ, Group: d.Group(sink.Group),
		Kafka: kafka, Replica: events, DB: pool, Gate: gate, Log: d.Logger,
		Refiller: writer.New(writer.Config{DLQTopic: d.Topics.EventsNormDLQ, Gate: gate}, store, prod, writer.Hooks{}),
	}, d.Metrics)
}

// newArchiver dựng việc xuất bản lưu. Mọi lỗi ở đây là lỗi cấu hình (mã thoát 2): khai bản lưu mà nó không chạy được thì
// người vận hành tưởng log đang được lưu ra ngoài.
func (s *jobsService) newArchiver(d Deps, events *storage.Events, pool *pgxpool.Pool) (*archive.Archiver, error) {
	a := d.Config.Archive
	store, err := s3x.New(s3x.Config{
		Endpoint: a.Endpoint, Region: a.Region, Bucket: a.Bucket,
		AccessKey: a.AccessKey, SecretKey: a.SecretKey, CAFile: a.CAFile,
	})
	if err != nil {
		return nil, &UsageError{Err: fmt.Errorf("archive: %w", err)}
	}
	if d.Config.ClickHouse.HTTPURL == "" {
		return nil, &UsageError{Err: errors.New("clickhouse.http_url (SIEM_CLICKHOUSE_HTTP_URL) is not set, but archive.* is: the archive needs it to read Parquet")}
	}
	http, err := chquery.NewHTTPClient(chquery.HTTPConfig{
		URL: d.Config.ClickHouse.HTTPURL, Database: d.Config.ClickHouse.Database,
		Username: d.Config.Jobs.ClickHouseUser, Password: d.Config.Jobs.ClickHousePassword, Dial: d.ClickHouseDial,
	})
	if err != nil {
		return nil, &UsageError{Err: err}
	}
	s.closer.add(quiet(http.Close))
	arc, err := archive.New(archive.Config{
		Install: d.Config.Install.UUID(), Recipient: a.Recipient, StateDir: d.Config.StateDir,
		Replica: archiveReplica{events, storage.NewExporter(http)}, Store: store, DB: pool, Log: d.Logger,
		MaxBytes: a.MaxBytes, Every: a.Every,
	}, d.Metrics)
	if err != nil {
		return nil, &UsageError{Err: err}
	}
	return arc, nil
}

// archiveReplica ghép hai đường đọc kho, native và HTTP, thành archive.Replica.
type archiveReplica struct {
	*storage.Events
	parquet *storage.Exporter
}

// Summarize như storage.Events.Summarize. Hai kiểu có cùng các trường: storage không import archive, và archive không
// import storage.
func (r archiveReplica) Summarize(ctx context.Context, topicID [16]byte, partition int32, rng offsets.Range) (archive.Summary, error) {
	s, err := r.Events.Summarize(ctx, topicID, partition, rng)
	return archive.Summary(s), err
}

// WriteParquet như storage.Exporter.WriteParquet.
func (r archiveReplica) WriteParquet(ctx context.Context, topicID [16]byte, partition int32, rng offsets.Range, w io.Writer) (int64, error) {
	return r.parquet.WriteParquet(ctx, topicID, partition, rng, w)
}

// clickhouse đưa kết quả mỗi lần đọc kho, từ luật lẫn từ việc nền, vào phần phụ thuộc của /readyz (TD-32).
func (s *jobsService) clickhouse(up bool) { s.report(health.ClickHouse, up) }

// kafkaUp là cùng việc đó cho Kafka, mà jobs chỉ hỏi ở mỗi lượt đối soát.
func (s *jobsService) kafkaUp(up bool) { s.report(health.Kafka, up) }

// report ghi trạng thái một hệ ngoài; trước Run thì chưa có nơi nào để ghi.
func (s *jobsService) report(dependency string, up bool) {
	if p := s.probe.Load(); p != nil {
		p.SetDependency(dependency, up)
	}
}

// reportingKafka là reconcile.Kafka trên Kafka thật, mà mỗi lần hỏi offset đều báo Kafka có trả lời không.
type reportingKafka struct {
	insp   *kafkax.Inspector
	cfg    kafkax.Config
	report func(up bool)
}

// ReadRange như kafkax.ReadRange. Không báo gì: nó chỉ chạy ngay sau hai lần hỏi offset thành công.
func (k reportingKafka) ReadRange(ctx context.Context, s kafkax.Slice) iter.Seq2[*kafkax.Record, error] {
	return kafkax.ReadRange(ctx, k.cfg, s)
}

// Bounds như kafkax.Inspector.Bounds.
func (k reportingKafka) Bounds(ctx context.Context, topic string, since time.Time) (kafkax.Bounds, error) {
	b, err := k.insp.Bounds(ctx, topic, since)
	k.asked(ctx, err)
	return b, err
}

// Ends là offset sẽ cấp cho bản ghi kế tiếp ở mỗi partition của topic, cho việc canh tiến độ đọc.
func (k reportingKafka) Ends(ctx context.Context, topic string) (map[int32]int64, error) {
	b, err := k.Bounds(ctx, topic, time.Time{})
	return b.End, err
}

// Committed như kafkax.Inspector.Committed.
func (k reportingKafka) Committed(ctx context.Context, group, topic string) (map[int32]int64, error) {
	out, err := k.insp.Committed(ctx, group, topic)
	k.asked(ctx, err)
	return out, err
}

// OldestUnread như kafkax.OldestUnread.
func (k reportingKafka) OldestUnread(ctx context.Context, group, topic string, when func(*kafkax.Record) time.Time) (time.Time, bool, error) {
	at, ok, err := kafkax.OldestUnread(ctx, k.insp, k.cfg, group, topic, when)
	k.asked(ctx, err)
	return at, ok, err
}

// asked báo kết quả một lần hỏi. Lần hỏi bị chính người gọi huỷ (đang tắt) không nói gì về Kafka; hết giờ
// thì có, vì hạn đó đặt ra để phát hiện đúng ca Kafka không trả lời.
func (k reportingKafka) asked(ctx context.Context, err error) {
	if !errors.Is(ctx.Err(), context.Canceled) {
		k.report(err == nil)
	}
}

// Run chạy hai phần, cùng phần gửi tin và phép đo hàng đợi, tới khi ctx huỷ; một phần hỏng thì phần kia cũng dừng. Bộ chạy luật báo sẵn sàng cho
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
	g.Go(func() error { return s.sender.Run(ctx) })
	g.Go(func() error { return s.alerts.Run(ctx) })
	if s.bell != nil {
		g.Go(func() error { return s.bell.Run(ctx) })
	}
	for _, q := range s.queues {
		g.Go(func() error { return q.Run(ctx) })
	}
	return g.Wait()
}

// Close đóng mọi kết nối. Run đã trả về nên không còn việc nào dở.
func (s *jobsService) Close(context.Context) error { return s.closer.Close() }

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

// Việc canh tài khoản khẩn cấp (LLD 10 mục 3.2). Chạy mỗi giờ: ngưỡng đo bằng ngày, còn lúc người vận hành vừa đăng
// nhập thử thì lời nhắc nên đóng trong ngày đó chứ không đợi tới hôm sau.
const (
	emergencyCheckName  = "emergency-check"
	emergencyCheckEvery = time.Hour
	emergencyCheckRetry = 5 * time.Minute
)

// emergencyCheck là việc nền canh hai chuyện của đường dự phòng:
//
//   - mỗi tài khoản khẩn cấp đang bật mà quá auth.EmergencyUntriedAfter chưa ai đăng nhập: sự cố không gấp, vì đường
//     không ai thử thì không biết còn mở được không; đăng nhập thử một lần là sự cố tự đóng ở lượt sau;
//   - oidc (bản cài đăng nhập qua nhà cung cấp) mà không có tài khoản khẩn cấp nào đang bật: sự cố gấp, vì lúc đó chỉ
//     tài khoản khẩn cấp còn dùng được mật khẩu, nên nhà cung cấp chết là không ai vào được.
//
// jobs biết oidc từ mục oidc trong tệp cấu hình của chính nó; nó không gọi nhà cung cấp. now là đồng hồ, để bài thử đẩy
// nó đi 90 ngày; giờ vào so với nó do PostgreSQL ghi, lệch vài giây không đáng kể trên thang ngày.
func emergencyCheck(users *auth.Store, oidc bool, now func() time.Time) lease.Job {
	return lease.Job{
		Name: emergencyCheckName, Period: emergencyCheckEvery, Retry: emergencyCheckRetry,
		Run: func(ctx context.Context, _ *lease.Held) (lease.Outcome, error) {
			logins, err := users.UntriedEmergencies(ctx, now().Add(-auth.EmergencyUntriedAfter))
			if err != nil {
				return lease.Outcome{}, err
			}
			var out lease.Outcome
			for _, login := range logins {
				out.Problems = append(out.Problems, lease.Problem{Key: "emergency-untried:" + login, Text: fmt.Sprintf(
					"tài khoản khẩn cấp %s đã hơn %d ngày chưa ai đăng nhập thử; thử một lần để biết nó còn vào được",
					login, int(auth.EmergencyUntriedAfter/(24*time.Hour)))})
			}
			if oidc {
				has, err := users.HasEmergency(ctx)
				if err != nil {
					return lease.Outcome{}, err
				}
				if !has {
					out.Problems = append(out.Problems, lease.Problem{
						Key: "emergency-missing", Urgent: true,
						Text: "đăng nhập qua nhà cung cấp đang bật mà không có tài khoản khẩn cấp nào đang bật, nên nhà cung cấp chết " +
							"là không ai vào được; tạo bằng siemctl user create -emergency <tên>",
					})
				}
			}
			return out, nil
		},
	}
}

// Việc nhắc khoá API sắp ngừng vì chủ lâu không đăng nhập (LLD 10 mục 3.7). Mỗi giờ: ngưỡng đo bằng ngày.
const (
	keyIdleName  = "apikey-idle-check"
	keyIdleEvery = time.Hour
	keyIdleRetry = 5 * time.Minute
)

// apiKeyIdleCheck là việc nền mở một sự cố không gấp cho mỗi người đã nối đang có khoá API mà còn không quá
// auth.KeyIdleWarning là tới hạn vắng, và giữ nó khi khoá đã ngừng: script của họ đang hỏng và đây là chỗ nói vì sao.
// Người đó đăng nhập lại, hay khoá bị thu hồi, hết hạn, thì sự cố tự đóng. now là đồng hồ, để bài thử đẩy nó đi.
func apiKeyIdleCheck(users *auth.Store, now func() time.Time) lease.Job {
	return lease.Job{
		Name: keyIdleName, Period: keyIdleEvery, Retry: keyIdleRetry,
		Run: func(ctx context.Context, _ *lease.Held) (lease.Outcome, error) {
			at := now()
			owners, err := users.IdleKeyOwners(ctx, at.Add(-(auth.KeyIdleLimit - auth.KeyIdleWarning)))
			if err != nil {
				return lease.Outcome{}, err
			}
			var out lease.Outcome
			for _, o := range owners {
				left := o.LastSeen.Add(auth.KeyIdleLimit).Sub(at)
				text := fmt.Sprintf("khoá API của %s ngừng sau %d ngày nữa vì người đó lâu không đăng nhập; họ đăng nhập một lần ở "+
					"web là khoá chạy tiếp", o.Login, max(1, int((left+24*time.Hour-1)/(24*time.Hour))))
				if left <= 0 {
					text = fmt.Sprintf("khoá API của %s đã ngừng vì người đó hơn %d ngày chưa đăng nhập; họ đăng nhập một lần ở web "+
						"là khoá chạy lại, còn nếu họ đã nghỉ thì thu hồi khoá", o.Login, int(auth.KeyIdleLimit/(24*time.Hour)))
				}
				out.Problems = append(out.Problems, lease.Problem{Key: "apikey-idle:" + o.Login, Text: text})
			}
			return out, nil
		},
	}
}
