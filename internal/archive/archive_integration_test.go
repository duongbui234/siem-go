//go:build integration

package archive_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/archive"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/offsets"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
	"github.com/duongbui234/siem-go/internal/platform/s3x/s3test"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Seam: Archiver trong vòng việc nền thật, trên PostgreSQL (siem_app), ClickHouse (siem_reader) và SeaweedFS (khoá của
// jobs) thật. Chỗ hỏng được chèn vào giữa bằng hai lớp bọc, replica và store.

var topicID = uuid.MustParse("0b9d6c1e-4a2f-4c11-9e55-730d128abb01")

// canary là chuỗi mồi nằm trong mọi dòng log của bài: thấy nó ở đâu ngoài kho là nội dung log đã lọt ra đó (T-34).
const canary = "MOI-khong-duoc-ra-khoi-may"

// received là giờ nhận của mọi dòng trong bài: gần nửa đêm UTC, để tên tệp sai múi giờ thì lộ ra.
const received = "2026-12-23 23:59:30"

// replica là kho thật, với những chỗ để chen vào.
type replica struct {
	*storage.Events
	parquet *storage.Exporter
	before  func(op string) error // gọi trước Summarize và CountOffsets; lỗi thì lời gọi thật không xảy ra
	// around, nếu có, thay cho lời gọi WriteParquet; next là lời gọi thật.
	around func(ctx context.Context, w io.Writer, next func(context.Context, io.Writer) (int64, error)) (int64, error)
}

// Summarize cài archive.Replica.
func (r *replica) Summarize(ctx context.Context, id [16]byte, p int32, rng offsets.Range) (archive.Summary, error) {
	if r.before != nil {
		if err := r.before("summarize"); err != nil {
			return archive.Summary{}, err
		}
	}
	s, err := r.Events.Summarize(ctx, id, p, rng)
	return archive.Summary(s), err
}

// CountOffsets cài archive.Replica.
func (r *replica) CountOffsets(ctx context.Context, id [16]byte, sets map[int32]offsets.Set) (map[int32]int64, error) {
	if r.before != nil {
		if err := r.before("count"); err != nil {
			return nil, err
		}
	}
	return r.Events.CountOffsets(ctx, id, sets)
}

// WriteParquet cài archive.Replica.
func (r *replica) WriteParquet(ctx context.Context, id [16]byte, p int32, rng offsets.Range, w io.Writer) (int64, error) {
	next := func(ctx context.Context, w io.Writer) (int64, error) {
		return r.parquet.WriteParquet(ctx, id, p, rng, w)
	}
	if r.around != nil {
		return r.around(ctx, w, next)
	}
	return next(ctx, w)
}

// store là kho đối tượng thật, với chỗ để chen vào trước và sau mỗi lần ghi, đọc.
type store struct {
	*s3x.Client
	before func(op, key string) error // lỗi thì lời gọi thật không xảy ra
	after  func(op, key string) error // lỗi thì kho đã nhận mà người gọi không biết
}

// Put cài archive.Store.
func (s *store) Put(ctx context.Context, key string, f io.ReadSeeker, size int64) (string, error) {
	if s.before != nil {
		if err := s.before("put", key); err != nil {
			return "", err
		}
	}
	v, err := s.Client.Put(ctx, key, f, size)
	if err == nil && s.after != nil {
		err = s.after("put", key)
	}
	return v, err
}

// Check cài archive.Store.
func (s *store) Check(ctx context.Context) error {
	if s.before != nil {
		if err := s.before("check", ""); err != nil {
			return err
		}
	}
	return s.Client.Check(ctx)
}

// Get cài archive.Store.
func (s *store) Get(ctx context.Context, key, version string) (io.ReadCloser, error) {
	if s.before != nil {
		if err := s.before("get", key); err != nil {
			return nil, err
		}
	}
	return s.Client.Get(ctx, key, version)
}

// bench là một Archiver cùng ba kho của nó.
type bench struct {
	arc        *archive.Archiver
	replica    *replica
	store      *store
	bucket     s3x.Config
	db         string // database ClickHouse
	state      string // state_dir
	max        int64  // archive.max_bytes; đổi xong thì restart
	key        *age.HybridIdentity
	admin, app *pgxpool.Pool
	runnerDB   lease.DB     // DB của vòng việc nền, tức của Held.Tx; nil là app
	log        bytes.Buffer // chỉ đọc khi không lượt nào đang chạy
	reg        *prometheus.Registry
}

// newBench dựng ba kho riêng và một Archiver nhìn vào chúng. PostgreSQL chạy ở chế độ exec của pgx, chế độ khó tính hơn
// về kiểu tham số.
func newBench(t *testing.T) *bench {
	t.Helper()
	b := &bench{db: chtest.Database(t), bucket: s3test.Bucket(t, s3test.Protected), state: t.TempDir()}
	var err error
	if b.key, err = age.GenerateHybridIdentity(); err != nil {
		t.Fatal(err)
	}
	cfg := chtest.Config(b.db, "siem_reader")
	client, err := chquery.Open(t.Context(), cfg)
	if err != nil {
		t.Fatalf("chquery.Open: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	http, err := chquery.NewHTTPClient(chquery.HTTPConfig{URL: testkit.ClickHouseHTTP(), Database: b.db, Username: cfg.Username, Password: cfg.Password})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(http.Close)
	b.replica = &replica{Events: storage.NewEvents(client), parquet: storage.NewExporter(http)}
	s3, err := s3x.New(b.bucket)
	if err != nil {
		t.Fatal(err)
	}
	b.store = &store{Client: s3}

	dsn := testkit.MigratedPostgres(t)
	for pool, from := range map[**pgxpool.Pool]string{
		&b.admin: dsn.Reveal(),
		&b.app:   testkit.PostgresDSNAs(t, dsn, "siem_app", testkit.PostgresServicePassword).Reveal(),
	} {
		cfg, err := pgxpool.ParseConfig(from)
		if err != nil {
			t.Fatalf("DSN: %v", err)
		}
		if pool == &b.app {
			cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeExec
		}
		p, err := pgxpool.NewWithConfig(t.Context(), cfg)
		if err != nil {
			t.Fatalf("pool: %v", err)
		}
		t.Cleanup(p.Close)
		*pool = p
	}
	b.restart(t)
	return b
}

// restart dựng lại Archiver từ đầu, như khi tiến trình jobs khởi động lại.
func (b *bench) restart(t *testing.T) {
	t.Helper()
	b.withStore(t, b.store)
}

// withStore như restart, với một kho đối tượng khác.
func (b *bench) withStore(t *testing.T, objects archive.Store) {
	t.Helper()
	b.reg = prometheus.NewRegistry()
	var err error
	if b.arc, err = archive.New(archive.Config{
		Install: testkit.InstallID, Recipient: b.key.Recipient().String(), StateDir: b.state,
		Replica: b.replica, Store: objects, DB: b.app, Log: slog.New(slog.NewJSONHandler(&b.log, nil)),
		MaxBytes: b.max,
	}, b.reg); err != nil {
		t.Fatalf("New: %v", err)
	}
}

// testInstall là mã bản cài của bài, dạng chữ.
var testInstall = testkit.InstallID.String()

// replaceBucket đổi sang một bucket trống khác, như khi bài muốn tự dựng nội dung của nó.
func (b *bench) replaceBucket(t *testing.T) {
	t.Helper()
	b.bucket = s3test.Bucket(t, s3test.Protected)
	client, err := s3x.New(b.bucket)
	if err != nil {
		t.Fatal(err)
	}
	b.store.Client = client
}

// fill ghi vào kho một dòng cho mỗi offset của set, dòng nào cũng mang chuỗi mồi. Offset chia hết cho 10 có hai dòng, như
// sau một lần gửi lại.
func (b *bench) fill(t *testing.T, topic uuid.UUID, partition int32, set offsets.Set) {
	t.Helper()
	for _, r := range set.Ranges() {
		for _, where := range []string{"1", "number % 10 = 0"} {
			testkit.ClickHouseExec(t, fmt.Sprintf(`INSERT INTO %s.events
(topic_id, partition, offset, event_id, source_id, time, received_at, ingest_time, expires_at, class_uid, user_name, src_ip, raw_data, ocsf_json)
SELECT '%s', %d, number, MD5(toString(number)), 'bastion', toDateTime64('%s', 3, 'UTC') - number %% 3600, toDateTime64('%s', 3, 'UTC') + number / 1000, now64(3),
now() + 864000, 3002, concat('u', toString(number %% 50)), toIPv6('203.0.113.9'), concat('Failed password for root ', '%s ', toString(number)), '{"class_uid":3002}'
FROM numbers(%d, %d) WHERE %s`, b.db, topic, partition, received, received, canary, r.From, r.Len(), where))
		}
	}
}

// verified ghi mốc đối soát: partition đã kiểm từ from tới to, đuổi kịp lúc at.
func (b *bench) verified(t *testing.T, topic uuid.UUID, partition int32, from, to int64, at time.Time) {
	t.Helper()
	b.exec(t, `INSERT INTO siem.reconcile_state (topic_id, partition, first_offset, verified_to, verified_time) VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (topic_id, partition) DO UPDATE SET verified_to = excluded.verified_to, verified_time = excluded.verified_time`, topic, partition, from, to, at)
}

// exec chạy một câu bằng tài khoản quản trị PostgreSQL.
func (b *bench) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := b.admin.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// pass chạy đúng một lượt xuất, như runJob.
func (b *bench) pass(t *testing.T) (lease.Outcome, error) {
	t.Helper()
	return b.runJob(t, b.arc.Job())
}

// runJob chạy đúng một lượt của job trong một vòng việc nền thật rồi tắt vòng đó, và trả thứ mà lượt trả về.
func (b *bench) runJob(t *testing.T, job lease.Job) (lease.Outcome, error) {
	t.Helper()
	b.exec(t, "UPDATE siem.job_state SET next_run_at = now(), started_at = NULL, crashes = 0")
	type ended struct {
		out lease.Outcome
		err error
	}
	done, once := make(chan ended, 1), false
	run := job.Run
	job.Run = func(ctx context.Context, h *lease.Held) (lease.Outcome, error) {
		if once {
			<-ctx.Done()
			return lease.Outcome{}, ctx.Err()
		}
		once = true
		out, err := run(ctx, h)
		done <- ended{out, err}
		return out, err
	}
	var db lease.DB = b.app
	if b.runnerDB != nil {
		db = b.runnerDB
	}
	r, err := lease.NewRunner(lease.RunnerConfig{
		DB: db, Owner: "test", Reclaim: true, Jobs: []lease.Job{job}, Log: slog.New(slog.DiscardHandler),
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- r.Run(ctx) }()
	var e ended
	select {
	case e = <-done:
	case <-ctx.Done():
		t.Fatalf("lượt %s không xong trong 50 giây", job.Name)
	}
	cancel()
	if err := <-stopped; err != nil {
		t.Fatalf("Run: %v", err)
	}
	return e.out, e.err
}

// report là pass mà đòi lượt đó tốt, và trả báo cáo cùng các sự cố.
func (b *bench) report(t *testing.T) (archive.Report, []lease.Problem) {
	t.Helper()
	out, err := b.pass(t)
	if err != nil {
		t.Fatalf("lượt xuất: %v", err)
	}
	rep, ok := out.Report.(archive.Report)
	if !ok {
		t.Fatalf("báo cáo kiểu %T", out.Report)
	}
	return rep, out.Problems
}

// row là một dòng của siem.archive_files.
type row struct {
	Partition int32
	offsets.Range
	Key, Version string
	Rows, Bytes  int64
	Plain        []byte
	Stored       []byte
}

// files đọc mọi tệp đã ghi nhận, xếp theo partition rồi offset.
func (b *bench) files(t *testing.T) []row {
	t.Helper()
	rows, err := b.admin.Query(t.Context(), `SELECT partition, from_offset, to_offset, key, version_id, row_count, bytes, sha256_plain, sha256_stored
FROM siem.archive_files ORDER BY topic_id, partition, from_offset`)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (f row, err error) {
		return f, r.Scan(&f.Partition, &f.From, &f.To, &f.Key, &f.Version, &f.Rows, &f.Bytes, &f.Plain, &f.Stored)
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// versions liệt kê mọi phiên bản trong bucket, theo tên.
func (b *bench) versions(t *testing.T) []s3x.Version {
	t.Helper()
	var out []s3x.Version
	for v, err := range b.store.Versions(t.Context(), "") {
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	return out
}

// download tải một phiên bản của key; version rỗng thì lấy bản mới nhất.
func (b *bench) download(t *testing.T, key, version string) []byte {
	t.Helper()
	if version == "" {
		for _, v := range b.versions(t) {
			if v.Key == key && v.Latest {
				version = v.ID
			}
		}
	}
	body, err := b.store.Client.Get(t.Context(), key, version)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = body.Close() }()
	raw, err := io.ReadAll(body)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// manifest tải và đọc bản kê của tệp key.
func (b *bench) manifest(t *testing.T, key string) archive.Manifest {
	t.Helper()
	var m archive.Manifest
	if err := json.Unmarshal(b.download(t, archive.ManifestKey(key), ""), &m); err != nil {
		t.Fatalf("bản kê của %s: %v", key, err)
	}
	return m
}

// span viết gọn một tập một dải.
func span(from, to int64) offsets.Set { return offsets.NewSet(offsets.Range{From: from, To: to}) }

// TestArchive_RoundTrip: tải về, giải mã, nạp vào một bảng trống thì có lại đúng những gì kho có, từng cột một, và mọi số
// trong bản kê khớp. Dải có phần thiếu có lý do, có dòng trùng, dài hơn một tệp, và partition thứ hai chỉ gồm phần có lý
// do.
func TestArchive_RoundTrip(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.arc.SetMaxRows(600)
	at := time.Now().Add(-time.Minute).Truncate(time.Millisecond)
	b.fill(t, topicID, 3, span(100, 1100).Minus(span(400, 405)))
	b.verified(t, topicID, 3, 100, 1100, at)
	b.verified(t, topicID, 4, 0, 7, at.Add(time.Second))
	b.exec(t, `INSERT INTO siem.reconcile_excused (topic_id, partition, from_offset, to_offset, reason) VALUES
($1, 3, 400, 405, 'dead_letter'), ($1, 3, 50, 60, 'expired'), ($1, 4, 0, 7, 'expired')`, topicID)

	rep, problems := b.report(t)
	if rep.Files != 3 || rep.Rows != 995 || len(rep.Held) != 0 || len(problems) != 0 || !rep.ExportedTo.Equal(at) {
		t.Errorf("báo cáo %+v, sự cố %v; muốn 3 tệp, 995 dòng, xuất tới %s", rep, problems, at)
	}
	files := b.files(t)
	var got []string
	for _, f := range files {
		got = append(got, fmt.Sprintf("p%d %s %d dòng", f.Partition, f.Range, f.Rows))
	}
	if diff := cmp.Diff([]string{"p3 [100, 700) 595 dòng", "p3 [700, 1100) 400 dòng", "p4 [0, 7) 0 dòng"}, got); diff != "" {
		t.Fatalf("các tệp (-muốn +được):\n%s", diff)
	}
	if want := "events/dt=2026-12-23/p=3/0b9d6c1e-100-700.parquet.age"; files[0].Key != want {
		t.Errorf("tên tệp %q, muốn %q", files[0].Key, want)
	}

	restored := chtest.Database(t)
	for _, f := range files {
		m := b.manifest(t, f.Key)
		if m.VersionID != f.Version || m.Range != f.Range || m.Rows != f.Rows || m.Bytes != f.Bytes || m.Install != testkit.InstallID ||
			!bytes.Equal(m.SHA256Stored[:], f.Stored) || !bytes.Equal(m.SHA256Plain[:], f.Plain) || m.EventIDs != m.Rows {
			t.Errorf("bản kê %+v không khớp dòng %+v", m, f)
		}
		sealed := b.download(t, f.Key, f.Version)
		plain, err := age.Decrypt(bytes.NewReader(sealed), b.key)
		if err != nil {
			t.Fatalf("giải mã %s: %v", f.Key, err)
		}
		parquet, err := io.ReadAll(plain)
		if err != nil {
			t.Fatalf("giải mã %s: %v", f.Key, err)
		}
		if digest := archive.DigestOf(parquet); digest != m.SHA256Plain {
			t.Errorf("%s: băm Parquet %s, bản kê ghi %s", f.Key, digest, m.SHA256Plain)
		}
		testkit.ClickHouseExec(t, "INSERT INTO "+restored+".events FORMAT Parquet\n"+string(parquet))
	}
	if m := b.manifest(t, files[0].Key); len(m.Excused) != 1 || m.Excused[0].Range != (offsets.Range{From: 400, To: 405}) || m.Excused[0].Reason != "dead_letter" {
		t.Errorf("phần có lý do trong bản kê: %+v, muốn đúng [400, 405) dead_letter", m.Excused)
	}
	// Băm từng dòng, mọi cột. Kho gốc có dòng trùng, bản lưu mỗi offset một dòng.
	const digest = "SELECT count(), uniqExact(event_id), groupBitXor(cityHash64(*)) FROM (SELECT * FROM %s.events ORDER BY offset, ingest_time LIMIT 1 BY offset)"
	if was, now := testkit.ClickHouseExec(t, fmt.Sprintf(digest, b.db)), testkit.ClickHouseExec(t, fmt.Sprintf(digest, restored)); was != now || !strings.HasPrefix(now, "995\t995\t") {
		t.Errorf("kho dựng lại %q, kho gốc %q", now, was)
	}

	// Không có gì mới thì không ghi gì thêm.
	if rep, _ := b.report(t); rep.Files != 0 || !rep.ExportedTo.Equal(at) {
		t.Errorf("lượt không có gì mới: %+v", rep)
	}
	if n := len(b.versions(t)); n != 6 {
		t.Errorf("bucket có %d phiên bản, muốn 6: ba tệp, ba bản kê", n)
	}
}

// TestArchive_ShortRangeNotExported: kho thiếu một sự kiện mà không có lý do thì dải đó không ra khỏi máy, và báo cáo nói
// thiếu ở đâu. Partition khác vẫn đi. Đối soát lấy lại được thì lượt sau xuất.
func TestArchive_ShortRangeNotExported(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	at := time.Now().Add(-3 * time.Hour).Truncate(time.Millisecond)
	b.verified(t, topicID, 0, 0, 0, at)
	b.verified(t, topicID, 1, 0, 0, at)
	if rep, _ := b.report(t); !rep.ExportedTo.Equal(at) {
		t.Fatalf("lượt đầu, chưa có gì: xuất tới %s, muốn %s", rep.ExportedTo, at)
	}

	now := time.Now().Truncate(time.Millisecond)
	b.fill(t, topicID, 0, span(0, 50).Minus(span(20, 21)))
	b.fill(t, topicID, 1, span(0, 30))
	b.verified(t, topicID, 0, 0, 50, now)
	b.verified(t, topicID, 1, 0, 30, now)
	b.exec(t, "INSERT INTO siem.run_spans VALUES (now() - interval '1 day', now())") // không tắt máy lúc nào: trễ 3 giờ là chạy 3 giờ
	// Một dòng có lý do mà lại có trong kho: trừ số thì 1 thiếu − 1 có lý do = "đủ".
	b.exec(t, "INSERT INTO siem.reconcile_excused (topic_id, partition, from_offset, to_offset, reason) VALUES ($1, 0, 5, 6, 'dead_letter')", topicID)

	rep, problems := b.report(t)
	want := []archive.Held{{TopicID: topicID, Partition: 0, From: 0, To: 50, Missing: 1, Until: 50}}
	if diff := cmp.Diff(want, rep.Held); diff != "" {
		t.Errorf("dải chưa xuất (-muốn +được):\n%s", diff)
	}
	if !rep.ExportedTo.Equal(at) {
		t.Errorf("xuất tới %s, muốn đứng ở %s: chưa qua được chỗ thiếu", rep.ExportedTo, at)
	}
	if len(problems) != 1 || problems[0].Urgent || !strings.Contains(problems[0].Text, "reconcile run -partition 0 -from 0 -to 50") {
		t.Errorf("trễ 3 giờ: sự cố %+v, muốn một cái nhẹ, nêu lệnh phải chạy", problems)
	}
	if f := b.files(t); len(f) != 1 || f[0].Partition != 1 {
		t.Fatalf("các tệp %+v, muốn chỉ có của partition 1", f)
	}

	b.fill(t, topicID, 0, span(20, 21))
	if rep, problems := b.report(t); rep.Files != 1 || rep.Rows != 50 || !rep.ExportedTo.Equal(now) || len(problems) != 0 {
		t.Errorf("sau khi lấy lại được: %+v, sự cố %v", rep, problems)
	}
}

// TestArchive_QueryKilledMidway: câu lấy Parquet bị giết ở máy chủ, hay kết nối đứt giữa thân, thì lượt đó lỗi và không có
// tệp nào được ghi nhận, không bản kê nào trên kho. Lượt sau làm được.
func TestArchive_QueryKilledMidway(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		// around làm hỏng lời gọi thật next.
		around func(t *testing.T, db string) func(context.Context, io.Writer, func(context.Context, io.Writer) (int64, error)) (int64, error)
	}{
		{"KILL QUERY", func(t *testing.T, db string) func(context.Context, io.Writer, func(context.Context, io.Writer) (int64, error)) (int64, error) {
			return func(ctx context.Context, w io.Writer, next func(context.Context, io.Writer) (int64, error)) (int64, error) {
				done := make(chan struct{})
				go func() {
					defer close(done)
					for ctx.Err() == nil {
						if testkit.ClickHouseExec(t, "KILL QUERY WHERE current_database = '"+db+"' AND user = 'siem_reader' AND query LIKE '%FORMAT Parquet' SYNC") != "" {
							return
						}
					}
				}()
				n, err := next(ctx, w)
				<-done
				return n, err
			}
		}},
		{"đứt giữa thân", func(*testing.T, string) func(context.Context, io.Writer, func(context.Context, io.Writer) (int64, error)) (int64, error) {
			return func(ctx context.Context, w io.Writer, next func(context.Context, io.Writer) (int64, error)) (int64, error) {
				ctx, cancel := context.WithCancel(ctx)
				defer cancel()
				return next(ctx, &tripwire{w: w, left: 100_000, trip: func() error { cancel(); return nil }})
			}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := newBench(t)
			b.fill(t, topicID, 0, span(0, 200_000)) // đủ lớn để câu còn đang chạy khi bị giết
			b.verified(t, topicID, 0, 0, 200_000, time.Now())
			b.replica.around = tt.around(t, b.db)
			if _, err := b.pass(t); err == nil {
				t.Error("lượt tốt, muốn lỗi")
			}
			if f, v := b.files(t), b.versions(t); len(f) != 0 || len(v) != 0 {
				t.Errorf("có %d tệp được ghi nhận, %d phiên bản trên kho; muốn không có gì", len(f), len(v))
			}
			if left, _ := os.ReadDir(filepath.Join(b.state, "archive")); len(left) != 0 {
				t.Errorf("còn sót %d tệp tạm", len(left))
			}
			b.replica.around = nil
			if rep, _ := b.report(t); rep.Rows != 200_000 {
				t.Errorf("lượt sau xuất %d dòng", rep.Rows)
			}
		})
	}
}

// tripwire chuyển byte sang w, và gọi trip khi đã qua left byte; trip trả lỗi thì Write trả lỗi đó.
type tripwire struct {
	w    io.Writer
	left int
	trip func() error
}

// Write cài io.Writer.
func (t *tripwire) Write(p []byte) (int, error) {
	if t.left -= len(p); t.left <= 0 {
		if err := t.trip(); err != nil {
			return 0, err
		}
	}
	return t.w.Write(p)
}

// TestArchive_CiphertextOnly_T34: chuỗi có trong mọi dòng log không nằm ở tệp tạm trên đĩa, ở bất cứ phiên bản nào trên kho
// đối tượng, ở bản kê, hay ở log của jobs. Bản kê đọc được, nên nó là chỗ dễ lọt nhất.
func TestArchive_CiphertextOnly_T34(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.fill(t, topicID, 0, span(0, 2000))
	b.verified(t, topicID, 0, 0, 2000, time.Now())
	seen := 0
	b.store.before = func(op, key string) error {
		names, err := filepath.Glob(filepath.Join(b.state, "archive", "*"))
		for _, name := range names {
			raw, readErr := os.ReadFile(name) //nolint:gosec // G304: thư mục tạm của bài
			info, statErr := os.Stat(name)
			if err := errors.Join(readErr, statErr); err != nil {
				return err
			}
			if bytes.Contains(raw, []byte(canary)) || bytes.Contains(raw, []byte("PAR1")) || info.Mode().Perm() != 0o600 {
				t.Errorf("%s %s: tệp tạm chưa mã hoá, hay quyền là %v", op, key, info.Mode().Perm())
			}
			seen++
		}
		return err
	}
	b.report(t)
	if seen == 0 {
		t.Error("chưa nhìn thấy tệp tạm nào, bài không kiểm được gì ở đó")
	}
	versions := b.versions(t)
	if len(versions) != 2 {
		t.Fatalf("bucket có %d phiên bản, muốn 2", len(versions))
	}
	for _, v := range versions {
		if raw := b.download(t, v.Key, v.ID); bytes.Contains(raw, []byte(canary)) || bytes.Contains(raw, []byte("bastion")) {
			t.Errorf("%s chứa nội dung log", v.Key)
		}
	}
	if strings.Contains(b.log.String(), canary) {
		t.Error("log của jobs chứa nội dung log")
	}
}

// TestArchive_StreamsLargeFile: xuất 500.000 dòng mà tổng bộ nhớ từng xin, chứ không chỉ bộ nhớ đang giữ, vẫn nhỏ hơn cỡ
// tệp: không bước nào ôm cả tệp. Không chạy song song, vì số đo là của cả tiến trình.
func TestArchive_StreamsLargeFile(t *testing.T) {
	b := newBench(t)
	b.fill(t, topicID, 0, span(0, 500_000))
	b.verified(t, topicID, 0, 0, 500_000, time.Now())
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	rep, _ := b.report(t)
	runtime.ReadMemStats(&after)
	asked := int64(after.TotalAlloc - before.TotalAlloc) //nolint:gosec // G115: vài MB
	t.Logf("tệp %.1f MB, cả lượt xin %.1f MB, mất %s", float64(rep.Bytes)/1e6, float64(asked)/1e6, rep.Took.Round(time.Millisecond))
	if rep.Files != 1 || rep.Rows != 500_000 {
		t.Fatalf("báo cáo %+v, muốn một tệp 500.000 dòng", rep)
	}
	if asked > rep.Bytes/2 {
		t.Errorf("xin %d byte cho một tệp %d byte", asked, rep.Bytes)
	}
}

// TestArchive_UnprotectedBucket_T34: bucket không giữ được bản gốc thì không xuất gì, và đó là sự cố gấp chứ không phải một
// lần lỗi.
func TestArchive_UnprotectedBucket_T34(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	open, err := s3x.New(s3test.Bucket(t, s3test.Shape{Versioned: true}))
	if err != nil {
		t.Fatal(err)
	}
	b.store.Client = open
	b.fill(t, topicID, 0, span(0, 10))
	b.verified(t, topicID, 0, 0, 10, time.Now())
	_, problems := b.report(t)
	if len(problems) != 1 || problems[0].Key != "archive-unprotected" || !problems[0].Urgent {
		t.Errorf("sự cố %+v, muốn một cái gấp", problems)
	}
	if n := len(b.versions(t)) + len(b.files(t)); n != 0 {
		t.Errorf("đã xuất %d thứ vào một bucket không khoá", n)
	}
}

// TestArchive_AppCannotRewrite_T34: tài khoản của jobs thêm được dòng nhưng không sửa, không xoá được dòng cũ: chiếm được
// jobs cũng không đổi được băm đã ghi cho khớp với tệp vừa đè.
func TestArchive_AppCannotRewrite_T34(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.fill(t, topicID, 0, span(0, 10))
	b.verified(t, topicID, 0, 0, 10, time.Now())
	b.report(t)
	for _, sql := range []string{"UPDATE siem.archive_files SET version_id = 'x'", "DELETE FROM siem.archive_files"} {
		if _, err := b.app.Exec(t.Context(), sql); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%s: %v, muốn bị từ chối", sql, err)
		}
	}
}

// TestArchive_StuckFromTheStart: bật bản lưu trên một bản cài đã chạy lâu hơn hạn giữ log. Phần cũ không còn ở kho lẫn Kafka, nên bản lưu
// vướng ngay ở tệp đầu tiên và chưa từng xuất hết lần nào. Vẫn phải có độ trễ, có sự cố nêu một lệnh phủ hết phần vướng, và khi phần đó
// đã được ghi là mất hẳn thì đi tiếp được.
func TestArchive_StuckFromTheStart(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.arc.SetMaxRows(10)
	b.fill(t, topicID, 0, span(35, 50))
	now := time.Now().Truncate(time.Millisecond)
	b.verified(t, topicID, 0, 0, 50, now)
	first, problems := b.report(t)
	if !first.ExportedTo.IsZero() || first.StuckSince.IsZero() || len(problems) != 0 {
		t.Fatalf("lượt đầu: %+v, sự cố %v; muốn có giờ bắt đầu vướng, chưa có sự cố", first, problems)
	}
	rep, _ := b.report(t)
	if !rep.StuckSince.Equal(first.StuckSince) {
		t.Errorf("giờ bắt đầu vướng dời từ %s sang %s", first.StuckSince, rep.StuckSince)
	}
	got := archive.Problems(rep, now.Add(25*time.Hour), 25*time.Hour)
	if len(got) != 1 || !got[0].Urgent || !strings.Contains(got[0].Text, "chưa xuất hết được lần nào") || !strings.Contains(got[0].Text, "-partition 0 -from 0 -to 50, rồi thêm -mark-lost") {
		t.Errorf("sau 25 giờ: %+v, muốn một sự cố gấp nêu lệnh cho cả [0, 50)", got)
	}

	b.exec(t, "INSERT INTO siem.reconcile_excused (topic_id, partition, from_offset, to_offset, reason) VALUES ($1, 0, 0, 35, 'lost')", topicID)
	if rep, problems := b.report(t); rep.Files != 5 || rep.Rows != 15 || !rep.ExportedTo.Equal(now) || !rep.StuckSince.IsZero() || len(problems) != 0 {
		t.Errorf("sau khi ghi là mất hẳn: %+v, sự cố %v", rep, problems)
	}
}

// TestArchive_OldTopicStuck: topic cũ đã bị xoá mà còn một dòng thiếu không rõ lý do. Không ai đối soát nó được nữa; topic đang dùng vẫn xuất
// như thường, và độ trễ của nó không bị kéo theo.
func TestArchive_OldTopicStuck(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	old, now := uuid.New(), time.Now().Truncate(time.Millisecond)
	b.fill(t, old, 0, span(0, 10).Minus(span(4, 5)))
	b.verified(t, old, 0, 0, 10, now.Add(-72*time.Hour))
	b.fill(t, topicID, 0, span(0, 5))
	b.verified(t, topicID, 0, 0, 5, now)
	rep, problems := b.report(t)
	if rep.Files != 1 || !rep.ExportedTo.Equal(now) || len(problems) != 0 {
		t.Errorf("báo cáo %+v, sự cố %v; muốn topic đang dùng đã xuất tới %s", rep, problems, now)
	}
	if len(rep.Held) != 1 || !rep.Held[0].OldTopic || rep.Held[0].TopicID != old {
		t.Errorf("dải vướng %+v, muốn một dải của topic cũ", rep.Held)
	}
}

// TestArchive_DeadTopicDoesNotFreezeLag: topic đã bị xoá không còn ai đối soát, nên giờ của nó đứng yên mãi. Phần của nó vẫn
// được xuất, nhưng độ trễ chỉ theo topic đang dùng.
func TestArchive_DeadTopicDoesNotFreezeLag(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	old, now := uuid.New(), time.Now().Truncate(time.Millisecond)
	b.fill(t, old, 0, span(0, 10))
	b.verified(t, old, 0, 0, 10, now.Add(-72*time.Hour))
	b.fill(t, topicID, 0, span(0, 5))
	b.verified(t, topicID, 0, 0, 5, now)
	if rep, problems := b.report(t); rep.Files != 2 || !rep.ExportedTo.Equal(now) || len(problems) != 0 {
		t.Errorf("báo cáo %+v, sự cố %v; muốn cả hai topic được xuất, tới %s", rep, problems, now)
	}
	keys := b.files(t)
	if !slices.ContainsFunc(keys, func(f row) bool { return strings.Contains(f.Key, old.String()[:8]+"-0-10") }) {
		t.Errorf("không thấy tệp của topic cũ: %+v", keys)
	}
}
