//go:build recovery

package recovery_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/archive"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/offsets"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
	"github.com/duongbui234/siem-go/internal/platform/s3x/s3test"
	"github.com/duongbui234/siem-go/internal/recovery"
	"github.com/duongbui234/siem-go/internal/siemctl"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// Bài của `siemctl restore verify` (F-18). Bài nào cần sự kiện thật thì bật thêm một ClickHouse sống; bài chỉ hỏi về tệp thì dùng kho giả.

// theTopic là mã topic của mọi sự kiện trong bài.
var theTopic = uuid.MustParse("0b9d6c1e-4a2f-4c11-9e55-730d128abb01")

// liveReplica là kho sự kiện sống của bài, dưới dạng mà việc xuất hỏi.
type liveReplica struct {
	*storage.Events
	parquet *storage.Exporter
}

// Summarize cài archive.Replica.
func (r liveReplica) Summarize(ctx context.Context, id [16]byte, p int32, rng offsets.Range) (archive.Summary, error) {
	s, err := r.Events.Summarize(ctx, id, p, rng)
	return archive.Summary(s), err
}

// WriteParquet cài archive.Replica.
func (r liveReplica) WriteParquet(ctx context.Context, id [16]byte, p int32, rng offsets.Range, w io.Writer) (int64, error) {
	return r.parquet.WriteParquet(ctx, id, p, rng, w)
}

// query chạy một câu trong kho sự kiện sống và trả chữ mà nó in ra.
func (s *site) query(t *testing.T, sql string) string {
	t.Helper()
	out, err := s.compose(t.Context(), "exec", "-T", "clickhouse", "clickhouse-client", "--user", "siem_admin", "--password", adminPassword, "--query", sql)
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return strings.TrimSpace(string(out))
}

// ready ghi rằng đối soát đã xác nhận partition tới to, tức việc xuất được lấy tới đó.
func (s *site) ready(t *testing.T, partition int32, to int64) {
	t.Helper()
	s.exec(t, `INSERT INTO siem.reconcile_state (topic_id, partition, first_offset, verified_to, verified_time) VALUES ($1, $2, 0, $3, now())
ON CONFLICT (topic_id, partition) DO UPDATE SET verified_to = excluded.verified_to, verified_time = excluded.verified_time`, theTopic, partition, to)
}

// seed bật kho sự kiện sống, ghi 53 sự kiện vào, và xuất chúng ra bốn tệp: một tệp nhận 40 ngày trước, đã quá hạn giữ của kho, và ba
// tệp vừa nhận. Một tệp có hai offset thiếu có lý do, một sự kiện nằm trong Kafka hai lần, và vài dòng ghi trùng vào kho. Trả ngày của
// tệp cũ.
func (s *site) seed(t *testing.T, key *age.HybridIdentity) (oldDay string) {
	t.Helper()
	s.must(t, "up", "--detach", "--wait", "clickhouse")
	native, web := s.published(t, "clickhouse", 9000), "http://"+s.published(t, "clickhouse", 8123)
	// Đúng cách mà bài khôi phục thử dựng kho trống: lược đồ thật, và không tự xoá dòng quá hạn.
	schema, err := siemctl.RebuildEvents(t.Context(), native, web, adminPassword)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = schema.Close() })
	client, err := chquery.Open(t.Context(), chquery.Config{Addr: []string{native}, Database: "siem", Username: "siem_admin", Password: adminPassword})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	http, err := chquery.NewHTTPClient(chquery.HTTPConfig{URL: web, Database: "siem", Username: "siem_admin", Password: adminPassword})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(http.Close)
	live := liveReplica{Events: storage.NewEvents(client), parquet: storage.NewExporter(http)}

	// fill ghi một dải, nhận từ ago trước; where bỏ bớt dòng.
	fill := func(partition int32, r offsets.Range, ago time.Duration, where string) {
		at := time.Now().Add(-ago).UTC()
		s.query(t, fmt.Sprintf(`INSERT INTO siem.events
(topic_id, partition, offset, event_id, source_id, time, received_at, ingest_time, expires_at, class_uid, user_name, src_ip, raw_data, ocsf_json)
SELECT '%s', %d, number, MD5(toString(if(number = 9, 8, number))), 'bastion', toDateTime64('%[3]s', 3, 'UTC'), toDateTime64('%[3]s', 3, 'UTC'),
toDateTime64('%[3]s', 3, 'UTC'), toDateTime('%[3]s', 'UTC') + INTERVAL 30 DAY, 3002, 'root', toIPv6('203.0.113.9'),
concat('Failed password for root ', toString(number)), '{"class_uid":3002}' FROM numbers(%d, %d) WHERE %s`,
			theTopic, partition, at.Format("2006-01-02 15:04:05"), r.From, r.Len(), where))
	}
	const old = 40 * 24 * time.Hour
	oldDay = time.Now().Add(-old).UTC().Format(time.DateOnly)
	fill(0, offsets.Range{From: 0, To: 20}, old, "1")
	fill(0, offsets.Range{From: 0, To: 20}, old, "number % 7 = 0") // gửi lại sau khi chết: vài dòng nằm hai lần
	s.ready(t, 0, 20)
	s.export(t, key, live)
	fill(0, offsets.Range{From: 20, To: 30}, 3*time.Hour, "1")
	fill(1, offsets.Range{From: 0, To: 10}, 3*time.Hour, "1")
	s.ready(t, 0, 30)
	s.ready(t, 1, 10)
	s.export(t, key, live)
	fill(0, offsets.Range{From: 30, To: 45}, 2*time.Hour, "number NOT IN (40, 41)")
	s.exec(t, "INSERT INTO siem.reconcile_excused (topic_id, partition, from_offset, to_offset, reason) VALUES ($1, 0, 40, 42, 'dead_letter')", theTopic)
	s.ready(t, 0, 45)
	s.export(t, key, live)
	return oldDay
}

// backedUp sao lưu PostgreSQL rồi ghi thêm một dòng, để có WAL sau bản đầy đủ, và chờ nó ra khỏi máy.
func (s *site) backedUp(t *testing.T) {
	t.Helper()
	if _, err := s.pg.Backup(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.exec(t, "INSERT INTO siem.reconcile_dlq (topic_id, partition, read_to) VALUES (gen_random_uuid(), 0, 0)")
	s.drained(t)
}

// verifyConfig là cấu hình một lượt khôi phục thử trong chính tiến trình của bài, với kho sự kiện tạm mà open mở.
func (s *site) verifyConfig(t *testing.T, key age.Identity, open func(context.Context, string, string, logging.Secret) (recovery.EventStore, error)) recovery.VerifyConfig {
	t.Helper()
	store, err := s3x.New(s.eventStore("lab-recovery", "lab-only-s3-recovery"))
	if err != nil {
		t.Fatal(err)
	}
	return recovery.VerifyConfig{
		Install: s.install, Key: key, Store: store, Sandbox: s.sandbox, OpenEvents: open, MaxBytes: 1 << 30, Say: t.Logf,
	}
}

// siemctl dựng lệnh thật, và trả hàm tạo một lần gọi nó như deploy/single/siemctl.sh gọi, với đúng các biến mà thư mục cài khai.
func (s *site) siemctl(t *testing.T, key *age.HybridIdentity) func(args ...string) *exec.Cmd {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "siemctl")
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "../../cmd/siemctl").CombinedOutput(); err != nil { //nolint:gosec // G204: tham số là hằng của bài
		t.Fatalf("dựng siemctl: %v\n%s", err, out)
	}
	conf := filepath.Join(dir, "siem.yaml")
	// Kiểu lab, vì các khoá của SeaweedFS nằm công khai trong repo và mọi kiểu cài khác từ chối chúng.
	yaml := fmt.Sprintf("install:\n  id: %s\n  profile: lab\narchive:\n  endpoint: %s\n  region: lab\n  bucket: %s\n  access_key: lab-jobs\n  recipient: %s\n  ca_file: %s\n",
		s.install, s.s3.Endpoint, eventsBucket, key.Recipient(), s.ca)
	if err := os.WriteFile(conf, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	env := []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"),
		"RECOVERY_NETWORK=" + s.project + "_default",
		"SIEM_POSTGRES_ADMIN_DSN=" + s.dsn, "SIEM_ARCHIVE_SECRET_KEY=lab-only-s3-jobs",
		"SIEM_RECOVERY_ACCESS_KEY=lab-recovery", "SIEM_RECOVERY_SECRET_KEY=lab-only-s3-recovery", "SIEM_RECOVERY_IDENTITY=" + key.String(), "SIEM_INSTALL_KEY=" + installKey.Reveal(),
		"SINGLE_VERIFY_FILE=" + s.sandbox.File, "SINGLE_PGBACKREST_CONF=" + s.conf,
	}
	return func(args ...string) *exec.Cmd {
		args = slices.Concat(args[:2], []string{"-config", conf}, args[2:])
		cmd := exec.CommandContext(t.Context(), bin, args...) //nolint:gosec // G204: tham số là hằng của bài
		cmd.Env = env
		return cmd
	}
}

// leftovers liệt kê mọi container, volume và mạng còn mang tên dự án project.
func leftovers(t *testing.T, project string) []string {
	t.Helper()
	var out []string
	for _, args := range [][]string{
		{"ps", "--all", "--format", "container {{.Names}}"}, {"volume", "ls", "--format", "volume {{.Name}}"}, {"network", "ls", "--format", "network {{.Name}}"},
	} {
		raw, err := recovery.Exec(t.Context(), "docker", append(args, "--filter", "label=com.docker.compose.project="+project)...)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, strings.Fields(strings.ReplaceAll(strings.TrimSpace(string(raw)), " ", ":"))...)
	}
	return out
}

// lastVerify đọc trạng thái của việc khôi phục thử trên bản đang chạy.
func (s *site) lastVerify(t *testing.T) (recovery.Verdict, lease.Status) {
	t.Helper()
	st, err := lease.ReadStatus(t.Context(), s.db, recovery.VerifyJobName)
	if err != nil {
		t.Fatal(err)
	}
	v, _ := recovery.ReadVerify(st)
	return v, st
}

// TestRestoreVerify_OK_F18: lệnh thật, từ thư mục cài, dựng lại cả hai kho, đếm khớp bản kê từng tệp, kể cả tệp đã quá hạn giữ, rồi ghi
// kết quả. Hai lượt cùng lúc thì lượt sau không chạy. Không chạy được thì không bao giờ thành đạt.
func TestRestoreVerify_OK_F18(t *testing.T) {
	t.Parallel()
	s, key := newSite(t), newKey(t)
	oldDay := s.seed(t, key)
	s.backedUp(t)
	siemctl := s.siemctl(t, key)
	project := "siem-go-verify-" + s.install.String()[:8]

	s.exec(t, "SELECT pg_advisory_lock($1)", int64(0x7369656d_76657266)) // như một lượt khác đang chạy
	out, err := siemctl("restore", "verify").CombinedOutput()
	if exit, ok := errors.AsType[*exec.ExitError](err); !ok || exit.ExitCode() != 3 {
		t.Errorf("lượt khác đang chạy: %v, muốn mã 3\n%s", err, out)
	}
	s.exec(t, "SELECT pg_advisory_unlock_all()")

	out, err = siemctl("restore", "verify").CombinedOutput()
	if err != nil {
		t.Fatalf("khôi phục thử: %v\n%s", err, out)
	}
	t.Logf("%s", out)
	v, st := s.lastVerify(t)
	if v.Files != 4 || v.Rows != 53 || v.OldDay != oldDay || v.Skipped != 0 || st.LastError != "" {
		t.Errorf("kết quả %+v, lỗi %q; muốn 4 tệp, 53 sự kiện, ngày cũ %s", v, st.LastError, oldDay)
	}
	if v.EventsLoss <= 0 || v.EventsLoss > 10*time.Minute || v.PostgresLoss <= 0 || v.PostgresLoss > 10*time.Minute || v.Took <= 0 {
		t.Errorf("phần mất: sự kiện %s, PostgreSQL %s, chạy %s", v.EventsLoss, v.PostgresLoss, v.Took)
	}
	if left := leftovers(t, project); len(left) != 0 {
		t.Errorf("còn sót %v", left)
	}

	if out, err := siemctl("restore", "verify", "-last").Output(); err != nil || !strings.Contains(string(out), "4 tệp, 53 sự kiện") {
		t.Errorf("-last: %v\n%s", err, out)
	}
	if err := recovery.RecordVerify(t.Context(), s.db, recovery.Verdict{}, fmt.Errorf("%w: đĩa đầy", recovery.ErrNotRun)); err != nil {
		t.Fatal(err)
	}
	if after, st := s.lastVerify(t); after.Rows != 53 || st.LastError != "not_run" {
		t.Errorf("sau một lượt không chạy: %+v, lỗi %q; muốn giữ lần đạt cũ và lỗi not_run", after, st.LastError)
	}
	if out, err := siemctl("restore", "verify", "-last").CombinedOutput(); err == nil || !strings.Contains(string(out), "not_run") {
		t.Errorf("-last sau một lượt không chạy: %v\n%s", err, out)
	}
}

// TestRestoreVerify_KilledMidway: giết cả nhóm tiến trình lúc kho tạm đang chạy, như systemd làm khi quá hạn. Lượt sau tự dọn, vẫn đạt, và
// không còn container, volume hay mạng nào.
func TestRestoreVerify_KilledMidway(t *testing.T) {
	t.Parallel()
	s, key := newSite(t), newKey(t)
	s.seed(t, key)
	s.backedUp(t)
	siemctl := s.siemctl(t, key)
	project := "siem-go-verify-" + s.install.String()[:8]
	t.Cleanup(func() { // bài hỏng giữa chừng thì cũng không để lại gì
		box := s.sandbox
		box.Project = project
		_ = box.Clean(context.Background())
	})

	cmd := siemctl("restore", "verify")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var said bytes.Buffer
	cmd.Stdout, cmd.Stderr = &said, &said
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	for !slices.Contains(leftovers(t, project), "container:"+project+"-clickhouse-1") {
		select {
		case err := <-ended:
			t.Fatalf("lệnh xong trước khi ClickHouse tạm lên: %v\n%s", err, said.String())
		case <-time.After(100 * time.Millisecond):
		}
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	if err := <-ended; err == nil {
		t.Fatal("lệnh thoát 0 trước khi bị giết")
	}
	if left := leftovers(t, project); len(left) < 4 {
		t.Fatalf("giết xong chỉ còn %v: bài không giết đúng lúc", left)
	}

	if out, err := siemctl("restore", "verify").CombinedOutput(); err != nil {
		t.Fatalf("lượt sau: %v\n%s", err, out)
	}
	if left := leftovers(t, project); len(left) != 0 {
		t.Errorf("còn sót %v", left)
	}
}

// live chụp mọi thứ của bản đang chạy mà một lượt khôi phục thử có thể làm hỏng.
func (s *site) live(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{"sự kiện": s.query(t, "SELECT count(), sum(cityHash64(*)) FROM siem.events")}
	tables, err := s.db.Query(t.Context(), "SELECT tablename FROM pg_tables WHERE schemaname = 'siem'")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for tables.Next() {
		var name string
		if err := tables.Scan(&name); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	if err := tables.Err(); err != nil || len(names) == 0 {
		t.Fatalf("liệt kê bảng: %v, %d bảng", err, len(names))
	}
	for _, name := range names {
		var sum string
		if err := s.db.QueryRow(t.Context(), "SELECT count(*) || ' ' || md5(coalesce(string_agg(t::text, '|' ORDER BY t::text), '')) FROM siem."+name+" t").Scan(&sum); err != nil { //nolint:gosec // G202: tên lấy từ pg_tables
			t.Fatal(err)
		}
		out["bảng "+name] = sum
	}
	for _, c := range []string{"postgres", "clickhouse", "seaweedfs"} {
		raw, err := recovery.Exec(t.Context(), "docker", "inspect", "--format", "{{.Id}} {{.State.StartedAt}} {{.RestartCount}}", s.project+"-"+c+"-1")
		if err != nil {
			t.Fatal(err)
		}
		out["container "+c] = string(raw)
	}
	// Bucket của PostgreSQL thì không chụp: chính bản đang chạy cũng đẩy WAL lên đó. TestRestoreVerify_DoesNotPushWAL hỏi riêng.
	out["bucket sự kiện"] = objects(t, s.eventStore("lab-jobs", "lab-only-s3-jobs"))
	return out
}

// objects liệt kê mọi phiên bản trong một bucket.
func objects(t *testing.T, cfg s3x.Config) string {
	t.Helper()
	store, err := s3x.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for v, err := range store.Versions(t.Context(), "") {
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(&b, v.Key, v.ID)
	}
	return b.String()
}

// TestRestoreVerify_NeverTouchesLive: một lượt khôi phục thử, và cả một lượt bị ngắt giữa chừng, không đổi gì ở bản đang chạy: không dòng
// nào ở hai kho, không container nào khởi động lại, không tệp nào ở bucket sự kiện.
func TestRestoreVerify_NeverTouchesLive(t *testing.T) {
	t.Parallel()
	s, key := newSite(t), newKey(t)
	s.seed(t, key)
	s.backedUp(t)
	before := s.live(t)

	ctx, cancel := context.WithCancel(t.Context())
	cfg := s.verifyConfig(t, key, func(context.Context, string, string, logging.Secret) (recovery.EventStore, error) {
		cancel() // Ctrl-C đúng lúc cả hai kho tạm đang chạy
		return nil, ctx.Err()
	})
	if _, err := recovery.Verify(ctx, cfg); !errors.Is(err, context.Canceled) {
		t.Errorf("bị ngắt: %v, muốn context.Canceled", err)
	}
	if left := leftovers(t, s.sandbox.Project); len(left) != 0 {
		t.Errorf("bị ngắt mà không dọn: %v", left)
	}

	cfg.OpenEvents = siemctl.RebuildEvents
	if _, err := recovery.Verify(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(before, s.live(t)); diff != "" {
		t.Errorf("bản đang chạy đã đổi (-trước +sau):\n%s", diff)
	}
}

// TestRestoreVerify_DoesNotPushWAL: bản dựng lại, dù bị ghi vào và bị ép đóng đoạn WAL, không đẩy gì lên kho sao lưu của bản thật.
//
// Bản thật vẫn đẩy WAL của nó trong lúc đó, trên dòng thời gian 1. Bản dựng lại thì mở dòng thời gian 2 ngay khi khôi phục xong, nên mọi
// thứ của nó có tên khác.
func TestRestoreVerify_DoesNotPushWAL(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.backedUp(t)
	ownWAL := regexp.MustCompile(`(?m)^.*/0000000100000000/[0-9A-F]{24}-[0-9a-f]{40}\.zst .*\n`)
	objects := func() string { return ownWAL.ReplaceAllString(objects(t, s.s3), "") }
	before := objects()
	if err := s.sandbox.RestorePostgres(t.Context(), time.Time{}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := s.sandbox.SQL(t.Context(), "CREATE TABLE siem.thu_"+strings.ReplaceAll(uuid.NewString(), "-", "")+" (); SELECT pg_switch_wal()"); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(3 * time.Second)
	if diff := cmp.Diff(before, objects()); diff != "" {
		t.Errorf("kho sao lưu đã đổi (-trước +sau):\n%s", diff)
	}
}

// acceptAll là kho sự kiện tạm nhận mọi tệp và đếm ra đúng độ dài dải: cho bài chỉ hỏi về tệp.
type acceptAll struct{}

// Load cài recovery.EventStore.
func (acceptAll) Load(_ context.Context, r io.Reader) error {
	_, err := io.Copy(io.Discard, r)
	return err
}

// Count cài recovery.EventStore.
func (acceptAll) Count(_ context.Context, _ [16]byte, _ int32, r offsets.Range) (rows, ids int64, err error) {
	return r.Len(), r.Len(), nil
}

// Close cài recovery.EventStore.
func (acceptAll) Close() error { return nil }

// openAcceptAll mở acceptAll.
func openAcceptAll(context.Context, string, string, logging.Secret) (recovery.EventStore, error) {
	return acceptAll{}, nil
}

// threeFiles xuất ba tệp nối nhau, sao lưu PostgreSQL, và chứng minh bản lưu lành thì đạt trước khi bài phá nó. Trả tệp ở giữa.
func (s *site) threeFiles(t *testing.T, key *age.HybridIdentity) (recovery.VerifyConfig, archive.RecordedFile) {
	t.Helper()
	for _, to := range []int64{10, 20, 30} {
		s.ready(t, 0, to)
		s.export(t, key, fixedReplica{})
	}
	s.backedUp(t)
	files, err := archive.Recorded(t.Context(), s.db, time.Now().Add(-time.Hour))
	if err != nil || len(files) != 3 {
		t.Fatalf("có %d tệp (%v), muốn 3", len(files), err)
	}
	cfg := s.verifyConfig(t, key, openAcceptAll)
	if v, err := recovery.Verify(t.Context(), cfg); err != nil || v.Files != 3 {
		t.Fatalf("bản lưu lành: %+v, %v", v, err)
	}
	i := slices.IndexFunc(files, func(f archive.RecordedFile) bool { return strings.Contains(f.Key, "-10-20.") })
	return cfg, files[i]
}

// failsAt đòi một lượt không đạt ở đúng bước step và nêu tệp có tên chứa name.
func failsAt(t *testing.T, cfg recovery.VerifyConfig, step int, name string) {
	t.Helper()
	_, err := recovery.Verify(t.Context(), cfg)
	if e, ok := errors.AsType[*recovery.StepError](err); !ok || e.Step != step || !strings.Contains(e.File, name) {
		t.Errorf("lỗi %v, muốn bước %d và tệp %s", err, step, name)
	}
}

// TestRestoreVerify_MissingFile_F18: một tệp biến mất khỏi bucket thì bước 3 đỏ và nêu tên nó.
func TestRestoreVerify_MissingFile_F18(t *testing.T) {
	t.Parallel()
	s, key := newSite(t), newKey(t)
	cfg, victim := s.threeFiles(t, key)
	if err := s3test.NewOwner(t, s.eventStore("", "")).Destroy(t.Context(), victim.Key, victim.VersionID); err != nil {
		t.Fatal(err)
	}
	failsAt(t, cfg, recovery.StepFiles, victim.Key)
}

// flipped là kho đối tượng trả sai một bit ở tệp key.
type flipped struct {
	archive.Store
	key string
}

// Get cài archive.Store.
func (f flipped) Get(ctx context.Context, key, version string) (io.ReadCloser, error) {
	body, err := f.Store.Get(ctx, key, version)
	if err != nil || key != f.key {
		return body, err
	}
	raw, err := io.ReadAll(body)
	if err != nil || len(raw) == 0 {
		return nil, fmt.Errorf("đọc %d byte: %w", len(raw), err)
	}
	raw[len(raw)-5] ^= 1
	return io.NopCloser(bytes.NewReader(raw)), body.Close()
}

// TestRestoreVerify_FlippedByte_F18: kho đối tượng giữ sai một bit thì bước 3 đỏ và nêu tên tệp.
func TestRestoreVerify_FlippedByte_F18(t *testing.T) {
	t.Parallel()
	s, key := newSite(t), newKey(t)
	cfg, victim := s.threeFiles(t, key)
	cfg.Store = flipped{cfg.Store, victim.Key}
	failsAt(t, cfg, recovery.StepFiles, victim.Key)
}

// TestRestoreVerify_GapInRange_F18: cả tệp lẫn bản kê ở giữa biến mất thì không còn gì nhắc tới nó trên bucket, và bước 2 thấy chỗ hở. Mất
// tệp cuối cùng thì các dải còn lại vẫn nối nhau, và chỉ bước 5 thấy, vì PostgreSQL còn nhớ.
func TestRestoreVerify_GapInRange_F18(t *testing.T) {
	t.Parallel()
	s, key := newSite(t), newKey(t)
	cfg, _ := s.threeFiles(t, key)
	owner := s3test.NewOwner(t, s.eventStore("", ""))
	store, err := s3x.New(s.eventStore("lab-jobs", "lab-only-s3-jobs"))
	if err != nil {
		t.Fatal(err)
	}
	// destroy xoá hẳn mọi tệp có tên chứa part.
	destroy := func(part string) {
		t.Helper()
		var gone int
		for v, err := range store.Versions(t.Context(), archive.Prefix) {
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(v.Key, part) {
				if err := owner.Destroy(t.Context(), v.Key, v.ID); err != nil {
					t.Fatal(err)
				}
				gone++
			}
		}
		if gone != 2 {
			t.Fatalf("xoá %d tệp có tên chứa %s, muốn 2", gone, part)
		}
	}
	destroy("-20-30.")
	failsAt(t, cfg, recovery.StepRecorded, "-20-30.")
	s.ready(t, 0, 40)
	s.export(t, key, fixedReplica{})
	failsAt(t, cfg, recovery.StepRanges, "-30-40.")
}
