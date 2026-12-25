//go:build recovery

package recovery_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/archive"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/offsets"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
	"github.com/duongbui234/siem-go/internal/recovery"
)

const eventsBucket = "siem-go-archive"

// plainText là nội dung của "tệp Parquet" trong các bài phiếu: phiếu chỉ cần giải mã được, không cần đọc được nó.
const plainText = "PAR1 nội dung chỉ người có khoá mới đọc được PAR1"

// fixedReplica là kho sự kiện giả có đúng mười dòng.
type fixedReplica struct{}

// Summarize cài archive.Replica.
func (fixedReplica) Summarize(_ context.Context, _ [16]byte, _ int32, r offsets.Range) (archive.Summary, error) {
	at := time.Now().Add(-time.Hour).Truncate(time.Millisecond)
	return archive.Summary{Offsets: r.Len(), EventIDs: r.Len(), MinTime: at, MaxTime: at, MinReceived: at, MaxIngest: at}, nil
}

// CountOffsets cài archive.Replica.
func (fixedReplica) CountOffsets(_ context.Context, _ [16]byte, sets map[int32]offsets.Set) (map[int32]int64, error) {
	out := map[int32]int64{}
	for p, s := range sets {
		out[p] = s.Len()
	}
	return out, nil
}

// WriteParquet cài archive.Replica.
func (fixedReplica) WriteParquet(_ context.Context, _ [16]byte, _ int32, r offsets.Range, w io.Writer) (int64, error) {
	_, err := io.WriteString(w, plainText)
	return r.Len(), err
}

// eventStore trả cấu hình vào bucket sự kiện bằng một khoá của kho đối tượng của bài.
func (s *site) eventStore(access, secret logging.Secret) s3x.Config {
	cfg := s.s3
	cfg.Bucket, cfg.AccessKey, cfg.SecretKey = eventsBucket, access, secret
	return cfg
}

// export chạy đúng một lượt xuất thật với kho sự kiện replica, vào bucket có khoá chống xoá, mã hoá cho key.
func (s *site) export(t *testing.T, key *age.HybridIdentity, replica archive.Replica) {
	t.Helper()
	pool, err := pgxpool.New(t.Context(), s.dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	s.exec(t, "UPDATE siem.job_state SET next_run_at = now()") // lượt trước vừa hẹn lượt kế
	store, err := s3x.New(s.eventStore("lab-jobs", "lab-only-s3-jobs"))
	if err != nil {
		t.Fatal(err)
	}
	arc, err := archive.New(archive.Config{
		Install: s.install, Recipient: key.Recipient().String(), StateDir: t.TempDir(),
		Replica: replica, Store: store, DB: pool, Log: slog.New(slog.DiscardHandler),
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	job, done := arc.Job(), make(chan error, 1)
	run := job.Run
	job.Run = func(ctx context.Context, h *lease.Held) (lease.Outcome, error) {
		out, err := run(ctx, h)
		select {
		case done <- err:
		default:
		}
		return out, err
	}
	r, err := lease.NewRunner(lease.RunnerConfig{DB: pool, Owner: "test", Jobs: []lease.Job{job}, Log: slog.New(slog.DiscardHandler)}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- r.Run(ctx) }()
	if err := <-done; err != nil {
		t.Fatalf("lượt xuất: %v", err)
	}
	time.Sleep(200 * time.Millisecond) // để vòng việc nền kịp ghi kết quả trước khi bị tắt
	cancel()
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
}

// newKey sinh một khoá đọc mới.
func newKey(t *testing.T) *age.HybridIdentity {
	t.Helper()
	key, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// installKey là khoá bản cài của các bài ở đây.
var installKey = secretbox.NewKey()

// sealed trả dấu của installKey trong PostgreSQL của bản cài, ghi nó nếu chưa có.
func (s *site) sealed(t *testing.T) []byte {
	t.Helper()
	k, err := secretbox.ParseKey(installKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := install.BindKey(t.Context(), s.db, s.install, k); err != nil {
		t.Fatal(err)
	}
	check, err := install.KeyCheck(t.Context(), s.db)
	if err != nil {
		t.Fatal(err)
	}
	return check
}

// kitOf là phiếu đúng của bản cài này. Khoá tải về là khoá chỉ đọc, không phải khoá của jobs hay của pgBackRest.
func (s *site) kitOf(key *age.HybridIdentity) recovery.Kit {
	return recovery.Kit{ //nolint:gosec // G101: khoá công khai của lab
		Install: s.install, Endpoint: s.s3.Endpoint, Region: s.s3.Region, EventsBucket: eventsBucket, PostgresBucket: pgBucket, CAFile: s.s3.CAFile,
		AccessKey: "lab-recovery", SecretKey: "lab-only-s3-recovery", Identity: logging.Secret(key.String()), CipherPass: cipherPass,
		InstallKey: installKey, Version: "v0.1.0",
	}
}

// boxFor dựng chỗ khôi phục thử từ một cấu hình pgBackRest tên project.
func (s *site) boxFor(project string) func(recovery.PgConf) recovery.Sandbox {
	return func(c recovery.PgConf) recovery.Sandbox {
		c.CAFile = recovery.SandboxCA
		return recovery.Sandbox{
			File: s.sandbox.File, Project: s.project + "-" + project,
			Run: recovery.ExecEnv("SINGLE_PGBACKREST_CONF="+c.Text(), "VERIFY_CA_FILE="+s.ca, "RECOVERY_NETWORK="+s.project+"_default"),
		}
	}
}

// TestKit_WrongKeyFails: phiếu đúng thì đạt, bằng khoá chỉ đọc. Sai từng khoá một thì không đạt, câu lỗi nêu đúng mục và không chép lại
// thứ đã gõ. Chưa có gì để thử thì cũng không phải là đạt.
func TestKit_WrongKeyFails(t *testing.T) {
	t.Parallel()
	s, key := newSite(t), newKey(t)
	s.exec(t, "INSERT INTO siem.reconcile_state (topic_id, partition, first_offset, verified_to, verified_time) VALUES (gen_random_uuid(), 0, 0, 10, now())")
	good := s.kitOf(key)
	s.export(t, key, fixedReplica{})
	if err := recovery.CheckKit(t.Context(), good.Places, good.Keys, s.sealed(t), s.boxFor("trong")); !isItem(err, 5) {
		t.Errorf("chưa sao lưu lần nào: %v, muốn nói về mục 5", err)
	}
	if _, err := s.pg.Backup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := recovery.CheckKit(t.Context(), good.Places, good.Keys, s.sealed(t), s.boxFor("dung")); err != nil {
		t.Fatalf("phiếu đúng mà không đạt: %v", err)
	}

	for _, tt := range []struct {
		name string
		item int
		edit func(*recovery.Keys) logging.Secret // sửa một khoá, trả giá trị sai
	}{
		{"mã khoá tải về", 3, func(k *recovery.Keys) logging.Secret { k.AccessKey = "ma-khong-co-that"; return k.AccessKey }},
		{"bí mật của khoá tải về", 3, func(k *recovery.Keys) logging.Secret { k.SecretKey = "bi-mat-go-nham"; return k.SecretKey }},
		{"khoá đọc sự kiện của bản cài khác", 4, func(k *recovery.Keys) logging.Secret {
			k.Identity = logging.Secret(newKey(t).String())
			return k.Identity
		}},
		{"khoá đọc sự kiện chép thiếu một chữ", 4, func(k *recovery.Keys) logging.Secret { k.Identity = k.Identity[:len(k.Identity)-1]; return k.Identity }},
		{"khoá đọc PostgreSQL", 5, func(k *recovery.Keys) logging.Secret { k.CipherPass = "khoa-ma-hoa-go-nham"; return k.CipherPass }},
		{"khoá bản cài của bản cài khác", 6, func(k *recovery.Keys) logging.Secret { k.InstallKey = secretbox.NewKey(); return k.InstallKey }},
		{"khoá bản cài chép thiếu một chữ", 6, func(k *recovery.Keys) logging.Secret { k.InstallKey = k.InstallKey[:63]; return k.InstallKey }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			typed := good.Keys
			wrong := tt.edit(&typed)
			err := recovery.CheckKit(t.Context(), good.Places, typed, s.sealed(t), s.boxFor("sai"))
			if !isItem(err, tt.item) {
				t.Errorf("lỗi %v, muốn nêu mục %d", err, tt.item)
			}
			if err != nil && strings.Contains(err.Error(), wrong.Reveal()) {
				t.Errorf("câu lỗi chép lại khoá đã gõ: %v", err)
			}
		})
	}
}

// isItem cho biết err có kết luận về đúng mục n của phiếu không.
func isItem(err error, n int) bool {
	e, ok := asKitError(err)
	return ok && e.Item == n
}

// TestBackup_KitIsEnough: chỉ với chữ in trên phiếu, không biến nào khác của bản cài, dựng lại được PostgreSQL và đọc được tệp sự kiện.
func TestBackup_KitIsEnough(t *testing.T) {
	t.Parallel()
	s, key := newSite(t), newKey(t)
	s.exec(t, "INSERT INTO siem.reconcile_state (topic_id, partition, first_offset, verified_to, verified_time) VALUES (gen_random_uuid(), 7, 0, 10, now())")
	s.export(t, key, fixedReplica{})
	if _, err := s.pg.Backup(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.drained(t)
	var paper bytes.Buffer
	if err := s.kitOf(key).Print(&paper, time.Now()); err != nil {
		t.Fatal(err)
	}

	// Từ đây chỉ được nhìn vào tờ giấy.
	read := func(label string) string {
		t.Helper()
		m := regexp.MustCompile(`(?m)^ +(?:\d  )?` + regexp.QuoteMeta(label) + ` +(\S+)$`).FindStringSubmatch(paper.String())
		if m == nil {
			t.Fatalf("phiếu không có dòng %q:\n%s", label, paper.String())
		}
		return m[1]
	}
	box := s.boxFor("giay")(recovery.PgConf{
		Region: read("vùng"), Bucket: read("bucket PostgreSQL"), CipherPass: logging.Secret(read("khoá đọc PostgreSQL")),
		AccessKey: logging.Secret(read("khoá tải về, mã")), SecretKey: logging.Secret(read("khoá tải về, bí mật")),
	})
	t.Cleanup(func() { _ = box.Clean(context.Background()) })
	if err := box.RestorePostgres(t.Context(), time.Time{}); err != nil {
		t.Fatal(err)
	}
	if got, err := box.SQL(t.Context(), "SELECT partition FROM siem.reconcile_state"); err != nil || got != "7" {
		t.Errorf("PostgreSQL dựng lại từ phiếu: %q, %v", got, err)
	}

	store, err := s3x.New(s3x.Config{
		Endpoint: read("chỗ lưu"), Region: read("vùng"), Bucket: read("bucket sự kiện"), CAFile: s.s3.CAFile,
		AccessKey: logging.Secret(read("khoá tải về, mã")), SecretKey: logging.Secret(read("khoá tải về, bí mật")),
	})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := archive.ParseIdentity(read("khoá đọc sự kiện"))
	if err != nil {
		t.Fatal(err)
	}
	f, ok, err := archive.Latest(t.Context(), store, time.Now())
	if err != nil || !ok {
		t.Fatalf("tìm tệp mới nhất: %v, %v", ok, err)
	}
	var plain bytes.Buffer
	if err := archive.Open(t.Context(), store, f, identity, &plain); err != nil || plain.String() != plainText || f.Rows != 10 {
		t.Errorf("mở tệp %s: %q, %v", f.Key, plain.String(), err)
	}
	// Khoá trên phiếu chỉ đọc được: ai nhặt được nó thì xem được mọi thứ, nhưng không phá được gì.
	if _, err := store.Put(t.Context(), "events/gia.json", strings.NewReader("{}"), 2); err == nil {
		t.Error("khoá trên phiếu ghi được vào bản lưu")
	}
}
