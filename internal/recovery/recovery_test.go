//go:build recovery

package recovery_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb/pgmigrate"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
	"github.com/duongbui234/siem-go/internal/platform/s3x/s3test"
	"github.com/duongbui234/siem-go/internal/recovery"
	"github.com/duongbui234/siem-go/internal/siemctl"
	"github.com/duongbui234/siem-go/migrations"
)

// Bài của sao lưu và khôi phục trên container thật (make recovery-test). Mỗi bài một dự án Compose riêng: PostgreSQL đúng như
// bản cài thật chạy, và một SeaweedFS mà bài được quyền tắt. Cần Docker, image siem-go-postgres:local và chứng chỉ của lab.

const (
	pgBucket = "siem-go-pg"
	// adminPassword và cipherPass chỉ sống trong container của bài.
	adminPassword = "thu-khoi-phuc"           //nolint:gosec // G101: mật khẩu của container tạm
	cipherPass    = "khoa-ma-hoa-cua-bai-thu" //nolint:gosec // G101: như trên
)

// site là một bản cài thử: PostgreSQL cùng chỗ sao lưu của nó.
type site struct {
	project string
	docker  recovery.Command
	pg      recovery.PgBackRest
	sandbox recovery.Sandbox
	dsn     string
	db      *pgx.Conn
	install uuid.UUID
	s3      s3x.Config // khoá của pgBackRest
	conf    string     // secret.conf của pgBackRest
	ca      string     // tệp CA mà uid khác cũng đọc được
}

// newSite dựng hai container, tạo hai bucket đúng như bản cài thật đòi, áp lược đồ PostgreSQL. Dọn hết khi bài xong, kể cả khi hỏng.
func newSite(t *testing.T) *site {
	t.Helper()
	if _, err := os.Stat(abs(t, "deploy/lab/certs/s3.key")); err != nil {
		t.Fatalf("KHÔNG CHẠY: %v; chạy `scripts/lab-certs.sh --no-hint`", err)
	}
	s := &site{install: uuid.New()}
	s.project = "siem-go-recovery-" + s.install.String()[:8]
	s.s3 = s3x.Config{ //nolint:gosec // G101: khoá công khai của lab
		Region: "lab", Bucket: pgBucket,
		AccessKey: "lab-pgbackrest", SecretKey: "lab-only-s3-pgbackrest",
		CAFile: abs(t, "deploy/lab/certs/ca.crt"),
	}
	s.conf = strings.Join([]string{
		"[global]",
		"repo1-s3-endpoint=seaweedfs:8334", // tên trong mạng của Compose; chứng chỉ của lab có tên này
		"repo1-s3-region=lab",
		"repo1-s3-bucket=" + pgBucket,
		"repo1-s3-key=lab-pgbackrest",
		"repo1-s3-key-secret=lab-only-s3-pgbackrest",
		"repo1-storage-ca-file=/etc/pgbackrest/ca.crt",
		"repo1-cipher-pass=" + cipherPass,
		"",
	}, "\n")
	// scripts/lab-certs.sh để cả ca.crt ở 0600; uid 70 trong container thì phải đọc được nó.
	pem, err := os.ReadFile(s.s3.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, pem, 0o644); err != nil { //nolint:gosec // G306: chứng chỉ CA là thứ công khai
		t.Fatal(err)
	}
	s.ca = ca
	s.docker = recovery.ExecEnv(
		"RECOVERY_CA_FILE="+ca,
		"RECOVERY_PROJECT="+s.project,
		"SINGLE_POSTGRES_PASSWORD="+adminPassword, "SIEM_CLICKHOUSE_ADMIN_PASSWORD="+adminPassword, "SINGLE_PGBACKREST_CONF="+s.conf,
	)
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := s.compose(context.Background(), "logs", "--tail", "15", "--no-color", "postgres", "clickhouse")
			t.Logf("log của hai kho:\n%s", out)
		}
		if _, err := s.compose(context.Background(), "down", "--volumes", "--timeout", "2"); err != nil {
			t.Logf("dọn %s: %v", s.project, err)
		}
	})
	s.must(t, "up", "--detach", "--wait", "--wait-timeout", "120", "postgres", "seaweedfs")
	_, port, err := net.SplitHostPort(s.published(t, "seaweedfs", 8334))
	if err != nil {
		t.Fatal(err)
	}
	s.s3.Endpoint = "localhost:" + port // chứng chỉ của lab có tên này, không có 127.0.0.1
	if err := s3test.NewOwner(t, s.s3).MakeBucket(t.Context(), true); err != nil {
		t.Fatalf("tạo bucket: %v", err)
	}
	if err := s3test.NewOwner(t, s.eventStore("", "")).MakeLocked(t.Context()); err != nil {
		t.Fatalf("tạo bucket sự kiện: %v", err)
	}

	s.pg = recovery.PgBackRest{Container: s.project + "-postgres-1", Run: recovery.Exec}
	s.sandbox = recovery.Sandbox{ //nolint:gosec // G101: mật khẩu của container tạm
		File: abs(t, "internal/recovery/testdata/verify.yaml"), Project: s.project + "-verify", Password: adminPassword,
		Run: recovery.ExecEnv("SINGLE_PGBACKREST_CONF="+s.conf, "VERIFY_CA_FILE="+ca, "RECOVERY_NETWORK="+s.project+"_default",
			"VERIFY_CLICKHOUSE_PASSWORD="+adminPassword),
	}
	t.Cleanup(func() {
		if err := s.sandbox.Clean(context.Background()); err != nil {
			t.Log(err)
		}
	})
	s.dsn = fmt.Sprintf("postgres://siem_admin:%s@%s/siem?sslmode=disable", adminPassword, s.published(t, "postgres", 5432))
	passwords := map[string]logging.Secret{}
	for _, r := range pgmigrate.ServiceRoles {
		passwords[r] = "x"
	}
	if _, err := pgmigrate.Up(t.Context(), logging.Secret(s.dsn), migrations.Postgres(), passwords, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("áp lược đồ: %v", err)
	}
	s.connect(t)
	s.exec(t, "INSERT INTO siem.install (install_id, profile) VALUES ($1, 'single')", s.install.String())
	return s
}

// connect mở kết nối quản trị mới, sau khi PostgreSQL vừa lên.
func (s *site) connect(t *testing.T) {
	t.Helper()
	db, err := pgx.Connect(t.Context(), s.dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(context.Background()) })
	s.db = db
}

// compose chạy một lệnh docker compose trong dự án của bài.
func (s *site) compose(ctx context.Context, args ...string) ([]byte, error) {
	return s.docker(ctx, "docker", slices.Concat([]string{"compose", "--progress", "quiet", "--file", "testdata/compose.yaml"}, args)...)
}

// must như compose, mà lỗi thì dừng bài.
func (s *site) must(t *testing.T, args ...string) {
	t.Helper()
	if _, err := s.compose(t.Context(), args...); err != nil {
		t.Fatalf("docker compose %s: %v", args[0], err)
	}
}

// exec chạy một câu SQL trên PostgreSQL đang sống.
func (s *site) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := s.db.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// drained ép đóng đoạn WAL đang dở và chờ mọi đoạn ra khỏi máy.
func (s *site) drained(t *testing.T) recovery.WAL {
	t.Helper()
	s.exec(t, "SELECT pg_switch_wal()")
	var w recovery.WAL
	for deadline := time.Now().Add(2 * time.Minute); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		var err error
		if w, err = recovery.ReadWAL(t.Context(), s.db); err != nil {
			t.Fatal(err)
		}
		if !w.Pending && !w.Last.IsZero() {
			return w
		}
	}
	t.Fatalf("WAL chưa ra hết sau hai phút: %+v", w)
	return w
}

// abs trả đường dẫn tuyệt đối của rel trong cây mã.
func abs(t *testing.T, rel string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", rel))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// asKitError lấy kết luận về một mục của phiếu ra khỏi err.
func asKitError(err error) (*recovery.KitError, bool) { return errors.AsType[*recovery.KitError](err) }

// published trả địa chỉ trên máy này của một cổng trong container của service. Container bật lại thì Docker chọn cổng khác.
func (s *site) published(t *testing.T, service string, port int) string {
	t.Helper()
	out, err := s.compose(t.Context(), "port", service, strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// TestBackup_PointInTime: ghi A, sao lưu, ghi B, xoá nhầm cả bảng. Quay về giữa lúc ghi B và lúc xoá thì có đủ A và B. Bản dựng lại
// không đẩy WAL của nó vào kho của bản thật, và trên kho không có chữ nào đọc được.
func TestBackup_PointInTime(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	const insert = "INSERT INTO siem.reconcile_state (topic_id, partition, first_offset, verified_to) VALUES (gen_random_uuid(), $1, 0, 1)"
	s.exec(t, insert, 1)
	b, err := s.pg.Backup(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if b.Count != 1 || b.Bytes <= 0 || !strings.HasSuffix(b.Label, "F") || time.Since(b.Stop) > time.Minute {
		t.Errorf("bản sao lưu %+v", b)
	}
	// pgBackRest giữ giờ xong của bản sao lưu tới giây. Quay về một lúc trong chính giây đó thì nó không tìm ra bản nào đủ cũ.
	time.Sleep(time.Until(b.Stop.Add(2 * time.Second)))
	s.exec(t, insert, 2)
	var between time.Time
	if err := s.db.QueryRow(t.Context(), "SELECT clock_timestamp()").Scan(&between); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	s.exec(t, "DROP TABLE siem.reconcile_state")
	s.drained(t)

	if err := s.sandbox.RestorePostgres(t.Context(), between); err != nil {
		t.Fatal(err)
	}
	got, err := s.sandbox.SQL(t.Context(), "SELECT string_agg(partition::text, ',' ORDER BY partition), current_setting('archive_mode') FROM siem.reconcile_state")
	if err != nil {
		t.Fatal(err)
	}
	if got != "1,2|off" {
		t.Errorf("khôi phục ra %q, muốn đủ hai dòng và archive_mode tắt", got)
	}

	store, err := s3x.New(s.s3)
	if err != nil {
		t.Fatal(err)
	}
	files := 0
	for v, err := range store.Versions(t.Context(), "") {
		if err != nil {
			t.Fatal(err)
		}
		// Hai loại tệp này là INI, nên quên bật mã hoá thì phần [backrest] đọc được bằng mắt.
		if v.Deleted || !strings.HasSuffix(v.Key, "backup.info") && !strings.HasSuffix(v.Key, "archive.info") {
			continue
		}
		files++
		body, err := store.Get(t.Context(), v.Key, v.ID)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(body)
		if err := errors.Join(err, body.Close()); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte("backrest")) || len(raw) == 0 {
			t.Errorf("%s đọc được mà không cần khoá", v.Key)
		}
	}
	if files == 0 {
		t.Error("kho sao lưu trống: pgBackRest ghi đi đâu?")
	}
}

// TestBackup_StoreDown: kho đối tượng chết trong lúc PostgreSQL vẫn ghi. WAL dồn lại và thấy được, việc canh báo đúng mức; kho sống
// lại thì chuỗi WAL liền, chứng minh bằng một lần khôi phục đi qua cả đoạn đứt.
func TestBackup_StoreDown(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	if _, err := s.pg.Backup(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.drained(t)

	down := 20 * time.Second // RECOVERY_DOWNTIME=15m là đúng con số của ticket
	if v := os.Getenv("RECOVERY_DOWNTIME"); v != "" {
		var err error
		if down, err = time.ParseDuration(v); err != nil {
			t.Fatalf("RECOVERY_DOWNTIME: %v", err)
		}
	}
	s.must(t, "stop", "--timeout", "2", "seaweedfs")
	rows := 0
	for deadline := time.Now().Add(down); time.Now().Before(deadline); time.Sleep(time.Second) {
		rows++
		s.exec(t, "INSERT INTO siem.reconcile_dlq (topic_id, partition, read_to) VALUES (gen_random_uuid(), $1, 0)", rows)
		s.exec(t, "SELECT pg_switch_wal()")
	}
	w, err := recovery.ReadWAL(t.Context(), s.db)
	if err != nil {
		t.Fatal(err)
	}
	if !w.On || !w.Pending || w.Age < down/2 {
		t.Errorf("kho chết %s: %+v, muốn thấy WAL đang chờ", down, w)
	}

	s.must(t, "up", "--detach", "--wait", "seaweedfs")
	if w := s.drained(t); w.Age > 2*time.Minute {
		t.Errorf("kho sống lại: %+v", w)
	}
	if err := s.sandbox.RestorePostgres(t.Context(), time.Time{}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.sandbox.SQL(t.Context(), "SELECT count(*) FROM siem.reconcile_dlq"); err != nil || got != strconv.Itoa(rows) {
		t.Errorf("khôi phục ra %s dòng (%v), muốn đủ %d dòng ghi trong lúc kho chết", got, err, rows)
	}
}

// TestBackup_IdleIsNotLate: database không ai ghi thì lần đẩy cuối già đi mãi. Đó không phải là trễ, và không được báo oan. Ghi một
// dòng thì đoạn mới tự ra trong hạn của archive_timeout.
func TestBackup_IdleIsNotLate(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	if _, err := s.pg.Backup(t.Context()); err != nil {
		t.Fatal(err)
	}
	first := s.drained(t)
	time.Sleep(8 * time.Second) // bốn lần archive_timeout của bài
	idle, err := recovery.ReadWAL(t.Context(), s.db)
	if err != nil {
		t.Fatal(err)
	}
	if idle.Pending || idle.Age < 5*time.Second {
		t.Errorf("để yên: %+v, muốn không còn gì chờ và lần cuối già đi", idle)
	}
	idle.Age = 3 * time.Hour
	if p := idle.Problems(); len(p) != 0 {
		t.Errorf("không ai ghi suốt ba giờ mà báo %+v", p)
	}
	s.exec(t, "INSERT INTO siem.reconcile_dlq (topic_id, partition, read_to) VALUES (gen_random_uuid(), 0, 0)")
	time.Sleep(4 * time.Second)
	if w := s.drained(t); !w.Last.After(first.Last) {
		t.Errorf("sau khi ghi: lần đẩy cuối vẫn là %s", w.Last)
	}

	// Kết quả sao lưu nằm trong job_state, và một lần hỏng không che mất bản tốt gần nhất.
	b := recovery.Backup{Label: "20261225-120000F", Count: 3}
	if err := recovery.RecordBackup(t.Context(), s.db, b, nil); err != nil {
		t.Fatal(err)
	}
	if err := recovery.RecordBackup(t.Context(), s.db, recovery.Backup{}, context.DeadlineExceeded); err != nil {
		t.Fatal(err)
	}
	st, err := lease.ReadStatus(t.Context(), s.db, recovery.BackupJobName)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := recovery.ReadBackup(st); !ok || got.Label != b.Label || st.LastError == "" {
		t.Errorf("sau một lần tốt rồi một lần hỏng: %+v, lỗi %q", got, st.LastError)
	}

	// Phiếu chưa kiểm thì câu đó phải là dòng đầu tiên; một lần không đạt vẫn là chưa kiểm; đạt rồi thì thôi nhắc.
	status := func() string {
		var out bytes.Buffer
		if err := siemctl.Run(t.Context(), []string{"backup", "status"}, []string{"SIEM_POSTGRES_ADMIN_DSN=" + s.dsn}, siemctl.Stdin{}, &out, io.Discard); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	for _, step := range []struct {
		name   string
		record func() error
		nags   bool
	}{
		{"chưa kiểm lần nào", func() error { return nil }, true},
		{"kiểm mà không đạt", func() error { return recovery.RecordKit(t.Context(), s.db, errors.New("mục 4 sai")) }, true},
		{"đã đạt", func() error { return recovery.RecordKit(t.Context(), s.db, nil) }, false},
	} {
		if err := step.record(); err != nil {
			t.Fatal(err)
		}
		if out := status(); strings.HasPrefix(out, "PHIẾU KHÔI PHỤC CHƯA ĐƯỢC KIỂM") != step.nags {
			t.Errorf("%s, `backup status` in:\n%s", step.name, out)
		}
	}
}
