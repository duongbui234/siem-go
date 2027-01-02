//go:build integration

package live_test

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/live"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// database mở pool một kết nối bằng role, như tiến trình thật.
func database(t *testing.T, admin logging.Secret, role string) *pgxpool.Pool {
	t.Helper()
	dsn := admin
	if role != "" {
		dsn = testkit.PostgresDSNAs(t, admin, role, testkit.PostgresServicePassword)
	}
	pool, err := pgdb.NewPool(t.Context(), dsn, pgdb.MaxConns(1))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// running là một Counter đang chạy; stop huỷ ctx và chờ Run về.
type running struct {
	*live.Counter
	id   uuid.UUID
	stop func()
}

// run bật một Counter trên PostgreSQL thật. Lúc bài xong thì nó đã dừng.
func run(t *testing.T, admin logging.Secret, install uuid.UUID, name string, ts ...live.Target) *running {
	t.Helper()
	id := uuid.New()
	c, err := live.New(live.Config{Install: install, ID: id, Name: name, Targets: ts}, database(t, admin, "siem_app"),
		slog.New(slog.NewTextHandler(t.Output(), nil)), prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := c.Run(ctx); err != nil {
			t.Errorf("Run = %v, muốn nil", err)
		}
	}()
	r := &running{Counter: c, id: id, stop: func() { cancel(); <-done }}
	t.Cleanup(r.stop)
	return r
}

// waitFor hỏi lại tới khi ok, lâu nhất 10 giây: hai nhịp.
func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("quá 10 giây mà chưa: %s", what)
		}
	}
}

// TestLive_Postgres: câu SQL thật dưới role thật. Thuật toán giảm muộn thì các bài synctest thử; ở đây không chờ hết hạn nhịp nào,
// dòng cũ được đẩy lùi bằng tay.
func TestLive_Postgres(t *testing.T) {
	t.Parallel()
	admin := testkit.MigratedPostgres(t)
	install := testkit.InstallPostgres(t, admin).ID
	db, api := database(t, admin, ""), database(t, admin, "siem_api")
	count := func(where string) (n int) {
		t.Helper()
		if err := db.QueryRow(t.Context(), "SELECT count(*) FROM siem.instances WHERE "+where).Scan(&n); err != nil { //nolint:gosec // G202: điều kiện là hằng của bài
			t.Fatal(err)
		}
		return n
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Năm dòng có sẵn: hai bản đã chết mà chưa quá một giờ, một dòng quá một giờ, một dòng ở tương lai, và lần chạy trước của "all".
	exec(`INSERT INTO siem.instances (instance_id, target, name, last_seen) VALUES
		(gen_random_uuid(), 'ingest', 'chet', now() - interval '16 seconds'),
		(gen_random_uuid(), 'jobs', 'chet', now() - interval '59 minutes'),
		(gen_random_uuid(), 'ingest', 'cu', now() - interval '61 minutes'),
		(gen_random_uuid(), 'ingest', 'tuong-lai', now() + interval '10 minutes'),
		(gen_random_uuid(), 'ingest', 'all', now())`)

	all := run(t, admin, install, "all", live.Ingest, live.Normalizer, live.Jobs)
	waitFor(t, "ghi nhịp đầu", func() bool { return count("name = 'all'") == 3 })
	if n := count("name = 'cu'"); n != 0 {
		t.Errorf("dòng quá một giờ còn %d", n)
	}
	if n := count("name = 'chet'"); n != 2 {
		t.Errorf("còn %d dòng của bản vừa chết, muốn 2: người vận hành cần thấy chúng", n)
	}
	// Một bản mỗi loại: không đếm lần chạy trước cùng tên, bản đã chết hay dòng ở tương lai.
	if i, n, j := all.Live(live.Ingest), all.Live(live.Normalizer), all.Live(live.Jobs); i != 1 || n != 1 || j != 1 {
		t.Errorf("-target=all đếm ingest %d, normalizer %d, jobs %d; muốn mỗi loại 1", i, n, j)
	}

	second := run(t, admin, install, "hai", live.Ingest)
	waitFor(t, "hai bản thấy nhau", func() bool { return all.Live(live.Ingest) == 2 && second.Live(live.Ingest) == 2 })
	if n, err := live.ReadIngests(t.Context(), api); err != nil || n != 2 {
		t.Errorf("ReadIngests bằng siem_api = %d, %v; muốn 2", n, err)
	}
	if n := count("name = 'hai' AND last_seen >= started_at"); n != 1 {
		t.Errorf("bản thứ hai có %d dòng, muốn 1", n)
	}

	second.Leave()
	waitFor(t, "bản tắt êm xoá dòng của nó", func() bool { return count("name = 'hai'") == 0 })
	if n := count("name = 'all'"); n != 3 {
		t.Errorf("bản tắt êm xoá cả dòng của bản khác: còn %d, muốn 3", n)
	}
	all.stop()
	if n := count("name = 'all'"); n != 0 {
		t.Errorf("ctx huỷ mà không ai gọi Leave: còn %d dòng, muốn 0", n)
	}
}

// TestLive_ForeignDatabase: postgres.dsn trỏ nhầm sang bản cài khác thì không ghi gì vào đó, vì mỗi dòng làm bên kia đếm dư một
// bản.
func TestLive_ForeignDatabase(t *testing.T) {
	t.Parallel()
	admin := testkit.MigratedPostgres(t)
	testkit.InstallPostgres(t, admin)
	db := database(t, admin, "")
	c := run(t, admin, uuid.New(), "nham", live.Ingest)
	time.Sleep(500 * time.Millisecond) // nhịp đầu chạy ngay khi bật
	c.stop()
	var n int
	if err := db.QueryRow(t.Context(), "SELECT count(*) FROM siem.instances").Scan(&n); err != nil || n != 0 {
		t.Errorf("database của bản cài khác có %d dòng, %v; muốn 0", n, err)
	}
}

// TestLive_Roles_T05: siem_app ghi nhịp nhưng không đổi được tên hay target của dòng nào; siem_api, role của tiến trình mở ra
// người dùng, chỉ đọc.
func TestLive_Roles_T05(t *testing.T) {
	t.Parallel()
	admin := testkit.MigratedPostgres(t)
	insert := "INSERT INTO siem.instances (instance_id, target, name) VALUES (gen_random_uuid(), 'ingest', 'x')"
	for _, tc := range []struct {
		role, stmt string
		allowed    bool
	}{
		{"siem_app", insert, true},
		{"siem_app", "UPDATE siem.instances SET last_seen = now()", true},
		{"siem_app", "DELETE FROM siem.instances WHERE false", true},
		{"siem_app", "UPDATE siem.instances SET name = 'y' WHERE false", false},
		{"siem_app", "UPDATE siem.instances SET target = 'jobs' WHERE false", false},
		{"siem_app", "TRUNCATE siem.instances", false},
		{"siem_api", "SELECT * FROM siem.instances", true},
		{"siem_api", insert, false},
		{"siem_api", "UPDATE siem.instances SET last_seen = now() WHERE false", false},
		{"siem_api", "DELETE FROM siem.instances WHERE false", false},
	} {
		_, err := database(t, admin, tc.role).Exec(t.Context(), tc.stmt)
		pgErr, isPg := errors.AsType[*pgconn.PgError](err)
		if tc.allowed && err != nil || !tc.allowed && (!isPg || pgErr.Code != "42501") {
			t.Errorf("%s: %s: %v, được phép = %v", tc.role, tc.stmt, err, tc.allowed)
		}
	}
}
