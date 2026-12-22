package testkit

import (
	"context"
	"log/slog"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/mini-siem/internal/platform/logging"
	"github.com/duongbui234/mini-siem/internal/platform/pgdb/pgmigrate"
	"github.com/duongbui234/mini-siem/migrations"
)

// PostgresServicePassword là mật khẩu mọi role svc_<schema> trên lab. Role thuộc cả cụm nên mọi
// test và `make migrate` phải đặt cùng một giá trị, nếu không test này khoá test kia ra ngoài.
const PostgresServicePassword = logging.Secret("lab-only-postgres")

// rolesLock là khoá advisory quanh bootstrap.sql: ALTER ROLE cùng một role từ hai phiên thì
// PostgreSQL báo "tuple concurrently updated", mà `go test ./...` chạy các gói song song.
const rolesLock = 0x51E3_0001

// LockPostgresRoles giữ quyền chạy bootstrap role PostgreSQL trên lab tới khi unlock được gọi
// hoặc test kết thúc. Khoá lấy ở database siem dùng chung, vì khoá advisory chỉ có phạm vi một
// database còn mỗi test có database riêng.
func LockPostgresRoles(t testing.TB) (unlock func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), setupTimeout)
	defer cancel()
	conn, err := pgx.Connect(ctx, PostgresDSN().Reveal())
	if err != nil {
		t.Fatalf("testkit.LockPostgresRoles: kết nối: %v (%s)", err, labHint)
	}
	// Đóng kết nối là nhả khoá; đóng lần hai vô hại.
	unlock = func() { _ = conn.Close(context.Background()) }
	t.Cleanup(unlock)
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", int64(rolesLock)); err != nil {
		t.Fatalf("testkit.LockPostgresRoles: %v", err)
	}
	return unlock
}

// MigratedPostgres tạo database tên ngẫu nhiên đã áp mọi migration của migrations/postgres, và
// trả DSN quản trị của nó. Test của một dịch vụ kết nối bằng đúng role của dịch vụ đó:
// PostgresDSNAs(t, dsn, "svc_alertcase", PostgresServicePassword).
func MigratedPostgres(t testing.TB) logging.Secret {
	t.Helper()
	dsn, _ := PostgresDatabase(t)
	unlock := LockPostgresRoles(t)
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), setupTimeout)
	defer cancel()
	passwords := map[string]logging.Secret{}
	for _, r := range pgmigrate.ServiceRoles {
		passwords[r] = PostgresServicePassword
	}
	if _, err := pgmigrate.Up(ctx, dsn, migrations.Postgres(), passwords, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("testkit.MigratedPostgres: %v", err)
	}
	return dsn
}
