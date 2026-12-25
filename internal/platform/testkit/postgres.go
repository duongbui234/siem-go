package testkit

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb/pgmigrate"
	"github.com/duongbui234/siem-go/migrations"
)

// PostgresServicePassword là mật khẩu của role siem_app trên lab. Role thuộc cả cụm nên mọi
// test và `make migrate` phải đặt cùng một giá trị, nếu không test này khoá test kia ra ngoài.
const PostgresServicePassword = logging.Secret("lab-only-postgres")

// rolesLock là khoá advisory quanh bootstrap.sql: ALTER ROLE cùng một role từ hai phiên thì
// PostgreSQL báo "tuple concurrently updated", mà `go test ./...` chạy các gói song song.
const rolesLock = 0x51E3_0001

// rolesWait là hạn xếp hàng chờ rolesLock. Mỗi người giữ khoá một hai giây, và hàng chục bài thử song song
// cùng đứng đợi, nên hạn của một bước dựng thường (setupTimeout) là quá ngắn: bài đỏ mà không có gì hỏng.
const rolesWait = 3 * time.Minute

// LockPostgresRoles giữ quyền chạy bootstrap role PostgreSQL trên lab tới khi unlock được gọi
// hoặc test kết thúc. Khoá lấy ở database siem dùng chung, vì khoá advisory chỉ có phạm vi một
// database còn mỗi test có database riêng.
func LockPostgresRoles(t testing.TB) (unlock func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), rolesWait)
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
// PostgresDSNAs(t, dsn, "siem_app", PostgresServicePassword).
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

// InstallPostgres ghi danh tính bản cài (mã InstallID, kiểu lab) vào database đã migrate, như
// `siemctl migrate up` làm, và trả nó để test đưa vào cấu hình của dịch vụ.
func InstallPostgres(t testing.TB, admin logging.Secret) install.Identity {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), setupTimeout)
	defer cancel()
	conn, err := pgx.Connect(ctx, admin.Reveal())
	if err != nil {
		t.Fatalf("testkit.InstallPostgres: kết nối: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	id := install.Identity{ID: InstallID, Profile: install.Lab}
	if err := install.Save(ctx, conn, id); err != nil {
		t.Fatalf("testkit.InstallPostgres: %v", err)
	}
	return id
}
