//go:build integration

package pgmigrate_test

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb/pgmigrate"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/migrations"
)

// Seam: pgmigrate trên PostgreSQL lab (LLD 06-13 mục 8.1), database tên ngẫu nhiên. Role là của
// cả cụm và dùng mật khẩu công khai của lab. Không t.Parallel: hai bootstrap cùng ALTER ROLE một
// role thì PostgreSQL có thể báo "tuple concurrently updated"; gói test khác chạy cùng lúc thì
// chờ nhau bằng testkit.LockPostgresRoles.

const labPassword = testkit.PostgresServicePassword

var discard = slog.New(slog.DiscardHandler)

// passwords trả mật khẩu lab cho mọi role ứng dụng mà Up đòi.
func passwords() map[string]logging.Secret {
	return map[string]logging.Secret{"siem_app": labPassword}
}

// TestUpTwiceDownUp: lên, chạy lại từng tệp lần hai, xuống từng bước, lên lại trên database rỗng.
func TestUpTwiceDownUp(t *testing.T) {
	dsn, _ := testkit.PostgresDatabase(t)
	testkit.LockPostgresRoles(t)
	ctx := t.Context()
	fsys := migrations.Postgres()
	want := map[string]int64{"siem": 3}

	got, err := pgmigrate.Up(ctx, dsn, fsys, passwords(), discard)
	if err != nil {
		t.Fatalf("Up lần 1: %v", err)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("phiên bản sau Up (-muốn +nhận):\n%s", diff)
	}

	// Mỗi tệp chạy hai lần không lỗi (06-1 mục 8): xoá dấu phiên bản để goose chạy lại tệp.
	conn := connect(t, dsn)
	if _, err := conn.Exec(ctx, "DELETE FROM siem.goose_db_version WHERE version_id > 0"); err != nil {
		t.Fatalf("xoá phiên bản: %v", err)
	}
	if _, err := pgmigrate.Up(ctx, dsn, fsys, passwords(), discard); err != nil {
		t.Fatalf("Up lần 2 (chạy lại mọi tệp): %v", err)
	}

	got, err = pgmigrate.Down(ctx, dsn, fsys, discard)
	if err != nil {
		t.Fatalf("Down: %v", err)
	}
	if diff := cmp.Diff(map[string]int64{"siem": 2}, got); diff != "" {
		t.Errorf("phiên bản sau Down (-muốn +nhận):\n%s", diff)
	}
	// Mỗi lần Down gỡ một phiên bản: gỡ tới khi về 0, và gỡ tiếp khi đã ở 0 không lỗi.
	for range want["siem"] {
		if got, err = pgmigrate.Down(ctx, dsn, fsys, discard); err != nil {
			t.Fatalf("Down tiếp: %v", err)
		}
	}
	if diff := cmp.Diff(map[string]int64{"siem": 0}, got); diff != "" {
		t.Errorf("phiên bản khi gỡ hết (-muốn +nhận):\n%s", diff)
	}
	got, err = pgmigrate.Up(ctx, dsn, fsys, passwords(), discard)
	if err != nil {
		t.Fatalf("Up sau Down: %v", err)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("phiên bản sau Up lại (-muốn +nhận):\n%s", diff)
	}
}

// TestAppRole_CannotChangeSchema_T12: siem_app đọc ghi dữ liệu nhưng không tạo, sửa hay xoá được
// bảng, không đụng bảng phiên bản, và không đổi được mã hay kiểu cài (ADR-0016). Ứng dụng bị chiếm
// thì phá được dữ liệu, không phá được lược đồ và danh tính bản cài.
func TestAppRole_CannotChangeSchema_T12(t *testing.T) {
	dsn, _ := testkit.PostgresDatabase(t)
	testkit.LockPostgresRoles(t)
	ctx := t.Context()
	if _, err := pgmigrate.Up(ctx, dsn, migrations.Postgres(), passwords(), discard); err != nil {
		t.Fatalf("Up: %v", err)
	}
	admin := connect(t, dsn)
	if _, err := admin.Exec(ctx, "INSERT INTO siem.install (install_id, profile) VALUES (gen_random_uuid(), 'cluster')"); err != nil {
		t.Fatalf("ghi siem.install bằng quản trị: %v", err)
	}
	app := connect(t, testkit.PostgresDSNAs(t, dsn, "siem_app", labPassword))

	const denied = "42501" // insufficient_privilege
	tests := []struct {
		stmt   string
		denied bool
	}{
		{stmt: "SELECT install_id, profile FROM siem.install"},
		{stmt: "SELECT * FROM siem.alerts"},
		{stmt: "DELETE FROM siem.alerts WHERE false"},
		{stmt: "UPDATE siem.install SET profile = 'single'", denied: true},
		{stmt: "DELETE FROM siem.install", denied: true},
		{stmt: "INSERT INTO siem.install (install_id, profile) VALUES (gen_random_uuid(), 'lab')", denied: true},
		{stmt: "CREATE TABLE siem.probe (x int)", denied: true},
		{stmt: "CREATE TABLE public.probe (x int)", denied: true},
		{stmt: "CREATE SCHEMA probe", denied: true},
		{stmt: "ALTER TABLE siem.alerts ADD COLUMN x int", denied: true},
		{stmt: "DROP TABLE siem.alerts", denied: true},
		{stmt: "TRUNCATE siem.alerts", denied: true},
		{stmt: "DELETE FROM siem.goose_db_version", denied: true},
	}
	for _, tt := range tests {
		_, err := app.Exec(ctx, tt.stmt)
		var pgErr *pgconn.PgError
		switch {
		case !tt.denied && err != nil:
			t.Errorf("siem_app: %s: %v, muốn chạy được", tt.stmt, err)
		case tt.denied && (!errors.As(err, &pgErr) || pgErr.Code != denied):
			t.Errorf("siem_app: %s: lỗi %v, muốn SQLSTATE %s", tt.stmt, err, denied)
		}
	}
}

// connect mở một kết nối tới dsn và đóng nó khi test xong.
func connect(t *testing.T, dsn logging.Secret) *pgx.Conn {
	t.Helper()
	c, err := pgx.Connect(t.Context(), dsn.Reveal())
	if err != nil {
		t.Fatalf("kết nối: %v", err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}
