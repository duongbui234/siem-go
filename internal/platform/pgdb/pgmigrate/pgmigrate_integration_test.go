//go:build integration

package pgmigrate_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb/pgmigrate"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/migrations"
)

// Seam: pgmigrate trên PostgreSQL lab, database tên ngẫu nhiên. Role là của
// cả cụm và dùng mật khẩu công khai của lab. Không t.Parallel: hai bootstrap cùng ALTER ROLE một
// role thì PostgreSQL có thể báo "tuple concurrently updated"; gói test khác chạy cùng lúc thì
// chờ nhau bằng testkit.LockPostgresRoles.

const labPassword = testkit.PostgresServicePassword

var discard = slog.New(slog.DiscardHandler)

// passwords trả mật khẩu lab cho mọi role ứng dụng mà Up đòi.
func passwords() map[string]logging.Secret {
	return map[string]logging.Secret{"siem_app": labPassword}
}

// siemFiles trả các tệp của schema siem theo thứ tự phiên bản, đọc từ chính bộ nhúng: tệp mới tự có mặt
// trong mọi bài ở đây. Tệp thứ n phải mang số n, vì các bài coi vị trí là phiên bản.
func siemFiles(t *testing.T) []string {
	t.Helper()
	names, err := fs.Glob(migrations.Postgres(), "siem/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range names {
		if !strings.HasPrefix(name, fmt.Sprintf("siem/%05d_", i+1)) {
			t.Fatalf("tệp migration thứ %d là %s: số phiên bản bị nhảy", i+1, name)
		}
	}
	return names
}

// upTo trả bộ migration chỉ gồm bootstrap.sql và n tệp đầu của schema siem, để dựng database ở
// đúng phiên bản n mà pgmigrate không có lệnh "up tới phiên bản".
func upTo(t *testing.T, n int) fstest.MapFS {
	t.Helper()
	out := fstest.MapFS{}
	for _, name := range append([]string{"bootstrap.sql"}, siemFiles(t)[:n]...) {
		b, err := fs.ReadFile(migrations.Postgres(), name)
		if err != nil {
			t.Fatalf("đọc %s: %v", name, err)
		}
		out[name] = &fstest.MapFile{Data: b}
	}
	return out
}

// TestUpTwiceDownUp: chạy lại từng tệp lần hai ngay sau lần đầu, xuống từng bước, lên
// lại trên database rỗng. Chạy lại một tệp cũ sau khi tệp mới đã đổi lược đồ thì không phải tình
// huống có thật: goose chạy mỗi tệp và ghi phiên bản trong cùng một giao dịch.
func TestUpTwiceDownUp(t *testing.T) {
	dsn, _ := testkit.PostgresDatabase(t)
	testkit.LockPostgresRoles(t)
	ctx := t.Context()
	fsys := migrations.Postgres()
	files := siemFiles(t)
	want := map[string]int64{"siem": int64(len(files))}

	conn := connect(t, dsn)
	for n := 1; n <= len(files); n++ {
		if _, err := pgmigrate.Up(ctx, dsn, upTo(t, n), passwords(), discard); err != nil {
			t.Fatalf("Up tới %s: %v", files[n-1], err)
		}
		// Xoá dấu phiên bản để goose chạy lại đúng tệp cuối.
		if _, err := conn.Exec(ctx, "DELETE FROM siem.goose_db_version WHERE version_id = $1", n); err != nil {
			t.Fatalf("xoá phiên bản %d: %v", n, err)
		}
		if _, err := pgmigrate.Up(ctx, dsn, upTo(t, n), passwords(), discard); err != nil {
			t.Fatalf("chạy lại %s: %v", files[n-1], err)
		}
	}
	got, err := pgmigrate.Up(ctx, dsn, fsys, passwords(), discard)
	if err != nil {
		t.Fatalf("Up bộ thật: %v", err)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("phiên bản sau Up (-muốn +nhận):\n%s", diff)
	}

	got, err = pgmigrate.Down(ctx, dsn, fsys, discard)
	if err != nil {
		t.Fatalf("Down: %v", err)
	}
	if diff := cmp.Diff(map[string]int64{"siem": want["siem"] - 1}, got); diff != "" {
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

// TestMigration00004_RefusesOldAlerts: bảng cảnh báo cũ còn dòng nào thì 00004 từ chối chạy, không
// xoá mất; bảng cũ và dòng của nó còn nguyên, và chạy được sau khi người vận hành dọn.
func TestMigration00004_RefusesOldAlerts(t *testing.T) {
	dsn, _ := testkit.PostgresDatabase(t)
	testkit.LockPostgresRoles(t)
	ctx := t.Context()
	if _, err := pgmigrate.Up(ctx, dsn, upTo(t, 3), passwords(), discard); err != nil {
		t.Fatalf("Up tới 3: %v", err)
	}
	conn := connect(t, dsn)
	if _, err := conn.Exec(ctx, `INSERT INTO siem.alerts (alert_id, rule_id, rule_version, rule_name, origin, severity,
		entity_key, window_start, first_event_time, last_event_time, event_count, detected_at)
		VALUES (repeat('a', 64), 'r', 1, 'r', 'scheduled_rule', 3, 'ip:45.9.1.2', now(), now(), now(), 1, now())`); err != nil {
		t.Fatalf("ghi một cảnh báo cũ: %v", err)
	}

	_, err := pgmigrate.Up(ctx, dsn, migrations.Postgres(), passwords(), discard)
	if err == nil || !strings.Contains(err.Error(), "siem.alerts holds rows") {
		t.Fatalf("Up trên bảng cũ có dòng = %v, muốn từ chối", err)
	}
	var rows int
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM siem.alerts WHERE origin = 'scheduled_rule'").Scan(&rows); err != nil || rows != 1 {
		t.Errorf("bảng cũ sau khi từ chối: %d dòng, %v; muốn còn 1", rows, err)
	}

	if _, err := conn.Exec(ctx, "DELETE FROM siem.alert_signals; DELETE FROM siem.alerts"); err != nil {
		t.Fatalf("dọn bảng cũ: %v", err)
	}
	got, err := pgmigrate.Up(ctx, dsn, migrations.Postgres(), passwords(), discard)
	if want := int64(len(siemFiles(t))); err != nil || got["siem"] != want {
		t.Errorf("Up sau khi dọn = %v, %v; muốn phiên bản %d", got, err, want)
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
		{stmt: "DELETE FROM siem.alerts WHERE false", denied: true},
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
