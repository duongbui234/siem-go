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
	return map[string]logging.Secret{"siem_app": labPassword, "siem_api": labPassword}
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
		expectPrivilege(t, app, "siem_app", tt.stmt, !tt.denied)
	}
}

// denied là SQLSTATE insufficient_privilege: PostgreSQL từ chối vì role không có quyền.
const denied = "42501"

// expectPrivilege chạy stmt bằng conn (đã đăng nhập bằng role) và so với quyền mong đợi: allowed thì
// lệnh phải chạy được, không thì phải bị từ chối vì thiếu quyền. Lỗi khác (sai cú pháp, sai cột) cũng
// làm bài đỏ, nên một câu viết sai không thể "đạt" nhầm ở nhánh bị từ chối.
func expectPrivilege(t *testing.T, conn *pgx.Conn, role, stmt string, allowed bool) {
	t.Helper()
	_, err := conn.Exec(t.Context(), stmt)
	var pgErr *pgconn.PgError
	switch {
	case allowed && err != nil:
		t.Errorf("%s: %s: %v, muốn chạy được", role, stmt, err)
	case !allowed && (!errors.As(err, &pgErr) || pgErr.Code != denied):
		t.Errorf("%s: %s: lỗi %v, muốn SQLSTATE %s", role, stmt, err, denied)
	}
}

// TestRoles_NewTableHasNoGrants_T05: bảng và sequence mà siem_migrate tạo thêm không tự cấp quyền cho
// role dịch vụ nào (ADR-0046). Migration tạo bảng mới phải viết ra từng GRANT; quên thì target lỗi ngay
// ở lab, thay vì một bảng người dùng hay nhật ký kiểm toán lặng lẽ ghi được từ tiến trình bị chiếm.
func TestRoles_NewTableHasNoGrants_T05(t *testing.T) {
	dsn, _ := testkit.PostgresDatabase(t)
	testkit.LockPostgresRoles(t)
	ctx := t.Context()
	if _, err := pgmigrate.Up(ctx, dsn, migrations.Postgres(), passwords(), discard); err != nil {
		t.Fatalf("Up: %v", err)
	}
	admin := connect(t, dsn)
	// Tạo đúng như một migration tạo: đã SET ROLE siem_migrate.
	if _, err := admin.Exec(ctx, `SET ROLE siem_migrate;
		CREATE TABLE siem.probe (x int);
		CREATE SEQUENCE siem.probe_seq;
		RESET ROLE`); err != nil {
		t.Fatalf("tạo bảng thử: %v", err)
	}
	for _, role := range pgmigrate.ServiceRoles {
		conn := connect(t, testkit.PostgresDSNAs(t, dsn, role, labPassword))
		for _, stmt := range []string{
			"SELECT * FROM siem.probe",
			"INSERT INTO siem.probe VALUES (1)",
			"UPDATE siem.probe SET x = 1",
			"DELETE FROM siem.probe",
			"SELECT nextval('siem.probe_seq')",
		} {
			expectPrivilege(t, conn, role, stmt, false)
		}
	}
}

// TestRoles_APIOnlyTriages_T05: siem_api, role của target api, đọc được cảnh báo và danh tính bản cài
// và đổi được đúng các cột của việc nhận và đóng. Nó không sửa được nội dung cảnh báo, không tạo hay
// xoá được cảnh báo, không đụng được bảng của việc khác (ADR-0046). Đóng cảnh báo thật bằng role này
// được thử qua REST ở gói api.
func TestRoles_APIOnlyTriages_T05(t *testing.T) {
	dsn, _ := testkit.PostgresDatabase(t)
	testkit.LockPostgresRoles(t)
	ctx := t.Context()
	if _, err := pgmigrate.Up(ctx, dsn, migrations.Postgres(), passwords(), discard); err != nil {
		t.Fatalf("Up: %v", err)
	}
	api := connect(t, testkit.PostgresDSNAs(t, dsn, "siem_api", labPassword))
	tests := []struct {
		stmt    string
		allowed bool
	}{
		{stmt: "SELECT install_id, profile FROM siem.install", allowed: true},
		{stmt: "SELECT * FROM siem.alerts", allowed: true},
		{stmt: "UPDATE siem.alerts SET status = 'acknowledged', acknowledged_at = now(), updated_at = now() WHERE false", allowed: true},
		{stmt: "UPDATE siem.alerts SET status = 'closed', verdict = 'benign', note = 'x', closed_at = now(), updated_at = now() WHERE false", allowed: true},
		{stmt: "UPDATE siem.alerts SET event_count = 1 WHERE false"},
		{stmt: "UPDATE siem.alerts SET source_ids = '{x}' WHERE false"},
		{stmt: "INSERT INTO siem.alerts SELECT * FROM siem.alerts WHERE false"},
		{stmt: "DELETE FROM siem.alerts WHERE false"},
		{stmt: "TRUNCATE siem.alerts"},
		{stmt: "UPDATE siem.install SET profile = 'single'"},
		// Nguồn và token (ADR-0046): đọc, thêm, sửa đúng vài cột; không xoá, không đổi tên nguồn hay chủ của token.
		{stmt: "SELECT * FROM siem.sources", allowed: true},
		{stmt: "UPDATE siem.sources SET parser = 'x', timezone = 'UTC', storage_class = 0, silent_after = NULL WHERE false", allowed: true},
		{stmt: "UPDATE siem.sources SET source_id = 'x' WHERE false"},
		{stmt: "DELETE FROM siem.sources WHERE false"},
		{stmt: "UPDATE siem.source_identities SET revoked_at = now() WHERE false", allowed: true},
		{stmt: "UPDATE siem.source_identities SET source_id = 'x' WHERE false"},
		{stmt: "DELETE FROM siem.source_identities WHERE false"},
		{stmt: "UPDATE siem.storage_classes SET retention_days = 7 WHERE false"},
		{stmt: "UPDATE siem.config_versions SET confirmed = 0 WHERE false"},
		{stmt: "SELECT * FROM siem.source_stats", allowed: true},
		{stmt: "DELETE FROM siem.source_stats WHERE false"},
		// Nhịp sống của các bản (00061): đọc để nói hạn mức chia cho mấy, không ghi.
		{stmt: "SELECT * FROM siem.instances", allowed: true},
		{stmt: "DELETE FROM siem.instances WHERE false"},
		{stmt: "SELECT * FROM siem.notify_channels"},
		// Người, vai trò và khoá (00034): tạo được, sửa đúng vài cột, không xoá, không đổi tên hay mã.
		{stmt: "INSERT INTO siem.users SELECT * FROM siem.users WHERE false", allowed: true},
		{stmt: "UPDATE siem.users SET role_id = 'viewer', disabled_at = now(), must_change_password = true, password_expires_at = now() WHERE false", allowed: true},
		{stmt: "UPDATE siem.users SET login = 'x' WHERE false"},
		{stmt: "DELETE FROM siem.users WHERE false"},
		{stmt: "INSERT INTO siem.roles SELECT * FROM siem.roles WHERE false", allowed: true},
		{stmt: "UPDATE siem.roles SET permissions = '{}', source_ids = NULL WHERE false", allowed: true},
		{stmt: "UPDATE siem.roles SET builtin = true WHERE false"},
		{stmt: "DELETE FROM siem.roles WHERE false"},
		{stmt: "INSERT INTO siem.api_keys SELECT * FROM siem.api_keys WHERE false", allowed: true},
		{stmt: "UPDATE siem.api_keys SET revoked_at = now() WHERE false", allowed: true},
		{stmt: "UPDATE siem.api_keys SET permissions = '{}' WHERE false"},
		{stmt: "DELETE FROM siem.api_keys WHERE false"},
		// Trang người dùng (ADR-0063): thêm, sửa nội dung và việc chia sẻ, xoá; không đổi chủ, mã trang hay giờ tạo.
		{stmt: "INSERT INTO siem.dashboards SELECT * FROM siem.dashboards WHERE false", allowed: true},
		{stmt: "UPDATE siem.dashboards SET shared = true, revision = 2, name = 'x', source = 'x', summary = '{}', updated_at = now() WHERE false", allowed: true},
		{stmt: "UPDATE siem.dashboards SET owner_id = NULL WHERE false"},
		{stmt: "UPDATE siem.dashboards SET page_key = page_key WHERE false"},
		{stmt: "UPDATE siem.dashboards SET created_at = now() WHERE false"},
		{stmt: "DELETE FROM siem.dashboards WHERE false", allowed: true},
		{stmt: "TRUNCATE siem.dashboards"},
		// Trang sức khoẻ: đọc được những gì jobs ghi, không sửa được (00033).
		{stmt: "SELECT * FROM siem.job_state", allowed: true},
		{stmt: "SELECT * FROM siem.health_issues", allowed: true},
		{stmt: "SELECT * FROM siem.reconcile_state", allowed: true},
		{stmt: "UPDATE siem.job_state SET last_error = NULL WHERE false"},
		{stmt: "UPDATE siem.health_issues SET closed_at = now() WHERE false"},
		{stmt: "UPDATE siem.reconcile_state SET verified_to = 0 WHERE false"},
		{stmt: "CREATE TABLE siem.probe (x int)"},
		{stmt: "DELETE FROM siem.goose_db_version"},
	}
	for _, tt := range tests {
		expectPrivilege(t, api, "siem_api", tt.stmt, tt.allowed)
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
