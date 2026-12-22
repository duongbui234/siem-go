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

	"github.com/duongbui234/mini-siem/internal/platform/logging"
	"github.com/duongbui234/mini-siem/internal/platform/pgdb/pgmigrate"
	"github.com/duongbui234/mini-siem/internal/platform/testkit"
	"github.com/duongbui234/mini-siem/migrations"
)

// Seam: pgmigrate trên PostgreSQL lab (LLD 06-13 mục 8.1), database tên ngẫu nhiên. Role là của
// cả cụm và dùng mật khẩu công khai của lab. Không t.Parallel: hai bootstrap cùng ALTER ROLE một
// role thì PostgreSQL có thể báo "tuple concurrently updated"; gói test khác chạy cùng lúc thì
// chờ nhau bằng testkit.LockPostgresRoles.

const labPassword = testkit.PostgresServicePassword

var discard = slog.New(slog.DiscardHandler)

func passwords() map[string]logging.Secret {
	return map[string]logging.Secret{"svc_detection": labPassword, "svc_alertcase": labPassword}
}

// Lên, chạy lại từng tệp lần hai, xuống, lên trên database rỗng.
func TestUpTwiceDownUp(t *testing.T) {
	dsn, _ := testkit.PostgresDatabase(t)
	testkit.LockPostgresRoles(t)
	ctx := t.Context()
	fsys := migrations.Postgres()
	want := map[string]int64{"alertcase": 2, "detection": 1}

	got, err := pgmigrate.Up(ctx, dsn, fsys, passwords(), discard)
	if err != nil {
		t.Fatalf("Up lần 1: %v", err)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("phiên bản sau Up (-muốn +nhận):\n%s", diff)
	}

	// Mỗi tệp chạy hai lần không lỗi (06-1 mục 8): xoá dấu phiên bản để goose chạy lại tệp.
	conn := connect(t, dsn)
	for _, s := range []string{"detection", "alertcase"} {
		if _, err := conn.Exec(ctx, "DELETE FROM "+s+".goose_db_version WHERE version_id > 0"); err != nil {
			t.Fatalf("xoá phiên bản %s: %v", s, err)
		}
	}
	if _, err := pgmigrate.Up(ctx, dsn, fsys, passwords(), discard); err != nil {
		t.Fatalf("Up lần 2 (chạy lại mọi tệp): %v", err)
	}

	got, err = pgmigrate.Down(ctx, dsn, fsys, discard)
	if err != nil {
		t.Fatalf("Down: %v", err)
	}
	if diff := cmp.Diff(map[string]int64{"alertcase": 1, "detection": 0}, got); diff != "" {
		t.Errorf("phiên bản sau Down (-muốn +nhận):\n%s", diff)
	}
	// Mỗi lần Down gỡ một phiên bản: gỡ tới khi mọi schema về 0, và gỡ tiếp khi đã ở 0 không lỗi.
	for range want["alertcase"] {
		if got, err = pgmigrate.Down(ctx, dsn, fsys, discard); err != nil {
			t.Fatalf("Down tiếp: %v", err)
		}
	}
	if diff := cmp.Diff(map[string]int64{"alertcase": 0, "detection": 0}, got); diff != "" {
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

// ADR-0010: role dịch vụ đọc bảng của schema khác bị từ chối; đọc schema của mình được, nhờ
// default privileges trên bảng do siem_migrate tạo về sau (ticket 08, 09 thêm bảng thật).
func TestServiceRoleIsolation_ADR0010(t *testing.T) {
	dsn, _ := testkit.PostgresDatabase(t)
	testkit.LockPostgresRoles(t)
	ctx := t.Context()
	if _, err := pgmigrate.Up(ctx, dsn, migrations.Postgres(), passwords(), discard); err != nil {
		t.Fatalf("Up: %v", err)
	}
	admin := connect(t, dsn)
	for _, stmt := range []string{
		"SET ROLE siem_migrate",
		"CREATE TABLE detection.probe (x int)",
		"INSERT INTO detection.probe VALUES (1)",
		"RESET ROLE",
	} {
		if _, err := admin.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}

	tests := []struct {
		name     string
		role     string
		wantCode string // SQLSTATE, rỗng là đọc được
	}{
		{name: "svc_detection đọc schema của mình", role: "svc_detection"},
		{name: "svc_alertcase đọc schema detection", role: "svc_alertcase", wantCode: "42501"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := connect(t, testkit.PostgresDSNAs(t, dsn, tt.role, labPassword))
			var x int
			err := c.QueryRow(ctx, "SELECT x FROM detection.probe").Scan(&x)
			var pgErr *pgconn.PgError
			switch {
			case tt.wantCode == "" && err != nil:
				t.Errorf("%s đọc detection.probe: %v, muốn đọc được", tt.role, err)
			case tt.wantCode != "" && (!errors.As(err, &pgErr) || pgErr.Code != tt.wantCode):
				t.Errorf("%s đọc detection.probe: lỗi %v, muốn SQLSTATE %s", tt.role, err, tt.wantCode)
			}
		})
	}
}

func connect(t *testing.T, dsn logging.Secret) *pgx.Conn {
	t.Helper()
	c, err := pgx.Connect(t.Context(), dsn.Reveal())
	if err != nil {
		t.Fatalf("kết nối: %v", err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}
