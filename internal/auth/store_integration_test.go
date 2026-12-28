//go:build integration

package auth_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: auth.Store trên PostgreSQL thật của lab, ghi bằng tài khoản quản trị như siemctl, và quyền của hai role dịch vụ
// trên bảng người (LLD 07 mục 3.3, 3.5, 4). Mỗi bài có database riêng.

// fakeHash là một băm đúng dạng cho các bài không kiểm mật khẩu: băm thật tốn 20 ms và không thêm được gì.
const fakeHash auth.PasswordHash = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2U"

// newStore dựng database đã migrate, trả Store trên một pool quản trị, pool đó và DSN.
func newStore(t *testing.T) (*auth.Store, *pgxpool.Pool, logging.Secret) {
	t.Helper()
	dsn := testkit.MigratedPostgres(t)
	pool, err := pgdb.Open(t.Context(), dsn)
	if err != nil {
		t.Fatalf("mở pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return auth.NewStore(pool), pool, dsn
}

// exec chạy một câu SQL chuẩn bị dữ liệu.
func exec(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// create tạo một người và dừng bài nếu không được.
func create(t *testing.T, store *auth.Store, login, role string) {
	t.Helper()
	if _, err := store.CreateUser(t.Context(), login, role, fakeHash); err != nil {
		t.Fatalf("tạo %s: %v", login, err)
	}
}

// activeAdmins đếm người quản trị còn dùng được.
func activeAdmins(t *testing.T, store *auth.Store) int {
	t.Helper()
	users, err := store.Users(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, u := range users {
		if u.Role == auth.RoleAdmin && !u.Disabled {
			n++
		}
	}
	return n
}

// TestUsers_CreateAndChange đi hết các thao tác trên một người: tạo, đổi vai trò, khoá, mở, mở khoá chờ, đổi mật khẩu;
// làm lại không đổi gì thì báo không đổi; và các lỗi giá trị.
func TestUsers_CreateAndChange(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, pool, _ := newStore(t)
	create(t, store, "admin-1", auth.RoleAdmin)
	create(t, store, "truc-1", auth.RoleAnalyst)

	for name, tt := range map[string]struct {
		login, role string
		want        error
	}{
		"trùng tên":           {"truc-1", auth.RoleViewer, auth.ErrExists},
		"vai trò không có":    {"truc-2", "khong-co", auth.ErrUnknownRole},
		"tên có chữ hoa":      {"Truc-2", auth.RoleViewer, auth.ErrBadName},
		"tên một ký tự":       {"a", auth.RoleViewer, auth.ErrBadName},
		"tên dành riêng":      {"unknown", auth.RoleViewer, auth.ErrBadName},
		"tên có khoảng":       {"truc 2", auth.RoleViewer, auth.ErrBadName},
		"tên bắt đầu bằng số": {"1truc", auth.RoleViewer, auth.ErrBadName},
	} {
		if _, err := store.CreateUser(ctx, tt.login, tt.role, fakeHash); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, muốn %v", name, err, tt.want)
		}
	}
	if got := auth.NormaliseLogin("  Truc-1 "); got != "truc-1" {
		t.Errorf("NormaliseLogin = %q", got)
	}

	if previous, err := store.SetRole(ctx, "truc-1", auth.RoleViewer); err != nil || previous != auth.RoleAnalyst {
		t.Errorf("SetRole = %q, %v", previous, err)
	}
	if previous, err := store.SetRole(ctx, "truc-1", auth.RoleViewer); err != nil || previous != auth.RoleViewer {
		t.Errorf("SetRole lần hai = %q, %v", previous, err)
	}
	if _, err := store.SetRole(ctx, "truc-1", "khong-co"); !errors.Is(err, auth.ErrUnknownRole) {
		t.Errorf("vai trò không có: %v", err)
	}

	for _, step := range []struct {
		disabled, changed bool
	}{{true, true}, {true, false}, {false, true}, {false, false}} {
		changed, err := store.SetDisabled(ctx, "truc-1", step.disabled)
		if err != nil || changed != step.changed {
			t.Errorf("SetDisabled(%v) = %v, %v; muốn %v", step.disabled, changed, err, step.changed)
		}
	}

	exec(t, pool, "UPDATE siem.users SET failed_logins = 7, retry_at = now() + interval '1 minute' WHERE login = 'truc-1'")
	if u, err := store.User(ctx, "truc-1"); err != nil || u.FailedLogins != 7 || u.RetryAt.IsZero() {
		t.Errorf("User = %+v, %v", u, err)
	}
	if changed, err := store.Unlock(ctx, "truc-1"); err != nil || !changed {
		t.Errorf("Unlock = %v, %v", changed, err)
	}
	if changed, err := store.Unlock(ctx, "truc-1"); err != nil || changed {
		t.Errorf("Unlock lần hai = %v, %v", changed, err)
	}
	exec(t, pool, "UPDATE siem.users SET failed_logins = 7, retry_at = now() + interval '1 minute' WHERE login = 'truc-1'")
	if err := store.SetPassword(ctx, "truc-1", fakeHash); err != nil {
		t.Errorf("SetPassword: %v", err)
	}
	if u, err := store.User(ctx, "truc-1"); err != nil || u.FailedLogins != 0 || !u.RetryAt.IsZero() {
		t.Errorf("đặt lại mật khẩu phải bỏ việc chờ: %+v, %v", u, err)
	}

	for name, err := range map[string]error{
		"SetPassword": store.SetPassword(ctx, "khong-co", fakeHash),
		"SetRole":     second(store.SetRole(ctx, "khong-co", auth.RoleViewer)),
		"SetDisabled": second(store.SetDisabled(ctx, "khong-co", true)),
		"Unlock":      second(store.Unlock(ctx, "khong-co")),
		"User":        second(store.User(ctx, "khong-co")),
	} {
		if !errors.Is(err, auth.ErrNotFound) {
			t.Errorf("%s người không có: %v", name, err)
		}
	}
}

// second lấy lỗi của một lời gọi trả hai giá trị.
func second[T any](_ T, err error) error { return err }

// TestUsers_LastAdmin_Nano17: không thao tác nào để bản cài hết quản trị, kể cả khi hai quản trị khoá hay hạ vai trò
// nhau cùng lúc. Trước khi có quản trị nào thì luật này không cản việc gì.
func TestUsers_LastAdmin_Nano17(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	t.Run("một mình", func(t *testing.T) {
		t.Parallel()
		store, _, _ := newStore(t)
		create(t, store, "xem-1", auth.RoleViewer)
		if _, err := store.SetDisabled(ctx, "xem-1", true); err != nil {
			t.Fatalf("chưa có quản trị mà không khoá được người xem: %v", err)
		}
		create(t, store, "admin-1", auth.RoleAdmin)
		if _, err := store.SetDisabled(ctx, "admin-1", true); !errors.Is(err, auth.ErrLastAdmin) {
			t.Errorf("khoá người cuối: %v", err)
		}
		if _, err := store.SetRole(ctx, "admin-1", auth.RoleViewer); !errors.Is(err, auth.ErrLastAdmin) {
			t.Errorf("hạ người cuối: %v", err)
		}
		if n := activeAdmins(t, store); n != 1 {
			t.Errorf("còn %d quản trị", n)
		}
	})

	disable := func(store *auth.Store, login string) error { return second(store.SetDisabled(ctx, login, true)) }
	demote := func(store *auth.Store, login string) error { return second(store.SetRole(ctx, login, auth.RoleViewer)) }
	for name, pair := range map[string][2]func(*auth.Store, string) error{
		"khoá nhau":  {disable, disable},
		"hạ nhau":    {demote, demote},
		"khoá và hạ": {disable, demote},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			store, pool, _ := newStore(t)
			create(t, store, "admin-1", auth.RoleAdmin)
			create(t, store, "admin-2", auth.RoleAdmin)

			// Giữ khoá dòng từ một phiên thứ ba cho tới khi cả hai lệnh đã đứng chờ: chắc chắn chúng chạy chồng lên
			// nhau, thay vì trông vào may rủi của bộ lập lịch.
			gate, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = gate.Rollback(context.Background()) }()
			if _, err := gate.Exec(ctx, "SELECT 1 FROM siem.users FOR UPDATE"); err != nil {
				t.Fatal(err)
			}
			errs := make(chan error, 2)
			go func() { errs <- pair[0](store, "admin-2") }()
			go func() { errs <- pair[1](store, "admin-1") }()
			waitForLockWaiters(t, pool, 2)
			if err := gate.Commit(ctx); err != nil {
				t.Fatal(err)
			}

			refused := 0
			for range 2 {
				switch err := <-errs; {
				case errors.Is(err, auth.ErrLastAdmin):
					refused++
				case err != nil:
					t.Errorf("lỗi khác: %v", err)
				}
			}
			if n := activeAdmins(t, store); refused != 1 || n != 1 {
				t.Errorf("%d lệnh bị từ chối, còn %d quản trị; muốn 1 và 1", refused, n)
			}
		})
	}
}

// waitForLockWaiters chờ tới khi có n phiên của database đang đứng đợi một khoá. Hạn là ctx của bài.
func waitForLockWaiters(t *testing.T, pool *pgxpool.Pool, n int) {
	t.Helper()
	for {
		var waiting int
		err := pool.QueryRow(t.Context(),
			"SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'").Scan(&waiting)
		if err != nil {
			t.Fatalf("đọc pg_stat_activity: %v", err)
		}
		if waiting >= n {
			return
		}
		if err := context.Cause(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

// TestRoles_CreateAndUpdate kiểm vai trò tự tạo: chép quyền của vai trò dựng sẵn, giới hạn ở nguồn có thật, sửa được
// và nói có đổi hay không; vai trò dựng sẵn không sửa được.
func TestRoles_CreateAndUpdate(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, pool, _ := newStore(t)
	exec(t, pool, "INSERT INTO siem.sources (source_id, parser) VALUES ('bastion', 'sshd'), ('web', 'sshd')")

	read := func(id string) auth.Role {
		t.Helper()
		role, err := store.Role(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return role
	}
	if err := store.CreateRole(ctx, "truc", auth.RoleAnalyst, []string{"web", "bastion", "web"}); err != nil {
		t.Fatal(err)
	}
	if r := read("truc"); r.Builtin || r.Scope.All() || !slices.Equal(r.Scope.Sources(), []string{"bastion", "web"}) ||
		!r.Allows(auth.AlertsTriage) {
		t.Errorf("vai trò tạo ra: %+v, quyền %q", r, r.Permissions())
	}
	if err := store.CreateRole(ctx, "xem-het", auth.RoleViewer, nil); err != nil {
		t.Fatal(err)
	}
	if r := read("xem-het"); !r.Scope.All() || r.Allows(auth.AlertsTriage) || !r.Allows(auth.AlertsRead) {
		t.Errorf("không giới hạn nguồn: %+v, quyền %q", r, r.Permissions())
	}

	for name, tt := range map[string]struct {
		id, like string
		sources  []string
		want     error
	}{
		"trùng":            {"truc", auth.RoleViewer, nil, auth.ErrExists},
		"tên của dựng sẵn": {auth.RoleAdmin, auth.RoleViewer, nil, auth.ErrExists},
		"giống admin":      {"sep", auth.RoleAdmin, nil, auth.ErrUnknownRole},
		"giống vai trò lạ": {"sep", "truc", nil, auth.ErrUnknownRole},
		"tên sai":          {"Sep", auth.RoleViewer, nil, auth.ErrBadName},
		"nguồn không có":   {"sep", auth.RoleViewer, []string{"bastion", "bastoin"}, auth.ErrUnknownSource},
		"quá nhiều nguồn":  {"sep", auth.RoleViewer, many(auth.MaxRoleSources + 1), auth.ErrTooManySources},
	} {
		t.Run(name, func(t *testing.T) {
			if err := store.CreateRole(ctx, tt.id, tt.like, tt.sources); !errors.Is(err, tt.want) {
				t.Errorf("CreateRole = %v, muốn %v", err, tt.want)
			}
		})
	}

	for _, step := range []struct {
		name    string
		change  auth.RoleChange
		changed bool
	}{
		{"cùng danh sách, khác thứ tự", auth.RoleChange{Sources: []string{"web", "bastion"}}, false},
		{"không đưa gì", auth.RoleChange{}, false},
		{"bớt một nguồn", auth.RoleChange{Sources: []string{"web"}}, true},
		{"đổi quyền", auth.RoleChange{Like: auth.RoleViewer}, true},
		{"bỏ giới hạn", auth.RoleChange{AllSources: true}, true},
		{"bỏ giới hạn lần hai", auth.RoleChange{AllSources: true}, false},
	} {
		changed, err := store.UpdateRole(ctx, "truc", step.change)
		if err != nil || changed != step.changed {
			t.Errorf("%s: %v, %v; muốn %v", step.name, changed, err, step.changed)
		}
	}
	if r := read("truc"); !r.Scope.All() || r.Allows(auth.AlertsTriage) {
		t.Errorf("sau khi sửa: %+v, quyền %q", r, r.Permissions())
	}
	for _, id := range []string{auth.RoleAdmin, auth.RoleAnalyst, auth.RoleViewer} {
		if _, err := store.UpdateRole(ctx, id, auth.RoleChange{Sources: []string{"web"}}); !errors.Is(err, auth.ErrBuiltinRole) {
			t.Errorf("sửa %s: %v", id, err)
		}
		if r := read(id); !r.Builtin || !r.Scope.All() || !r.Allows(auth.AlertsRead) {
			t.Errorf("vai trò dựng sẵn %s: %+v", id, r)
		}
	}
	if _, err := store.UpdateRole(ctx, "khong-co", auth.RoleChange{}); !errors.Is(err, auth.ErrUnknownRole) {
		t.Errorf("sửa vai trò không có: %v", err)
	}
	roles, err := store.Roles(ctx)
	if err != nil || len(roles) != 5 {
		t.Errorf("Roles = %d, %v; muốn 5", len(roles), err)
	}
}

// many trả n tên nguồn khác nhau.
func many(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "n" + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	return out
}

// TestRoles_AppCannotWriteUsers_T05 nối bằng đúng hai role dịch vụ: siem_app (ingest, normalizer, event-sink, jobs)
// không đọc và không ghi được người hay vai trò; siem_api, role của trang quản trị, tạo được người và vai trò, ghi được
// đúng các cột của đăng nhập và quản trị, không đổi được tên hay mã của ai và không xoá được gì. Bảng phiên, token và
// kênh nằm cùng danh sách từ chối của siem_app.
func TestRoles_AppCannotWriteUsers_T05(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, _, dsn := newStore(t)
	create(t, store, "admin-1", auth.RoleAdmin)

	open := func(role string) *pgx.Conn {
		t.Helper()
		conn, err := pgx.Connect(ctx, testkit.PostgresDSNAs(t, dsn, role, testkit.PostgresServicePassword).Reveal())
		if err != nil {
			t.Fatalf("nối bằng %s: %v", role, err)
		}
		t.Cleanup(func() { _ = conn.Close(context.Background()) })
		return conn
	}
	denied := func(conn *pgx.Conn, role, sql string) {
		t.Helper()
		_, err := conn.Exec(ctx, sql)
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != "42501" {
			t.Errorf("%s chạy %q: %v, muốn bị từ chối quyền (42501)", role, sql, err)
		}
	}
	allowed := func(conn *pgx.Conn, role, sql string) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql); err != nil {
			t.Errorf("%s chạy %q: %v", role, sql, err)
		}
	}
	newUser := "INSERT INTO siem.users (user_id, login, role_id) VALUES (gen_random_uuid(), 'ke-la', 'admin')"
	newRole := "INSERT INTO siem.roles (role_id, permissions) VALUES ('ke-la', '{alerts.read}')"

	app := open("siem_app")
	for _, sql := range []string{
		"SELECT password_hash FROM siem.users",
		"SELECT role_id FROM siem.roles",
		newUser, newRole,
		"UPDATE siem.users SET password_hash = 'x'",
		"UPDATE siem.users SET role_id = 'admin'",
		"DELETE FROM siem.users",
		"INSERT INTO siem.source_identities (sha256, kind, source_id) VALUES (decode(repeat('00', 32), 'hex'), 'token', 'x')",
		"INSERT INTO siem.notify_channels (name) VALUES ('ke-la')",
		"SELECT token_sha256 FROM siem.sessions",
		"DELETE FROM siem.sessions",
	} {
		denied(app, "siem_app", sql)
	}

	api := open("siem_api")
	for _, sql := range []string{
		"SELECT user_id, password_hash FROM siem.users JOIN siem.roles USING (role_id)",
		"UPDATE siem.users SET password_hash = 'x', failed_logins = 1, retry_at = now()",
		"UPDATE siem.sessions SET last_seen_at = now()",
		"DELETE FROM siem.sessions",
		newUser, newRole,
		"UPDATE siem.users SET role_id = 'viewer', disabled_at = NULL, must_change_password = true, password_expires_at = now()",
		"UPDATE siem.roles SET permissions = '{alerts.triage}', source_ids = '{}' WHERE role_id = 'ke-la'",
	} {
		allowed(api, "siem_api", sql)
	}
	for _, sql := range []string{
		"UPDATE siem.users SET login = 'ke-la-2'",
		"UPDATE siem.users SET user_id = gen_random_uuid()",
		"UPDATE siem.users SET created_at = now()",
		"UPDATE siem.roles SET role_id = 'x'",
		"UPDATE siem.roles SET builtin = true",
		"DELETE FROM siem.users",
		"DELETE FROM siem.roles",
		"UPDATE siem.sessions SET expires_at = now() + interval '1 year'", // hạn tổng không nới được
	} {
		denied(api, "siem_api", sql)
	}
}
