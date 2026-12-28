//go:build integration

package auth_test

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Seam: auth.Directory trên PostgreSQL thật, chạy bằng role siem_api như trang quản trị (LLD 09 mục 3.10). Người gọi
// là Principal lấy từ một phiên đăng nhập thật, nên quyền và phạm vi của họ là thứ bảng nói.

// directoryWorld là world có thêm một quản trị admin-1 đã đăng nhập và một Directory chạy bằng siem_api.
type directoryWorld struct {
	world
	dir   *auth.Directory
	admin auth.Principal
}

// newDirectory dựng directoryWorld.
func newDirectory(t *testing.T) directoryWorld {
	t.Helper()
	w := newWorld(t)
	d := directoryWorld{world: w, dir: auth.NewDirectory(w.api, audit.NewFolder(audit.Writer(w.api), slog.New(slog.DiscardHandler)))}
	d.admin = d.signIn(t, "admin-1", auth.RoleAdmin)
	return d
}

// signIn tạo người login vai trò role bằng tài khoản quản trị (như siemctl) và trả Principal của một phiên của họ.
// Người mà vai trò đòi mã hai lớp đăng ký mã trước, như ở /me, để Principal mang đủ quyền.
func (d directoryWorld) signIn(t *testing.T, login, role string) auth.Principal {
	t.Helper()
	hash, err := auth.HashPassword(login, password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.store.CreateUser(t.Context(), login, role, hash); err != nil {
		t.Fatal(err)
	}
	in, err := d.authn.Login(t.Context(), login, password, "", origin())
	if err != nil {
		t.Fatalf("đăng nhập %s: %v", login, err)
	}
	p := d.who(t, in.Session.Token)
	if p.MustEnroll {
		_, session := d.enrol(t, &clock{now: time.Now()}, in.Session.Token)
		p = d.who(t, session.Token)
	}
	return p
}

// lines trả các dòng kiểm toán có việc action, mỗi dòng viết thành "người vật kết-quả chi-tiết".
func (d directoryWorld) lines(t *testing.T, action string) []string {
	t.Helper()
	rows, err := audit.List(t.Context(), d.world.admin, 200)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		if r.Action == action {
			out = append(out, strings.TrimSpace(strings.Join([]string{r.Actor, r.Object, string(r.Result), r.Detail}, " ")))
		}
	}
	return out
}

// TestDirectory_FirstPassword: người mới nhận một mật khẩu 20 ký tự hết hạn sau 72 giờ; đăng nhập bằng nó thì không có
// quyền nào tới khi đổi; không đổi sang chính nó được; đổi xong thì người tạo không còn biết mật khẩu.
func TestDirectory_FirstPassword(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	d := newDirectory(t)

	first, err := d.dir.CreateUser(ctx, d.admin, origin(), " Moi-1 ", auth.RoleAnalyst)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 20 {
		t.Errorf("mật khẩu đầu dài %d, muốn 20", len(first))
	}
	if n := d.count(t, `SELECT count(*) FROM siem.users WHERE login = 'moi-1' AND must_change_password
		AND password_expires_at BETWEEN now() + interval '71 hours 59 minutes' AND now() + interval '72 hours'`); n != 1 {
		t.Error("người mới không mang cờ đổi mật khẩu hay hạn không phải 72 giờ")
	}
	if got := d.lines(t, "user.create"); !slices.Equal(got, []string{`admin-1 moi-1 ok {"role":"analyst"}`}) {
		t.Errorf("kiểm toán = %q", got)
	}

	in, err := d.authn.Login(ctx, "moi-1", first, "", origin())
	if err != nil {
		t.Fatalf("đăng nhập bằng mật khẩu đầu: %v", err)
	}
	p := d.who(t, in.Session.Token)
	if !p.MustChangePassword || p.Allows(auth.AlertsRead) || p.Allows(auth.APIKeysOwn) || !p.Allows(auth.SignedIn) {
		t.Errorf("người còn mật khẩu đầu = %+v", p)
	}
	if _, err := d.authn.ChangePassword(ctx, p, first, first, origin()); !errors.Is(err, auth.ErrSamePassword) {
		t.Errorf("đổi sang chính mật khẩu đầu = %v, muốn ErrSamePassword", err)
	}

	const next logging.Secret = "mat khau cua rieng moi-mot"
	fresh, err := d.authn.ChangePassword(ctx, p, first, next, origin())
	if err != nil {
		t.Fatalf("đổi mật khẩu: %v", err)
	}
	if p := d.who(t, fresh.Token); p.MustChangePassword || !p.Allows(auth.AlertsTriage) {
		t.Errorf("sau khi đổi = %+v", p)
	}
	if _, err := d.authn.Login(ctx, "moi-1", first, "", origin()); !errors.Is(err, auth.ErrDenied) {
		t.Errorf("mật khẩu đầu sau khi đổi = %v, muốn ErrDenied", err)
	}
	if n := d.count(t, "SELECT count(*) FROM siem.users WHERE login = 'moi-1' AND password_expires_at IS NULL"); n != 1 {
		t.Error("đổi xong mà hạn vẫn còn: mật khẩu của chính họ sẽ chết sau 72 giờ")
	}
}

// TestDirectory_FirstPasswordExpires: quá 72 giờ mà chưa đổi thì mật khẩu đầu không đăng nhập được, phiên đã mở bằng
// nó cũng chết, khoá API của người đó không dùng được; `siemctl user password` cứu được.
func TestDirectory_FirstPasswordExpires(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	d := newDirectory(t)
	first, err := d.dir.CreateUser(ctx, d.admin, origin(), "moi-1", auth.RoleAnalyst)
	if err != nil {
		t.Fatal(err)
	}
	in, err := d.authn.Login(ctx, "moi-1", first, "", origin())
	if err != nil {
		t.Fatal(err)
	}
	s := in.Session
	// Khoá do quản trị tạo bằng siemctl cho người chưa nhận tài khoản.
	token, _, err := d.store.CreateKey(ctx, "moi-1", "script-1", []auth.Permission{auth.AlertsRead}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := d.authn.Key(ctx, token); err != nil || p.Known() {
		t.Errorf("khoá của người chưa đổi mật khẩu đầu = %+v, %v; muốn không ai", p, err)
	}

	exec(t, d.world.admin, "UPDATE siem.users SET password_expires_at = now() - interval '1 second' WHERE login = 'moi-1'")
	if p := d.who(t, s.Token); p.Known() {
		t.Errorf("phiên của mật khẩu đầu đã hết hạn = %+v", p)
	}
	if _, err := d.authn.Login(ctx, "moi-1", first, "", origin()); !errors.Is(err, auth.ErrDenied) {
		t.Errorf("mật khẩu đầu đã hết hạn = %v, muốn ErrDenied", err)
	}

	hash, err := auth.HashPassword("moi-1", password)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.store.SetPassword(ctx, "moi-1", hash); err != nil {
		t.Fatal(err)
	}
	in2, err := d.authn.Login(ctx, "moi-1", password, "", origin())
	if err != nil {
		t.Fatalf("sau khi quản trị đặt lại: %v", err)
	}
	if p := d.who(t, in2.Session.Token); p.MustChangePassword || !p.Allows(auth.AlertsRead) {
		t.Errorf("sau khi quản trị đặt lại = %+v", p)
	}
}

// TestDirectory_CannotGrant_T51: người có users.write mà ít quyền và ít nguồn hơn không cho được, không lấy được thứ
// mình không có: không tạo, đổi, khoá người ở vai trò rộng hơn, không tạo hay nới vai trò rộng hơn. Mỗi lần bị từ chối
// không đổi gì và để lại một dòng "denied".
func TestDirectory_CannotGrant_T51(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	d := newDirectory(t)
	exec(t, d.world.admin, "INSERT INTO siem.sources (source_id, parser) VALUES ('web', 'sshd'), ('bastion', 'sshd')")
	// Vai trò mà bản này không tạo được bằng lệnh nào: viết thẳng vào bảng, để bài thử đúng luật cấp quyền.
	exec(t, d.world.admin, `INSERT INTO siem.roles (role_id, permissions, source_ids) VALUES
		('helpdesk', '{users.write,alerts.read,events.search,health.read}', '{web}'),
		('xem-web', '{alerts.read}', '{web}'),
		('xem-bastion', '{alerts.read}', '{bastion}')`)
	helper := d.signIn(t, "giup-1", "helpdesk")
	d.signIn(t, "truc-web", "xem-web")

	before := d.count(t, "SELECT count(*) FROM siem.users")
	for name, try := range map[string]func() error{
		"tạo quản trị":          func() error { return second(d.dir.CreateUser(ctx, helper, origin(), "moi-1", auth.RoleAdmin)) },
		"tạo quyền rộng hơn":    func() error { return second(d.dir.CreateUser(ctx, helper, origin(), "moi-1", auth.RoleViewer)) },
		"tạo nguồn khác":        func() error { return second(d.dir.CreateUser(ctx, helper, origin(), "moi-1", "xem-bastion")) },
		"nâng người lên":        func() error { return d.dir.SetRole(ctx, helper, origin(), "truc-web", auth.RoleAnalyst) },
		"hạ quản trị":           func() error { return d.dir.SetRole(ctx, helper, origin(), "admin-1", "xem-web") },
		"khoá quản trị":         func() error { return d.dir.SetDisabled(ctx, helper, origin(), "admin-1", true) },
		"tạo vai trò mọi nguồn": func() error { return d.dir.CreateRole(ctx, helper, origin(), "rong", auth.RoleViewer, nil) },
		"tạo vai trò nguồn khác": func() error {
			return d.dir.CreateRole(ctx, helper, origin(), "khac", auth.RoleViewer, []string{"bastion"})
		},
		"nới nguồn của vai trò": func() error {
			return d.dir.UpdateRole(ctx, helper, origin(), "xem-web", auth.RoleChange{AllSources: true})
		},
		"thu hẹp vai trò của người khác": func() error {
			return d.dir.UpdateRole(ctx, helper, origin(), "xem-bastion", auth.RoleChange{Sources: []string{"web"}})
		},
	} {
		if err := try(); !errors.Is(err, auth.ErrCannotGrant) {
			t.Errorf("%s: %v, muốn ErrCannotGrant", name, err)
		}
	}
	if n := d.count(t, "SELECT count(*) FROM siem.users"); n != before {
		t.Errorf("số người đổi từ %d thành %d", before, n)
	}
	if n := d.count(t, "SELECT count(*) FROM siem.roles WHERE role_id IN ('rong', 'khac')"); n != 0 {
		t.Errorf("%d vai trò được tạo dù bị từ chối", n)
	}
	if n := d.count(t, `SELECT count(*) FROM siem.users WHERE login = 'admin-1' AND role_id = 'admin' AND disabled_at IS NULL`); n != 1 {
		t.Error("admin-1 đã bị đổi")
	}
	if n := d.count(t, "SELECT count(*) FROM siem.audit_log WHERE actor = 'giup-1' AND result = 'denied'"); n == 0 {
		t.Error("không dòng kiểm toán nào cho việc bị từ chối")
	}
	if n := d.count(t, "SELECT count(*) FROM siem.audit_log WHERE actor = 'giup-1' AND result = 'ok' AND action NOT IN ('auth.login', 'user.mfa_enrol')"); n != 0 {
		t.Errorf("%d dòng ok cho việc bị từ chối", n)
	}

	// Trong tầm thì làm được.
	if _, err := d.dir.CreateUser(ctx, helper, origin(), "moi-1", "xem-web"); err != nil {
		t.Errorf("tạo người trong tầm: %v", err)
	}
	if err := d.dir.SetDisabled(ctx, helper, origin(), "truc-web", true); err != nil {
		t.Errorf("khoá người trong tầm: %v", err)
	}
}

// TestDirectory_TargetRaisedMidway_T51: người đích được nâng lên admin sau lần kiểm đầu và trước lần ghi. Lần kiểm lại
// trên dòng đã khoá phải thấy bản mới và lùi cả giao dịch. Bài dựng đúng thứ tự đó bằng một giao dịch của quản trị giữ
// khoá dòng: việc của người thiếu quyền đọc bản cũ, đứng chờ khoá, quản trị commit, rồi việc đó mới chạy tiếp.
func TestDirectory_TargetRaisedMidway_T51(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	exec(t, d.world.admin, "INSERT INTO siem.sources (source_id, parser) VALUES ('web', 'sshd')")
	exec(t, d.world.admin, `INSERT INTO siem.roles (role_id, permissions, source_ids) VALUES
		('helpdesk', '{users.write,alerts.read}', '{web}'), ('xem-web', '{alerts.read}', '{web}')`)
	helper := d.signIn(t, "giup-1", "helpdesk")

	for login, try := range map[string]func(ctx context.Context, login string) error{
		"doi-vai-tro": func(ctx context.Context, login string) error {
			return d.dir.SetRole(ctx, helper, origin(), login, "helpdesk")
		},
		"khoa-nguoi": func(ctx context.Context, login string) error {
			return d.dir.SetDisabled(ctx, helper, origin(), login, true)
		},
	} {
		t.Run(login, func(t *testing.T) {
			ctx := t.Context()
			d.signIn(t, login, "xem-web")
			raise, err := d.world.admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = raise.Rollback(context.WithoutCancel(ctx)) }() // sau Commit thì không làm gì
			if _, err := raise.Exec(ctx, "UPDATE siem.users SET role_id = 'admin' WHERE login = $1", login); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- try(ctx, login) }()
			waitForLock(t, d.world.admin, done)
			if err := raise.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, auth.ErrCannotGrant) {
				t.Errorf("việc trên người vừa được nâng = %v, muốn ErrCannotGrant", err)
			}
			if n := d.count(t, `SELECT count(*) FROM siem.users
				WHERE login = $1 AND role_id = 'admin' AND disabled_at IS NULL`, login); n != 1 {
				t.Error("người vừa được nâng đã bị hạ hay bị khoá")
			}
		})
	}
}

// waitForLock chờ tới khi một câu trong database của bài đứng đợi khoá. Hỏi pg_stat_activity thay vì ngủ một quãng cố
// định, nên máy chậm thì bài vẫn đúng. done có kết quả trước đó nghĩa là việc đã chạy xong mà không đụng khoá nào, tức
// bài dựng sai thứ tự và phải đỏ.
func waitForLock(t *testing.T, pool *pgxpool.Pool, done <-chan error) {
	t.Helper()
	deadline := time.After(30 * time.Second)
	for {
		var waiting int
		if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			return
		}
		select {
		case err := <-done:
			t.Fatalf("việc xong mà không chờ khoá: %v", err)
		case <-deadline:
			t.Fatal("sau 30 giây vẫn không câu nào chờ khoá")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// TestDirectory_Changes: quản trị đổi vai trò, khoá, mở, tạo và sửa vai trò; làm lại không đổi gì thì không thêm dòng
// kiểm toán; người bị khoá mất phiên; quản trị cuối không khoá, không hạ được.
func TestDirectory_Changes(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	d := newDirectory(t)
	exec(t, d.world.admin, "INSERT INTO siem.sources (source_id, parser) VALUES ('web', 'sshd')")
	victim := d.signIn(t, "nguoi-2", auth.RoleViewer)

	for range 2 {
		if err := d.dir.SetRole(ctx, d.admin, origin(), "nguoi-2", auth.RoleAnalyst); err != nil {
			t.Fatal(err)
		}
		if err := d.dir.SetDisabled(ctx, d.admin, origin(), "nguoi-2", true); err != nil {
			t.Fatal(err)
		}
	}
	if n := d.count(t, "SELECT count(*) FROM siem.sessions WHERE user_id = $1", victim.UserID); n != 0 {
		t.Errorf("người bị khoá còn %d phiên", n)
	}
	if err := d.dir.SetDisabled(ctx, d.admin, origin(), "nguoi-2", false); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := d.dir.CreateRole(ctx, d.admin, origin(), "truc-web", auth.RoleAnalyst, []string{"web"}); err != nil &&
			!errors.Is(err, auth.ErrExists) {
			t.Fatal(err)
		}
		if err := d.dir.UpdateRole(ctx, d.admin, origin(), "truc-web", auth.RoleChange{Like: auth.RoleViewer}); err != nil {
			t.Fatal(err)
		}
	}
	for action, want := range map[string][]string{
		"user.role":    {`admin-1 nguoi-2 ok {"from":"viewer","to":"analyst"}`},
		"user.disable": {"admin-1 nguoi-2 ok {}"},
		"user.enable":  {"admin-1 nguoi-2 ok {}"},
		"role.create":  {`admin-1 truc-web ok {"like":"analyst","sources":["web"]}`},
		"role.update":  {`admin-1 truc-web ok {"like":"viewer"}`},
	} {
		if got := d.lines(t, action); !slices.Equal(got, want) {
			t.Errorf("%s = %q, muốn %q", action, got, want)
		}
	}
	for name, err := range map[string]error{
		"hạ quản trị cuối":   d.dir.SetRole(ctx, d.admin, origin(), "admin-1", auth.RoleViewer),
		"khoá quản trị cuối": d.dir.SetDisabled(ctx, d.admin, origin(), "admin-1", true),
	} {
		if !errors.Is(err, auth.ErrLastAdmin) {
			t.Errorf("%s = %v, muốn ErrLastAdmin", name, err)
		}
	}
	if _, err := d.dir.CreateUser(ctx, d.admin, origin(), "nguoi-2", auth.RoleViewer); !errors.Is(err, auth.ErrExists) {
		t.Errorf("trùng tên = %v", err)
	}
	if _, err := d.dir.CreateUser(ctx, d.admin, origin(), "nguoi-3", "khong-co"); !errors.Is(err, auth.ErrUnknownRole) {
		t.Errorf("vai trò không có = %v", err)
	}
}

// TestDirectory_Keys: người tạo khoá cho chính mình, chỉ với quyền mình có; thu hồi khoá của mình; khoá của người khác
// thì đòi users.write; khoá API không tạo được khoá.
func TestDirectory_Keys(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	d := newDirectory(t)
	analyst := d.signIn(t, "nguoi-2", auth.RoleAnalyst)
	other := d.signIn(t, "nguoi-3", auth.RoleAnalyst)

	token, key, err := d.dir.CreateKey(ctx, analyst, origin(), "script-1", []auth.Permission{auth.AlertsRead}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if key.Owner != "nguoi-2" || key.Name != "script-1" {
		t.Errorf("khoá = %+v", key)
	}
	p, err := d.authn.Key(ctx, token)
	if err != nil || p.Actor != "key:nguoi-2/script-1" || !p.Allows(auth.AlertsRead) || p.Allows(auth.EventsSearch) {
		t.Errorf("người của khoá = %+v, %v", p, err)
	}
	if _, _, err := d.dir.CreateKey(ctx, p, origin(), "con", []auth.Permission{auth.AlertsRead}, 24*time.Hour); !errors.Is(err, auth.ErrCannotGrant) {
		t.Errorf("khoá tạo khoá = %v, muốn ErrCannotGrant", err)
	}
	// siemctl cấp được khoá mang apikeys.own. Khoá đó có đủ quyền của đường, nên chỉ còn việc hỏi "có phải phiên không".
	wide, _, err := d.store.CreateKey(ctx, "nguoi-2", "tu-nhan", []auth.Permission{auth.APIKeysOwn, auth.AlertsRead}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	keyed, err := d.authn.Key(ctx, wide)
	if err != nil || !keyed.Allows(auth.APIKeysOwn) {
		t.Fatalf("khoá mang apikeys.own = %+v, %v", keyed, err)
	}
	if _, _, err := d.dir.CreateKey(ctx, keyed, origin(), "con-2", []auth.Permission{auth.AlertsRead}, 24*time.Hour); !errors.Is(err, auth.ErrCannotGrant) {
		t.Errorf("khoá có apikeys.own tạo khoá = %v, muốn ErrCannotGrant", err)
	}
	if _, _, err := d.dir.CreateKey(ctx, analyst, origin(), "gia", []auth.Permission{auth.AuditRead}, 24*time.Hour); !errors.Is(err, auth.ErrNotGranted) {
		t.Errorf("quyền không có = %v, muốn ErrNotGranted", err)
	}
	if err := d.dir.RevokeKey(ctx, other, origin(), "nguoi-2", "script-1"); !errors.Is(err, auth.ErrCannotGrant) {
		t.Errorf("thu hồi khoá người khác = %v, muốn ErrCannotGrant", err)
	}
	if p, err := d.authn.Key(ctx, token); err != nil || !p.Known() {
		t.Errorf("khoá chết sau lần thu hồi bị từ chối: %v", err)
	}
	for range 2 {
		if err := d.dir.RevokeKey(ctx, d.admin, origin(), "nguoi-2", "script-1"); err != nil {
			t.Fatal(err)
		}
	}
	if p, err := d.authn.Key(ctx, token); err != nil || p.Known() {
		t.Errorf("khoá đã thu hồi = %+v, %v", p, err)
	}
	if got := d.lines(t, "apikey.revoke"); !slices.Equal(got, []string{
		"nguoi-3 nguoi-2/script-1 denied {}", "admin-1 nguoi-2/script-1 ok {}",
	}) {
		t.Errorf("apikey.revoke = %q", got)
	}
	if got := d.lines(t, "apikey.create"); len(got) != 4 || !strings.HasPrefix(got[0], `nguoi-2 nguoi-2/script-1 ok {"expires_at":"`) ||
		!strings.Contains(got[0], `"permissions":["alerts.read"]`) {
		t.Errorf("apikey.create = %q", got)
	}
}
