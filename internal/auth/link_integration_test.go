//go:build integration

package auth_test

import (
	"encoding/base32"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Seam: như oidc_integration_test.go. Bài ở đây là phần "người đang có chuyển sang OIDC" (LLD 10 mục 3.6): nối tay,
// mật khẩu bị tắt, lớp hai theo amr, và tài khoản khẩn cấp khi nhà cung cấp chết.

// amr đặt claim amr cho mã code đã khai bằng person.
func (f *fakeProvider) amr(code string, methods ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	claims := f.people[code]
	claims.AMR = methods
	f.people[code] = claims
}

// password đặt mật khẩu chung của các bài cho người login, như siemctl user password.
func (s sso) password(t *testing.T, login string) {
	t.Helper()
	hash, err := auth.HashPassword(login, password)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetPassword(t.Context(), login, hash); err != nil {
		t.Fatal(err)
	}
}

// enrolWithoutPassword đăng ký mã hai lớp cho người không có mật khẩu đang giữ phiên token. Trả cái điện thoại và phiên
// mới.
func (s sso) enrolWithoutPassword(t *testing.T, c *clock, token logging.Secret) (phone, auth.Session) {
	t.Helper()
	who := s.who(t, token)
	enrolment, err := s.authn.BeginEnrolment(who)
	if err != nil {
		t.Fatalf("BeginEnrolment: %v", err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enrolment.Key)
	if err != nil {
		t.Fatal(err)
	}
	p := phone{secret: secret, clock: c}
	session, codes, err := s.authn.Enrol(t.Context(), who, enrolment.Sealed, "", p.code(0), origin())
	if err != nil {
		t.Fatalf("Enrol không mật khẩu: %v", err)
	}
	p.recovery = codes
	c.Advance(30 * time.Second)
	return p, session
}

// clocked gắn đồng hồ TOTP giả vào Authenticator của s.
func (s sso) clocked() *clock {
	c := &clock{now: time.Unix(1_800_000_000, 0)}
	s.authn.SetNow(c.Now)
	return c
}

// TestOIDC_SameLoginNotLinked_T53: người đang dùng mật khẩu không bao giờ được nối theo tên: lượt đầu bị từ chối và
// kiểm toán giữ sub. Nối tay bằng sub đó thì vào đúng người cũ, giữ mã người, và phiên mật khẩu cũ bị đóng.
func TestOIDC_SameLoginNotLinked_T53(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newSSO(t, roles())
	// Phiên mật khẩu có từ trước khi bật OIDC: Authenticator không có nhà cung cấp, cùng database.
	before := world{store: s.store, admin: s.admin, api: s.api, authn: auth.NewAuthenticator(s.api,
		audit.NewFolder(audit.Writer(s.api), slog.New(slog.DiscardHandler)), installKey(t), nil)}
	old := before.who(t, before.login(t).Token)
	oldToken := before.login(t).Token

	s.provider.person("ma", "sub-truc", "truc-1", "soc")
	if _, err := s.signIn(t, "ma"); !errors.Is(err, auth.ErrNoAccess) {
		t.Fatalf("trùng tên: %v, muốn ErrNoAccess", err)
	}
	want := `unknown auth.oidc unknown denied {"reason":"name_taken","subject":"sub-truc","username":"truc-1"}`
	if got := s.rows(t, "auth.oidc"); !slices.Contains(got, want) {
		t.Fatalf("thiếu dòng từ chối mang subject để nối:\n%s", strings.Join(got, "\n"))
	}
	if !before.who(t, oldToken).Known() {
		t.Error("lượt bị từ chối mà đóng phiên của người trùng tên")
	}

	changed, err := s.store.LinkOIDC(ctx, "truc-1", issuer, "sub-truc")
	if err != nil || !changed {
		t.Fatalf("LinkOIDC = %v, %v", changed, err)
	}
	if before.who(t, oldToken).Known() {
		t.Error("nối xong mà phiên cũ còn sống")
	}
	if again, err := s.store.LinkOIDC(ctx, "truc-1", issuer, "sub-truc"); err != nil || again {
		t.Errorf("nối lại đúng danh tính đó = %v, %v; muốn không đổi gì", again, err)
	}
	if p := s.mustSignIn(t, "ma"); p.UserID != old.UserID || p.Actor != "truc-1" || p.Role != auth.RoleAnalyst || !p.NoPassword {
		t.Errorf("sau khi nối = %+v, muốn đúng người cũ", p)
	}
	// Mật khẩu người đó tự đặt thì giữ, cho lúc bản cài tắt OIDC.
	if n := s.count(t, "SELECT count(*) FROM siem.users WHERE login = 'truc-1' AND password_hash IS NOT NULL"); n != 1 {
		t.Error("nối mà xoá mật khẩu người ta tự đặt")
	}
	users, err := s.store.Users(ctx)
	if err != nil || len(users) != 1 || !users[0].Linked {
		t.Errorf("Users = %+v, %v; muốn một người đã nối", users, err)
	}

	if changed, err := s.store.UnlinkOIDC(ctx, "truc-1"); err != nil || !changed {
		t.Fatalf("UnlinkOIDC = %v, %v", changed, err)
	}
	if n := s.count(t, "SELECT count(*) FROM siem.sessions"); n != 0 {
		t.Errorf("gỡ xong còn %d phiên", n)
	}
	if again, err := s.store.UnlinkOIDC(ctx, "truc-1"); err != nil || again {
		t.Errorf("gỡ lần hai = %v, %v; muốn không đổi gì", again, err)
	}
	if _, err := s.signIn(t, "ma"); !errors.Is(err, auth.ErrNoAccess) {
		t.Errorf("sau khi gỡ: %v, muốn ErrNoAccess", err)
	}
}

// TestOIDC_LinkRefused: những lần nối phải bị từ chối mà không đổi gì. Tài khoản khẩn cấp không nối được (T-62) vì
// đường dự phòng không được phụ thuộc nhà cung cấp.
func TestOIDC_LinkRefused(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newSSO(t, roles())
	kit, err := auth.NewEmergencyKit("khan-cap")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.CreateEmergency(ctx, "khan-cap", kit, installKey(t)); err != nil {
		t.Fatal(err)
	}
	create(t, s.store, "binh", auth.RoleViewer)
	if _, err := s.store.LinkOIDC(ctx, "binh", issuer, "sub-binh"); err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		login, issuer, subject string
		want                   error
	}{
		"tài khoản khẩn cấp":       {"khan-cap", issuer, "sub-x", auth.ErrEmergency},
		"danh tính của người khác": {"truc-1", issuer, "sub-binh", auth.ErrLinked},
		"đang nối chỗ khác":        {"binh", issuer, "sub-moi", auth.ErrAlreadyLinked},
		"không có người":           {"khong-ai", issuer, "sub-x", auth.ErrNotFound},
		"subject rỗng":             {"truc-1", issuer, "", auth.ErrBadSubject},
		"subject quá dài":          {"truc-1", issuer, strings.Repeat("a", 256), auth.ErrBadSubject},
		"subject có NUL":           {"truc-1", issuer, "a\x00b", auth.ErrBadSubject},
		"không có nhà cung cấp":    {"truc-1", "", "sub-x", auth.ErrBadSubject},
	} {
		changed, err := s.store.LinkOIDC(ctx, tt.login, tt.issuer, tt.subject)
		if !errors.Is(err, tt.want) || changed {
			t.Errorf("%s: %v, %v; muốn %v", name, changed, err, tt.want)
		}
	}
	if n := s.count(t, "SELECT count(*) FROM siem.users WHERE oidc_subject IS NOT NULL"); n != 1 {
		t.Errorf("%d người đang nối, muốn chỉ binh", n)
	}
	// Ràng buộc nằm ở database, không chỉ ở hàm này.
	if _, err := s.admin.Exec(ctx, "UPDATE siem.users SET oidc_issuer = $1, oidc_subject = 'x' WHERE emergency", issuer); err == nil ||
		!strings.Contains(err.Error(), "users_emergency_no_oidc") {
		t.Errorf("database cho nối tài khoản khẩn cấp: %v", err)
	}
}

// TestOIDC_PasswordOffWhenOn: bật OIDC thì người thường gõ đúng mật khẩu cũng nhận đúng câu của người gõ sai, không
// bị tính lần sai, và phiên mật khẩu còn lại từ trước không đổi được mật khẩu nữa. Bước chờ mã của mật khẩu ghi trước
// lúc bật cũng không đi tiếp được.
func TestOIDC_PasswordOffWhenOn(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newSSO(t, roles())
	c := s.clocked()
	before := world{store: s.store, admin: s.admin, api: s.api, authn: auth.NewAuthenticator(s.api,
		audit.NewFolder(audit.Writer(s.api), slog.New(slog.DiscardHandler)), installKey(t), nil)}
	before.authn.SetNow(c.Now)
	create(t, s.store, "binh", auth.RoleViewer)
	s.password(t, "binh")
	in, err := before.authn.Login(ctx, "binh", password, "", origin())
	if err != nil {
		t.Fatal(err)
	}
	p, _ := before.enrol(t, c, in.Session.Token)
	step := before.half(t, "binh")
	session := before.login(t)

	for name, secret := range map[string]logging.Secret{"đúng": password, "sai": "mot cau doan sai hoan toan"} {
		got, err := s.authn.Login(ctx, "truc-1", secret, "", origin())
		if !errors.Is(err, auth.ErrDenied) || got.Session.Token != "" || got.Pending != "" {
			t.Errorf("mật khẩu %s khi OIDC bật: %+v, %v; muốn ErrDenied", name, got, err)
		}
	}
	if n := s.failures(t, "truc-1"); n != 0 {
		t.Errorf("tính %d lần sai cho tài khoản không dùng mật khẩu được", n)
	}
	if _, err := s.authn.CompleteLogin(ctx, step, p.next(), origin()); !errors.Is(err, auth.ErrNoStep) {
		t.Errorf("bước chờ mật khẩu từ trước khi bật: %v, muốn ErrNoStep", err)
	}
	who := s.who(t, session.Token)
	if !who.Known() || !who.NoPassword {
		t.Fatalf("phiên từ trước = %+v, muốn còn sống và không còn dùng mật khẩu", who)
	}
	if _, err := s.authn.ChangePassword(ctx, who, password, "mot cau moi rat la dai", origin()); !errors.Is(err, auth.ErrCannotGrant) {
		t.Errorf("đổi mật khẩu khi OIDC bật: %v, muốn ErrCannotGrant", err)
	}
}

// TestOIDC_SecondFactorFromAMR: amr nói đã dùng hai lớp thì tin, phiên qua lớp hai ngay; không thì người đã đăng ký mã
// phải gõ mã của siem-go, và quản trị chưa đăng ký bị ép đăng ký, không hỏi mật khẩu vì không có.
func TestOIDC_SecondFactorFromAMR(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newSSO(t, roles())
	c := s.clocked()
	s.provider.person("ma", "sub-sep", "sep", "siem-admins")

	// Chưa có mã, không amr: vào được nhưng không có quyền nào ngoài đăng ký.
	first, err := s.signIn(t, "ma")
	if err != nil || first.Pending != "" {
		t.Fatalf("lần đầu = %+v, %v", first, err)
	}
	if who := s.who(t, first.Session.Token); !who.MustEnroll || !who.NoPassword || who.Allows(auth.UsersWrite) {
		t.Fatalf("quản trị chưa có mã = %+v", who)
	}
	p, fresh := s.enrolWithoutPassword(t, c, first.Session.Token)
	if who := s.who(t, fresh.Token); who.MustEnroll || !who.Allows(auth.UsersWrite) || !who.HasTOTP {
		t.Errorf("sau khi đăng ký = %+v", who)
	}

	// Đã có mã, amr không đủ: chờ mã, chưa có phiên.
	for _, amr := range [][]string{nil, {"pwd"}, {"otp"}, {"pwd", "kba"}} {
		s.provider.amr("ma", amr...)
		in, err := s.signIn(t, "ma")
		if err != nil || in.Pending == "" || in.Session.Token != "" {
			t.Fatalf("amr %q: %+v, %v; muốn chờ mã", amr, in, err)
		}
		done, err := s.authn.CompleteLogin(ctx, in.Pending, p.next(), origin())
		if err != nil || done.Next != "/rules" {
			t.Fatalf("amr %q, mã: %+v, %v", amr, done, err)
		}
		if who := s.who(t, done.Session.Token); !who.Allows(auth.UsersWrite) {
			t.Errorf("amr %q: sau mã = %+v", amr, who)
		}
	}
	if got := detail(t, s.world, "auth.login"); got != `{"second_factor":"totp","via":"oidc"}` {
		t.Errorf("kiểm toán của lần vào qua mã = %s", got)
	}

	// amr đủ: phiên ngay, đã qua lớp hai.
	for _, amr := range [][]string{{"mfa"}, {"pwd", "hwk"}} {
		s.provider.amr("ma", amr...)
		in, err := s.signIn(t, "ma")
		if err != nil || in.Pending != "" || in.Session.Token == "" {
			t.Fatalf("amr %q: %+v, %v; muốn phiên ngay", amr, in, err)
		}
		if who := s.who(t, in.Session.Token); !who.Allows(auth.UsersWrite) {
			t.Errorf("amr %q: %+v", amr, who)
		}
		if got := detail(t, s.world, "auth.oidc"); got != `{"second_factor":"provider"}` {
			t.Errorf("amr %q: kiểm toán = %s", amr, got)
		}
	}

	// Quản trị chưa đăng ký mà amr đủ thì không bị ép đăng ký ở phiên đó.
	s.provider.person("ma-2", "sub-pho", "pho", "siem-admins")
	s.provider.amr("ma-2", "mfa")
	if who := s.mustSignIn(t, "ma-2"); who.MustEnroll || !who.Allows(auth.UsersWrite) {
		t.Errorf("quản trị có amr mfa = %+v", who)
	}
}

// TestOIDC_PasswordlessSecondFactor: người không có mật khẩu đăng ký và gỡ mã chỉ bằng mã. Đổi lại, đăng ký đòi phiên
// vừa đăng nhập, và phiên mới không sống lâu hơn phiên đang dùng.
func TestOIDC_PasswordlessSecondFactor(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newSSO(t, roles())
	c := s.clocked()
	s.provider.person("ma", "sub-lan", "lan", "soc")
	in, err := s.signIn(t, "ma")
	if err != nil {
		t.Fatal(err)
	}

	exec(t, s.admin, "UPDATE siem.sessions SET created_at = now() - interval '11 minutes'")
	old := s.who(t, in.Session.Token)
	if _, err := s.authn.BeginEnrolment(old); !errors.Is(err, auth.ErrStaleSession) {
		t.Errorf("phiên 11 phút tuổi: %v, muốn ErrStaleSession", err)
	}
	if _, _, err := s.authn.Enrol(ctx, old, "x", "", "000000", origin()); !errors.Is(err, auth.ErrStaleSession) {
		t.Errorf("Enrol bằng phiên cũ: %v, muốn ErrStaleSession", err)
	}

	exec(t, s.admin, "UPDATE siem.sessions SET created_at = now(), expires_at = now() + interval '1 hour'")
	p, enrolled := s.enrolWithoutPassword(t, c, in.Session.Token)
	if left := time.Until(enrolled.Expires); left > time.Hour+time.Minute {
		t.Errorf("đăng ký mã kéo phiên tới %v, muốn giữ hạn một giờ của phiên cũ", left)
	}

	who := s.who(t, enrolled.Token)
	if _, err := s.authn.RemoveTOTP(ctx, who, "", "000000", origin()); !errors.Is(err, auth.ErrDenied) {
		t.Fatalf("gỡ bằng mã sai: %v, muốn ErrDenied", err)
	}
	if n := s.failures(t, "lan"); n != 1 {
		t.Errorf("mã sai lúc gỡ được đếm %d lần, muốn 1 (không đếm thì đoán mã không giới hạn)", n)
	}
	removed, err := s.authn.RemoveTOTP(ctx, who, "", p.next(), origin())
	if err != nil {
		t.Fatalf("gỡ: %v", err)
	}
	if left := time.Until(removed.Expires); left > time.Hour+time.Minute {
		t.Errorf("gỡ mã kéo phiên tới %v", left)
	}
	if who := s.who(t, removed.Token); who.HasTOTP {
		t.Error("gỡ xong vẫn còn mã")
	}
}

// TestOIDC_DropsFirstPassword: người được tạo bằng mật khẩu đầu mà chưa đổi thì mật khẩu đó bị bỏ khi nối: không ai
// vào bằng nó được nữa, và cờ phải đổi không giữ người ta lại.
func TestOIDC_DropsFirstPassword(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newSSO(t, roles())
	exec(t, s.admin, "UPDATE siem.users SET must_change_password = true, password_expires_at = now() + interval '1 day' WHERE login = 'truc-1'")
	if _, err := s.store.LinkOIDC(ctx, "truc-1", issuer, "sub-truc"); err != nil {
		t.Fatal(err)
	}
	if n := s.count(t, `SELECT count(*) FROM siem.users WHERE login = 'truc-1' AND password_hash IS NULL
		AND NOT must_change_password AND password_expires_at IS NULL`); n != 1 {
		t.Fatal("mật khẩu đầu còn nguyên sau khi nối")
	}
	s.provider.person("ma", "sub-truc", "truc-1", "soc")
	if who := s.mustSignIn(t, "ma"); who.MustChangePassword || !who.Allows(auth.AlertsRead) {
		t.Errorf("người vừa vào = %+v", who)
	}
}

// TestOIDC_ProviderDown_EmergencyWorks: nhà cung cấp không tới được thì không lượt nào bắt đầu, còn tài khoản khẩn cấp
// vẫn vào bằng mật khẩu và mã, có tin và có dòng kiểm toán nói là khẩn cấp.
func TestOIDC_ProviderDown_EmergencyWorks(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newSSO(t, roles())
	alarms := &alarmLog{}
	s.authn = auth.NewAuthenticator(s.api, audit.NewFolder(audit.Writer(s.api), slog.New(slog.DiscardHandler)), installKey(t),
		alarms.raise, auth.WithOIDC(s.provider, roles()))
	c := s.clocked()
	s.provider.startErr = auth.ErrProviderUnreachable

	if has, err := s.store.HasEmergency(ctx); err != nil || has {
		t.Fatalf("chưa tạo mà HasEmergency = %v, %v", has, err)
	}
	kit, err := auth.NewEmergencyKit("khan-cap")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.CreateEmergency(ctx, "khan-cap", kit, installKey(t)); err != nil {
		t.Fatal(err)
	}
	// api hỏi câu này lúc khởi động, bằng siem_api.
	if has, err := auth.NewStore(s.api).HasEmergency(ctx); err != nil || !has {
		t.Fatalf("HasEmergency bằng siem_api = %v, %v", has, err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(kit.TOTPKey.Reveal())
	if err != nil {
		t.Fatal(err)
	}

	if _, err := s.authn.StartOIDC(ctx, "", origin()); !errors.Is(err, auth.ErrProviderUnreachable) {
		t.Fatalf("StartOIDC: %v", err)
	}
	done, err := signInEmergency(t, s.world, kit, phone{secret: secret, clock: c}.code(0))
	if err != nil {
		t.Fatalf("khẩn cấp: %v", err)
	}
	who := s.who(t, done.Session.Token)
	if who.Role != auth.RoleAdmin || who.NoPassword {
		t.Errorf("người vào = %+v", who)
	}
	if alarms.calls() != 1 {
		t.Errorf("%d lần báo, muốn 1", alarms.calls())
	}
	if got := detail(t, s.world, "auth.login"); got != `{"emergency":true,"second_factor":"totp"}` {
		t.Errorf("kiểm toán = %s", got)
	}

	// Khoá tài khoản khẩn cấp thì coi như không có.
	if _, err := s.store.SetDisabled(ctx, "khan-cap", true); err != nil {
		t.Fatal(err)
	}
	if has, err := s.store.HasEmergency(ctx); err != nil || has {
		t.Errorf("đã khoá mà HasEmergency = %v, %v", has, err)
	}
}

// TestOIDC_LinkedAdminKeysWork: quản trị đã nối được coi là có lớp hai của nhà cung cấp cho khoá API và việc nền, dù
// không đăng ký mã ở siem-go (LLD 10 mục 3.1); quản trị chỉ có mật khẩu thì không.
func TestOIDC_LinkedAdminKeysWork(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newSSO(t, roles())
	create(t, s.store, "sep", auth.RoleAdmin)
	s.password(t, "sep")
	key, _, err := s.store.CreateKey(ctx, "sep", "bot", []auth.Permission{auth.AlertsRead}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if who, err := s.authn.Key(ctx, key); err != nil || who.Known() {
		t.Fatalf("khoá của quản trị chưa có lớp hai = %+v, %v", who, err)
	}
	if _, err := s.store.LinkOIDC(ctx, "sep", issuer, "sub-sep"); err != nil {
		t.Fatal(err)
	}
	who, err := s.authn.Key(ctx, key)
	if err != nil || !who.Allows(auth.AlertsRead) {
		t.Fatalf("khoá sau khi nối = %+v, %v", who, err)
	}
	keys, err := s.store.Keys(ctx, "sep")
	if err != nil || len(keys) != 1 {
		t.Fatalf("Keys: %v %v", keys, err)
	}
	if got, err := s.authn.Current(ctx, who.UserID, keys[0].ID); err != nil || !got.Allows(auth.AlertsRead) {
		t.Errorf("Current bằng khoá = %+v, %v", got, err)
	}
	if got, err := s.authn.Current(ctx, who.UserID, [16]byte{}); err != nil || !got.Allows(auth.AlertsRead) {
		t.Errorf("Current của người = %+v, %v", got, err)
	}
}
