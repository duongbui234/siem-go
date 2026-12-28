//go:build integration

package siemctl_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/siemctl"
)

// Seam: siemctl.Run với các lệnh `role` và `user` trên PostgreSQL thật của lab (LLD 07 mục 3.5).

// userBench là một PostgreSQL đã migrate với một nguồn, để chạy lệnh và đọc lại.
type userBench struct {
	env  []string
	conn *pgx.Conn
}

// newUserBench dựng database riêng và nguồn bastion.
func newUserBench(t *testing.T) userBench {
	t.Helper()
	pg := testkit.MigratedPostgres(t)
	b := userBench{env: sourceEnv(pg), conn: connectPostgres(t, pg)}
	b.ok(t, siemctl.Stdin{}, "source create bastion -parser sshd")
	return b
}

// run chạy một lệnh với đường vào in, trả stdout, stderr và lỗi.
func (b userBench) run(t *testing.T, in siemctl.Stdin, command string) (stdout, stderr string, err error) {
	t.Helper()
	var out, errOut bytes.Buffer
	err = siemctl.Run(t.Context(), strings.Fields(command), b.env, in, &out, &errOut)
	return out.String(), errOut.String(), err
}

// ok chạy một lệnh phải thành công và trả stdout.
func (b userBench) ok(t *testing.T, in siemctl.Stdin, command string) string {
	t.Helper()
	out, errOut, err := b.run(t, in, command)
	if err != nil {
		t.Fatalf("siemctl %s: %v\n%s", command, err, errOut)
	}
	return out
}

// keyboard là terminal có người gõ lần lượt từng câu trong lines; prompts đếm số lần bị hỏi.
func keyboard(prompts *int, lines ...string) siemctl.Stdin {
	return siemctl.Stdin{Terminal: true, Password: func(context.Context) (logging.Secret, error) {
		if *prompts >= len(lines) {
			return "", errors.New("bị hỏi nhiều hơn mong đợi")
		}
		*prompts++
		return logging.Secret(lines[*prompts-1]), nil
	}}
}

// piped là đầu vào qua ống, như `printf ... | siemctl ...`.
func piped(text string) siemctl.Stdin { return siemctl.Stdin{Reader: strings.NewReader(text)} }

// passwordMatches cho biết mật khẩu password có khớp băm đang lưu của login không.
func (b userBench) passwordMatches(t *testing.T, login, password string) bool {
	t.Helper()
	var hash string
	if err := b.conn.QueryRow(t.Context(), "SELECT password_hash FROM siem.users WHERE login = $1", login).Scan(&hash); err != nil {
		t.Fatalf("đọc băm của %s: %v", login, err)
	}
	ok, err := auth.VerifyPassword(auth.PasswordHash(hash), logging.Secret(password))
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

// TestUserCommands_Password đi hai đường nhập mật khẩu: gõ hai lần trên terminal và một dòng qua ống. Mật khẩu giữ
// nguyên khoảng trắng; gõ không khớp hay không đạt luật thì không tạo gì; không lệnh nào in mật khẩu hay băm.
func TestUserCommands_Password(t *testing.T) {
	t.Parallel()
	b := newUserBench(t)
	const spaced = "  mật khẩu có khoảng trắng  "

	asked := 0
	b.ok(t, keyboard(&asked, spaced, spaced), "user create Sep -role admin")
	if asked != 2 || !b.passwordMatches(t, "sep", spaced) || b.passwordMatches(t, "sep", strings.TrimSpace(spaced)) {
		t.Errorf("hỏi %d lần; mật khẩu phải giữ nguyên khoảng trắng", asked)
	}
	b.ok(t, piped("mot mat khau qua ong\n"), "user password sep -password-stdin")
	if !b.passwordMatches(t, "sep", "mot mat khau qua ong") {
		t.Error("-password-stdin không đặt đúng mật khẩu")
	}
	b.ok(t, piped("khong co xuong dong"), "user password sep -password-stdin")
	if !b.passwordMatches(t, "sep", "khong co xuong dong") {
		t.Error("dòng cuối không có ký tự xuống dòng phải được nhận")
	}

	asked = 0
	refused := []struct {
		name, command string
		in            siemctl.Stdin
		wantErr       string
		usage         bool
	}{
		{"gõ không khớp", "user create truc-1 -role viewer", keyboard(&asked, "mot mat khau rat dai", "mot mat khau rat dau"), "differ", false},
		{"ngắn", "user create truc-1 -role viewer -password-stdin", piped("ngan qua\n"), "15 to 128", false},
		{"chứa tên", "user create truc-1 -role viewer -password-stdin", piped("mat khau cua truc-1 day\n"), "login name", false},
		{"ít ký tự khác nhau", "user create truc-1 -role viewer -password-stdin", piped("abababababababab\n"), "different characters", false},
		{"quá dài", "user create truc-1 -role viewer -password-stdin", piped(strings.Repeat("abcdefgh", 1000)), "15 to 128", false},
		{"ống rỗng", "user create truc-1 -role viewer -password-stdin", piped(""), "empty", true},
		{"không có terminal", "user create truc-1 -role viewer", piped("mot mat khau rat dai\n"), "-password-stdin", true},
		{"-password-stdin ở terminal", "user create truc-1 -role viewer -password-stdin", keyboard(new(int)), "for a pipe", true},
		{"cờ mật khẩu không tồn tại", "user create truc-1 -role viewer -password x", piped(""), "not defined", true},
		{"mật khẩu làm đối số", "user password sep mot-mat-khau-rat-dai", piped(""), "unexpected argument", true},
		{"tên sai", "user create 9x -role viewer -password-stdin", piped(""), "name not accepted", true},
		{"thiếu vai trò", "user create truc-1", piped(""), "-role", true},
		{"vai trò không có", "user create truc-1 -role khong-co", keyboard(new(int)), "siemctl role list", false},
		{"trùng tên", "user create sep -role viewer", keyboard(new(int)), "already exists", false},
		{"đổi mật khẩu người lạ", "user password khong-co", keyboard(new(int)), "no such user", false},
	}
	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			out, errOut, err := b.run(t, tt.in, tt.command)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("lỗi = %v, muốn chứa %q", err, tt.wantErr)
			}
			if _, usage := errors.AsType[*siemctl.UsageError](err); usage != tt.usage {
				t.Errorf("dùng sai = %v, muốn %v: %v", usage, tt.usage, err)
			}
			for _, secret := range []string{"mat khau rat", "ngan qua", "abababab", "argon2"} {
				if said := out + errOut + err.Error(); strings.Contains(said, secret) {
					t.Errorf("đầu ra mang %q: %s", secret, said)
				}
			}
		})
	}
	if list := b.ok(t, siemctl.Stdin{}, "user list"); strings.Contains(list, "truc-1") || strings.Contains(list, "argon2") {
		t.Errorf("không lệnh hỏng nào được tạo người:\n%s", list)
	}
}

// TestUserCommands_RolesAndLastAdmin kiểm lời báo người vận hành đọc: vai trò và người hiện đúng, nguồn gõ sai bị từ
// chối, và quản trị cuối không khoá được.
func TestUserCommands_RolesAndLastAdmin(t *testing.T) {
	t.Parallel()
	b := newUserBench(t)
	no := siemctl.Stdin{}
	b.ok(t, no, "role create truc-may -like analyst -source bastion")
	b.ok(t, piped("mot mat khau rat dai\n"), "user create sep -role admin -password-stdin")

	roles := strings.Join(strings.Fields(b.ok(t, no, "role list")), " ")
	for _, want := range []string{
		"admin yes alerts.read,alerts.triage,events.search,audit.read,searches.cancel_any,rules.read,rules.draft,rules.publish,exceptions.write,sources.read,sources.write,health.read,apikeys.own,users.write,notify.write all",
		"viewer yes alerts.read,events.search,health.read all",
		"truc-may no alerts.read,alerts.triage,events.search,rules.read,rules.draft,sources.read,health.read,apikeys.own bastion",
	} {
		if !strings.Contains(roles, want) {
			t.Errorf("role list thiếu %q: %s", want, roles)
		}
	}
	users := strings.Join(strings.Fields(b.ok(t, no, "user list")), " ")
	if !strings.Contains(users, "sep admin active 0 - ") {
		t.Errorf("user list: %s", users)
	}

	for command, want := range map[string]string{
		"role create may-web -like viewer -source web": "siemctl source list",
		"role create truc-may -like viewer":            "siemctl role update truc-may",
		"role create sep-2 -like admin":                "viewer or analyst",
		"role update admin -source bastion":            "built-in",
		"user disable sep":                             "make someone else an admin first",
		"user role sep viewer":                         "make someone else an admin first",
		"user role sep khong-co":                       "no such role",
	} {
		if _, _, err := b.run(t, no, command); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("siemctl %s: %v, muốn chứa %q", command, err, want)
		}
	}
	b.ok(t, no, "role update truc-may -all-sources")
	if roles := strings.Join(strings.Fields(b.ok(t, no, "role list")), " "); !strings.Contains(roles, "truc-may no alerts.read,alerts.triage,events.search,rules.read,rules.draft,exceptions.write,sources.read,health.read,apikeys.own all") {
		t.Errorf("sau -all-sources: %s", roles)
	}
	if _, errOut, err := b.run(t, no, "role update truc-may -all-sources"); err != nil || !strings.Contains(errOut, "nothing changed") {
		t.Errorf("làm lại: %v %s", err, errOut)
	}
}

// TestUserCommands_MFARemove là đường của người mất điện thoại: lệnh xoá khoá TOTP, mã khôi phục, phiên và bước chờ mã,
// để người đó đăng nhập bằng mật khẩu rồi đăng ký lại; chạy lại thì không đổi gì, tên lạ thì báo.
func TestUserCommands_MFARemove(t *testing.T) {
	t.Parallel()
	b := newUserBench(t)
	no := siemctl.Stdin{}
	b.ok(t, piped("mot mat khau rat dai\n"), "user create truc-1 -role viewer -password-stdin")
	for _, sql := range []string{
		"UPDATE siem.users SET totp_secret = '\\x00', totp_last_step = 1",
		"INSERT INTO siem.recovery_codes (user_id, code_sha256) SELECT user_id, sha256('a') FROM siem.users",
		`INSERT INTO siem.sessions (token_sha256, user_id, expires_at, user_agent) SELECT sha256('b'), user_id, now() + interval '1 hour', '' FROM siem.users`,
		"INSERT INTO siem.login_steps (token_sha256, user_id, expires_at) SELECT sha256('c'), user_id, now() + interval '1 minute' FROM siem.users",
	} {
		if _, err := b.conn.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}

	if _, errOut, err := b.run(t, no, "user mfa-remove Truc-1"); err != nil || !strings.Contains(errOut, "removed the second factor of truc-1") {
		t.Fatalf("mfa-remove: %v %s", err, errOut)
	}
	var left int
	err := b.conn.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM siem.users WHERE totp_secret IS NOT NULL OR totp_last_step IS NOT NULL)
		+ (SELECT count(*) FROM siem.recovery_codes) + (SELECT count(*) FROM siem.sessions) + (SELECT count(*) FROM siem.login_steps)`).Scan(&left)
	if err != nil || left != 0 {
		t.Errorf("còn %d thứ của lớp thứ hai, %v", left, err)
	}
	if _, errOut, err := b.run(t, no, "user mfa-remove truc-1"); err != nil || !strings.Contains(errOut, "nothing changed") {
		t.Errorf("làm lại: %v %s", err, errOut)
	}
	if _, _, err := b.run(t, no, "user mfa-remove khong-co"); err == nil || !strings.Contains(err.Error(), "no such user") {
		t.Errorf("tên lạ: %v", err)
	}
}

// TestUserCommands_Emergency_T62: `user create -emergency` cần khoá bản cài, in mật khẩu, khoá TOTP, địa chỉ otpauth và
// mười mã khôi phục đúng một lần ra stdout, và bộ đó dùng được; không nhận -role hay -password-stdin; các lệnh làm hỏng
// hình dạng của tài khoản (đổi vai trò, gỡ mã, tạo khoá) bị từ chối với lời nói được.
func TestUserCommands_Emergency_T62(t *testing.T) {
	t.Parallel()
	pg := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, pg)
	b := userBench{env: sourceEnv(pg), conn: connectPostgres(t, pg)}
	no := siemctl.Stdin{}

	if _, _, err := b.run(t, no, "user create -emergency khan-cap"); err == nil || !strings.Contains(err.Error(), "SIEM_INSTALL_KEY") {
		t.Fatalf("thiếu khoá bản cài: %v", err)
	}
	raw := secretbox.NewKey()
	key, err := secretbox.ParseKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := install.BindKey(t.Context(), b.conn, identity.ID, key); err != nil {
		t.Fatal(err)
	}
	b.env = append(b.env, "SIEM_INSTALL_KEY="+raw.Reveal())
	for command, want := range map[string]string{
		"user create -emergency khan-cap -role viewer":    "-role",
		"user create -emergency khan-cap -password-stdin": "-password-stdin",
		"user create -emergency":                          "usage",
		"user create -emergency 9x":                       "name not accepted",
		"user password khan-cap -emergency":               "not defined",
	} {
		_, _, err := b.run(t, no, command)
		if _, usage := errors.AsType[*siemctl.UsageError](err); !usage || !strings.Contains(err.Error(), want) {
			t.Errorf("siemctl %s: %v, muốn lỗi dùng sai chứa %q", command, err, want)
		}
	}
	var people int
	if err := b.conn.QueryRow(t.Context(), "SELECT count(*) FROM siem.users").Scan(&people); err != nil || people != 0 {
		t.Fatalf("lệnh hỏng đã tạo %d người, %v", people, err)
	}

	out, errOut, err := b.run(t, no, "user create -emergency Khan-Cap")
	if err != nil {
		t.Fatalf("tạo: %v\n%s", err, errOut)
	}
	field := func(label string) string {
		t.Helper()
		for line := range strings.Lines(out) {
			if rest, ok := strings.CutPrefix(line, label+":"); ok {
				return strings.TrimSpace(rest)
			}
		}
		t.Fatalf("đầu ra không có dòng %q:\n%s", label, out)
		return ""
	}
	password, totp := field("password"), field("totp key")
	if field("login") != "khan-cap" || len(password) != auth.EmergencyPasswordLen || !b.passwordMatches(t, "khan-cap", password) {
		t.Errorf("đầu ra không đúng tên hay mật khẩu:\n%s", out)
	}
	if url := field("totp url"); !strings.HasPrefix(url, "otpauth://totp/") || !strings.Contains(url, "secret="+totp) {
		t.Errorf("địa chỉ otpauth = %q", url)
	}
	_, codes, found := strings.Cut(out, "recovery codes:\n")
	if !found || len(strings.Fields(codes)) != auth.RecoveryCodes {
		t.Errorf("mã khôi phục trong đầu ra:\n%s", out)
	}
	for _, secret := range []string{password, totp} {
		if strings.Contains(errOut, secret) {
			t.Error("bí mật ra stderr")
		}
	}
	var audited string
	if err := b.conn.QueryRow(t.Context(), "SELECT detail FROM siem.audit_log WHERE action = 'user.create' AND object = 'khan-cap'").Scan(&audited); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(audited, `"emergency"`) || strings.Contains(audited, password) || strings.Contains(audited, totp) {
		t.Errorf("chi tiết kiểm toán = %s", audited)
	}
	// Trùng tên: không in bộ mới.
	if out, _, err := b.run(t, no, "user create -emergency khan-cap"); err == nil || !strings.Contains(err.Error(), "already exists") || out != "" {
		t.Errorf("tạo lần hai: %q %v", out, err)
	}

	if list := strings.Join(strings.Fields(b.ok(t, no, "user list")), " "); !strings.Contains(list, "khan-cap admin active, emergency 0 ") {
		t.Errorf("user list: %s", list)
	}
	for command, want := range map[string]string{
		"user role khan-cap viewer": "always an admin",
		"user mfa-remove khan-cap":  "create another emergency account",
		"apikey create cua-sau -user khan-cap -perm alerts.read -expires-in 1d": "cannot have API keys",
	} {
		if _, _, err := b.run(t, no, command); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("siemctl %s: %v, muốn chứa %q", command, err, want)
		}
	}
	b.ok(t, no, "user disable khan-cap")
	if list := strings.Join(strings.Fields(b.ok(t, no, "user list")), " "); !strings.Contains(list, "khan-cap admin disabled, emergency 0 ") {
		t.Errorf("user list sau khi khoá: %s", list)
	}
}

// TestUserCommands_Link_T53: nối người đang có với danh tính bằng subject chép từ kiểm toán. Nhà cung cấp lấy từ tệp cấu
// hình của api chứ không gõ tay; thiếu nó thì lệnh không làm gì. Tài khoản khẩn cấp không nối được, mỗi lần đổi là một
// dòng kiểm toán, và danh sách người nói ai đã nối.
func TestUserCommands_Link_T53(t *testing.T) {
	t.Parallel()
	b := newUserBench(t)
	file := filepath.Join(t.TempDir(), "siem.yaml")
	const section = `oidc:
  issuer: https://id.lab.example
  client_id: siem-go
  client_secret_file: /khong-doc
  redirect_url: https://may-siem.lab.example/login/oidc/callback
`
	if err := os.WriteFile(file, []byte(section), 0o600); err != nil {
		t.Fatal(err)
	}
	b.ok(t, piped("mot cau khac cung dai\n"), "user create binh -role viewer -password-stdin")

	for command, want := range map[string]string{
		"user link binh -config " + file:                 "-subject",
		"user link binh -subject sub-binh":               "oidc.issuer is not set",
		"user link ai-do -subject sub-x -config " + file: "no such",
	} {
		_, _, err := b.run(t, siemctl.Stdin{}, command)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("siemctl %s: %v, muốn lỗi nói %q", command, err, want)
		}
	}

	if _, errOut, err := b.run(t, siemctl.Stdin{}, "user link binh -subject sub-binh -config "+file); err != nil || !strings.Contains(errOut, "linked binh") {
		t.Fatalf("link: %v, %q", err, errOut)
	}
	var issuer, subject string
	if err := b.conn.QueryRow(t.Context(), "SELECT oidc_issuer, oidc_subject FROM siem.users WHERE login = 'binh'").Scan(&issuer, &subject); err != nil {
		t.Fatal(err)
	}
	if issuer != "https://id.lab.example" || subject != "sub-binh" {
		t.Errorf("đã nối với %q, %q", issuer, subject)
	}
	if out := b.ok(t, siemctl.Stdin{}, "user list"); !strings.Contains(out, "linked") {
		t.Errorf("danh sách người không nói ai đã nối:\n%s", out)
	}
	b.ok(t, siemctl.Stdin{}, "user unlink binh")
	b.ok(t, siemctl.Stdin{}, "user unlink binh")

	// Ghi thẳng một tài khoản khẩn cấp: lệnh tạo nó đòi khoá bản cài, mà ở đây chỉ cần dòng.
	if _, err := b.conn.Exec(t.Context(), `INSERT INTO siem.users (user_id, login, role_id, totp_secret, emergency)
		VALUES (gen_random_uuid(), 'khan-cap', 'admin', '\x00', true)`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.run(t, siemctl.Stdin{}, "user link khan-cap -subject sub-y -config "+file); !errors.Is(err, auth.ErrEmergency) {
		t.Errorf("nối tài khoản khẩn cấp: %v, muốn ErrEmergency", err)
	}

	rows, err := b.conn.Query(t.Context(), `SELECT concat_ws(' ', action, object, result, detail) FROM siem.audit_log
		WHERE action IN ('user.link', 'user.unlink') AND result = 'ok' ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		`user.link binh ok {"issuer":"https://id.lab.example","subject":"sub-binh"}`,
		`user.unlink binh ok {}`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("kiểm toán:\n%s\nmuốn:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
