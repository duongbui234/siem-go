//go:build integration

package siemctl_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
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
