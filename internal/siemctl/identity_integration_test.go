//go:build integration

package siemctl_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/siemctl"
	"github.com/duongbui234/siem-go/internal/source"
)

// Seam: siemctl.Run(token ..., source cert ...) trên PostgreSQL thật của lab (LLD 03 mục 3.2, 9).

// identityEnv trả môi trường của một database mới đã có nguồn bastion.
func identityEnv(t *testing.T) (logging.Secret, []string) {
	t.Helper()
	pg := testkit.MigratedPostgres(t)
	env := sourceEnv(pg)
	if _, stderr, err := ctl(t, env, "source", "create", "bastion", "-parser", "sshd"); err != nil {
		t.Fatalf("source create bastion: %v\n%s", err, stderr)
	}
	return pg, env
}

// shortSum trả 12 ký tự đầu của SHA-256 của b, tính độc lập với mã đang thử.
func shortSum(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])[:12]
}

// createToken chạy `token create` cho nguồn id và trả token in ra stdout.
func createToken(t *testing.T, env []string, id string) string {
	t.Helper()
	stdout, stderr, err := ctl(t, env, "token", "create", id)
	if err != nil {
		t.Fatalf("token create %s: %v\n%s", id, err, stderr)
	}
	return strings.TrimSuffix(stdout, "\n")
}

// identityRows chạy một lệnh list và trả hai cột đầu cùng cột thu hồi của từng dòng, dạng "mã nguồn
// -" khi chưa thu hồi và "mã nguồn revoked" khi đã thu hồi. Ngày cụ thể đổi theo lần chạy nên không so.
func identityRows(t *testing.T, env []string, head string, args ...string) []string {
	t.Helper()
	stdout, stderr, err := ctl(t, env, args...)
	if err != nil {
		t.Fatalf("%v: %v\n%s", args, err, stderr)
	}
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if got := strings.Fields(lines[0]); !cmp.Equal(got, []string{head, "SOURCE", "CREATED", "REVOKED"}) {
		t.Fatalf("dòng tiêu đề = %q", lines[0])
	}
	var rows []string
	for _, l := range lines[1:] {
		f := strings.Fields(l)
		if len(f) != 4 {
			t.Fatalf("dòng %q không đủ bốn cột", l)
		}
		revoked := f[3]
		if revoked != "-" {
			if _, err := time.Parse(time.RFC3339, revoked); err != nil {
				t.Fatalf("cột thu hồi %q không phải thời điểm: %v", revoked, err)
			}
			revoked = "revoked"
		}
		rows = append(rows, f[0]+" "+f[1]+" "+revoked)
	}
	return rows
}

// databaseText trả mọi dòng của mọi bảng người dùng trong database, mỗi dòng ở dạng chữ. Cột bytea
// hiện ra dạng hex.
func databaseText(t *testing.T, pg logging.Secret) string {
	t.Helper()
	conn := connectPostgres(t, pg)
	rows, err := conn.Query(t.Context(), `SELECT table_schema, table_name FROM information_schema.tables
		WHERE table_type = 'BASE TABLE' AND table_schema NOT IN ('pg_catalog', 'information_schema')`)
	if err != nil {
		t.Fatal(err)
	}
	tables, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (pgx.Identifier, error) {
		var schema, name string
		err := r.Scan(&schema, &name)
		return pgx.Identifier{schema, name}, err
	})
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	for _, table := range tables {
		rows, err := conn.Query(t.Context(), "SELECT x::text FROM "+table.Sanitize()+" AS x")
		if err != nil {
			t.Fatalf("đọc %s: %v", table.Sanitize(), err)
		}
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatalf("đọc %s: %v", table.Sanitize(), err)
		}
		for _, l := range lines {
			all.WriteString(l + "\n")
		}
	}
	return all.String()
}

// TestTokenCreate_OnlyHashStored_T05: token ra stdout đúng một lần, không vào stderr, và không nằm ở
// bảng nào dưới dạng nào: cả database chỉ có mã băm, nên lộ database không phải là lộ token.
func TestTokenCreate_OnlyHashStored_T05(t *testing.T) {
	t.Parallel()
	pg, env := identityEnv(t)

	stdout, stderr, err := ctl(t, env, "token", "create", "bastion")
	if err != nil {
		t.Fatalf("token create: %v\n%s", err, stderr)
	}
	// 4 ký tự tiền tố và 43 ký tự base64url của 32 byte ngẫu nhiên.
	if !regexp.MustCompile(`^sgo_[A-Za-z0-9_-]{43}\n$`).MatchString(stdout) {
		t.Fatalf("stdout không phải đúng một token (dài %d)", len(stdout))
	}
	token := strings.TrimSuffix(stdout, "\n")
	want := "token " + shortSum([]byte(token)) + " of source bastion created; usable within 10 seconds"
	if !strings.Contains(stderr, want) || strings.Contains(stderr, token[4:]) {
		t.Errorf("stderr = %q, muốn có %q và không có token", stderr, want)
	}

	random, err := base64.RawURLEncoding.DecodeString(token[4:])
	if err != nil || len(random) != 32 {
		t.Fatalf("phần sau tiền tố không phải 32 byte base64url: %d byte, %v", len(random), err)
	}
	dump := databaseText(t, pg)
	sum := sha256.Sum256([]byte(token))
	if !strings.Contains(dump, hex.EncodeToString(sum[:])) {
		t.Fatalf("không thấy mã băm trong database: phép quét không nhìn vào bảng danh tính")
	}
	for name, secret := range map[string]string{
		"token":                 token[4:],
		"token dạng hex":        hex.EncodeToString([]byte(token[4:])),
		"byte ngẫu nhiên (hex)": hex.EncodeToString(random),
	} {
		if strings.Contains(dump, secret) {
			t.Errorf("database chứa %s", name)
		}
	}

	if second := createToken(t, env, "bastion"); second == token {
		t.Error("hai lần tạo ra cùng một token")
	}
}

// TestToken_ListAndRevoke: list cho thấy mã 12 ký tự, nguồn và lúc thu hồi; thu hồi chỉ đánh dấu
// đúng token đó, không xoá dòng, gõ lại lần nữa vẫn được. Mã lạ là lỗi mã 1, mã sai dạng là mã 2,
// và lệnh bị từ chối không tăng số phiên bản.
func TestToken_ListAndRevoke(t *testing.T) {
	t.Parallel()
	pg, env := identityEnv(t)
	if rows := identityRows(t, env, "TOKEN", "token", "list"); len(rows) != 0 {
		t.Fatalf("chưa tạo gì mà list có %v", rows)
	}
	first, second := shortSum([]byte(createToken(t, env, "bastion"))), shortSum([]byte(createToken(t, env, "bastion")))

	_, stderr, err := ctl(t, env, "token", "revoke", first)
	if err != nil {
		t.Fatalf("token revoke: %v\n%s", err, stderr)
	}
	if want := "token " + first + " of source bastion revoked at "; !strings.Contains(stderr, want) {
		t.Errorf("stderr = %q, muốn có %q", stderr, want)
	}
	// Danh sách xếp theo nguồn rồi theo lúc tạo.
	want := []string{first + " bastion revoked", second + " bastion -"}
	if diff := cmp.Diff(want, identityRows(t, env, "TOKEN", "token", "list")); diff != "" {
		t.Errorf("token list (-muốn +nhận):\n%s", diff)
	}
	// Đọc thẳng từ bảng vì danh sách chỉ in tới giây: hai lần thu hồi liền nhau cùng một giây.
	conn := connectPostgres(t, pg)
	revokedAt := func() (at time.Time) {
		t.Helper()
		if err := conn.QueryRow(t.Context(), "SELECT revoked_at FROM siem.source_identities WHERE revoked_at IS NOT NULL").Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	firstTime := revokedAt()
	if _, stderr, err := ctl(t, env, "token", "revoke", strings.ToUpper(first)); err != nil {
		t.Errorf("thu hồi lần hai, gõ chữ hoa: %v\n%s", err, stderr)
	}
	if again := revokedAt(); !again.Equal(firstTime) {
		t.Errorf("thu hồi lần hai đổi thời điểm từ %v thành %v", firstTime, again)
	}

	version := sourceVersion(t, pg)
	for _, tc := range []struct {
		name string
		args []string
		code int
		says string
	}{
		{name: "mã lạ", args: []string{"token", "revoke", "000000000000"}, code: 1, says: "not found"},
		{name: "mã của token đem thu hồi như chứng chỉ", args: []string{"source", "cert", "revoke", second}, code: 1, says: "not found"},
		{name: "mã 11 ký tự", args: []string{"token", "revoke", second[:11]}, code: 2, says: "12 to 64 hex"},
		{name: "mã không phải hex", args: []string{"token", "revoke", "zzzzzzzzzzzz"}, code: 2, says: "12 to 64 hex"},
		{name: "cấp cho nguồn không có", args: []string{"token", "create", "mail"}, code: 1, says: "unknown source"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout, _, err := ctl(t, env, tc.args...)
			if siemctl.ExitCode(err) != tc.code || !strings.Contains(err.Error(), tc.says) {
				t.Errorf("lỗi = %v, muốn mã %d nêu %q", err, tc.code, tc.says)
			}
			if stdout != "" {
				t.Errorf("lệnh bị từ chối mà stdout có %d byte", len(stdout))
			}
		})
	}
	if got := sourceVersion(t, pg); got != version {
		t.Errorf("số phiên bản = %d, muốn giữ %d sau các lệnh bị từ chối", got, version)
	}
}

// TestTokenRevoke_AmbiguousID: hai mã băm trùng 12 ký tự đầu thì lệnh thu hồi không tự chọn: nó lỗi,
// in cả hai mã đầy đủ, và nhận một mã dài hơn.
func TestTokenRevoke_AmbiguousID(t *testing.T) {
	t.Parallel()
	pg, env := identityEnv(t)
	// Hai SHA-256 trùng 12 ký tự đầu không tạo được bằng token thật, nên đưa thẳng mã băm vào kho.
	store := source.NewStore(connectPostgres(t, pg), []string{"sshd"})
	a := [32]byte{0x9f, 0x2c, 0x31, 0xab, 0x04, 0xde, 0x11}
	b := [32]byte{0x9f, 0x2c, 0x31, 0xab, 0x04, 0xde, 0x22}
	for _, sum := range [][32]byte{a, b} {
		if err := store.AddIdentity(t.Context(), source.KindToken, sum, "bastion"); err != nil {
			t.Fatal(err)
		}
	}
	fullA, fullB := hex.EncodeToString(a[:]), hex.EncodeToString(b[:])

	_, _, err := ctl(t, env, "token", "revoke", "9f2c31ab04de")
	if siemctl.ExitCode(err) != 1 || !strings.Contains(err.Error(), fullA) || !strings.Contains(err.Error(), fullB) {
		t.Fatalf("lỗi = %v, muốn mã 1 và in cả hai mã đầy đủ", err)
	}
	want := []string{"9f2c31ab04de bastion -", "9f2c31ab04de bastion -"}
	if diff := cmp.Diff(want, identityRows(t, env, "TOKEN", "token", "list")); diff != "" {
		t.Fatalf("mã mơ hồ mà đã đổi gì đó (-muốn +nhận):\n%s", diff)
	}

	if _, stderr, err := ctl(t, env, "token", "revoke", fullB[:14]); err != nil {
		t.Fatalf("mã dài hơn: %v\n%s", err, stderr)
	}
	conn := connectPostgres(t, pg)
	for sum, revoked := range map[[32]byte]bool{a: false, b: true} {
		var got bool
		err := conn.QueryRow(t.Context(), "SELECT revoked_at IS NOT NULL FROM siem.source_identities WHERE sha256 = $1", sum[:]).Scan(&got)
		if err != nil || got != revoked {
			t.Errorf("mã %x: đã thu hồi = %v (%v), muốn %v", sum[:7], got, err, revoked)
		}
	}
}

// TestSourceCert_AddListRevoke: chứng chỉ được nhận diện bằng SHA-256 của DER, đúng số mà cửa syslog
// tính lúc bắt tay. Một chứng chỉ chỉ thuộc một nguồn.
func TestSourceCert_AddListRevoke(t *testing.T) {
	t.Parallel()
	_, env := identityEnv(t)
	if _, stderr, err := ctl(t, env, "source", "create", "mail", "-parser", "sshd"); err != nil {
		t.Fatalf("source create mail: %v\n%s", err, stderr)
	}
	cert := testkit.NewPKI(t).Client(t, "bastion", time.Now().Add(time.Hour))
	short := cert.Fingerprint[:12]

	stdout, stderr, err := ctl(t, env, "source", "cert", "add", "bastion", "-file", cert.CertFile)
	if err != nil {
		t.Fatalf("source cert add: %v\n%s", err, stderr)
	}
	if want := "certificate " + short + " of source bastion added; usable within 10 seconds"; stdout != "" || !strings.Contains(stderr, want) {
		t.Errorf("stdout = %q, stderr = %q; muốn stdout trống và stderr có %q", stdout, stderr, want)
	}
	if _, _, err := ctl(t, env, "source", "cert", "add", "mail", "-file", cert.CertFile); siemctl.ExitCode(err) != 1 || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("cùng chứng chỉ cho nguồn thứ hai: lỗi = %v, muốn mã 1 already exists", err)
	}
	if rows := identityRows(t, env, "TOKEN", "token", "list"); len(rows) != 0 {
		t.Errorf("chứng chỉ hiện trong token list: %v", rows)
	}
	if diff := cmp.Diff([]string{short + " bastion -"}, identityRows(t, env, "CERT", "source", "cert", "list")); diff != "" {
		t.Errorf("source cert list (-muốn +nhận):\n%s", diff)
	}
	if _, stderr, err := ctl(t, env, "source", "cert", "revoke", short); err != nil {
		t.Fatalf("source cert revoke: %v\n%s", err, stderr)
	}
	if diff := cmp.Diff([]string{short + " bastion revoked"}, identityRows(t, env, "CERT", "source", "cert", "list")); diff != "" {
		t.Errorf("sau thu hồi (-muốn +nhận):\n%s", diff)
	}
}

// TestSourceCert_RejectsFile: tệp không dùng được thì lỗi mã 2 và không ghi gì. Tệp có khoá riêng bị
// từ chối kể cả khi nó cũng có chứng chỉ: khoá riêng của nguồn không có việc gì ở máy quản trị.
func TestSourceCert_RejectsFile(t *testing.T) {
	t.Parallel()
	pg, env := identityEnv(t)
	version := sourceVersion(t, pg)
	cert := testkit.NewPKI(t).Client(t, "bastion", time.Now().Add(time.Hour))
	certPEM, keyPEM := readFile(t, cert.CertFile), readFile(t, cert.KeyFile)
	dir := t.TempDir()

	for _, tc := range []struct {
		name    string
		content string // rỗng và missing false: tệp rỗng
		missing bool
		says    string
	}{
		{name: "chỉ có khoá riêng", content: keyPEM, says: "private key"},
		{name: "chứng chỉ rồi khoá riêng", content: certPEM + keyPEM, says: "private key"},
		{name: "khoá riêng hỏng phần thân", content: certPEM + "-----BEGIN RSA PRIVATE KEY-----\n!!!\n", says: "private key"},
		{name: "không có khối PEM nào", content: "hello\n", says: "no PEM certificate"},
		{name: "tệp rỗng", says: "no PEM certificate"},
		{name: "khối chứng chỉ rác", content: "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n", says: "certificate"},
		{name: "tệp không có", missing: true, says: "read certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-"))
			if !tc.missing {
				if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, _, err := ctl(t, env, "source", "cert", "add", "bastion", "-file", path)
			if siemctl.ExitCode(err) != 2 || !strings.Contains(err.Error(), tc.says) {
				t.Errorf("lỗi = %v, muốn mã 2 nêu %q", err, tc.says)
			}
		})
	}
	if got := sourceVersion(t, pg); got != version {
		t.Errorf("số phiên bản = %d, muốn giữ %d", got, version)
	}
}

// readFile đọc cả tệp thành chuỗi.
func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: tệp do chính bài test sinh ra
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// envVia trả môi trường của các lệnh source với PostgreSQL đứng sau một proxy, để bài thử cắt đường
// đúng lúc.
func envVia(t *testing.T, pg logging.Secret) (*testkit.Proxy, []string) {
	t.Helper()
	u, err := url.Parse(pg.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	proxy := testkit.NewProxy(t, u.Host)
	u.Host = proxy.Addr()
	return proxy, sourceEnv(logging.Secret(u.String()))
}

// TestTokenCreate_PostgresDies: đứt trước COMMIT thì không token nào được in vì chắc chắn nó chưa
// được ghi. Đứt đúng lúc COMMIT thì không ai biết đã ghi hay chưa: token được in kèm cảnh báo, để nếu
// đã ghi thì người vận hành vẫn có nó. Cả hai trả mã 1.
func TestTokenCreate_PostgresDies(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		pattern string // đường đứt khi client gửi khúc chứa chuỗi này
		deliver bool   // PostgreSQL có nhận khúc đó trước khi đứt không
		printed bool
		stored  int
	}{
		{name: "đứt khi chèn", pattern: "INSERT INTO siem.source_identities", printed: false, stored: 0},
		{name: "COMMIT không tới nơi", pattern: "commit\x00", printed: true, stored: 0},
		{name: "COMMIT tới nơi, mất câu trả lời", pattern: "commit\x00", deliver: true, printed: true, stored: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pg, _ := identityEnv(t)
			proxy, env := envVia(t, pg)
			proxy.CutAt(tc.pattern, tc.deliver)

			stdout, stderr, err := ctl(t, env, "token", "create", "bastion")
			if siemctl.ExitCode(err) != 1 {
				t.Fatalf("mã thoát %d (%v), muốn 1\n%s", siemctl.ExitCode(err), err, stderr)
			}
			warned := strings.Contains(stderr, "it may not work; check with `siemctl token list`")
			if printed := stdout != ""; printed != tc.printed || warned != tc.printed {
				t.Errorf("in token = %v, cảnh báo = %v, muốn cả hai là %v\nstderr: %s", printed, warned, tc.printed, stderr)
			}
			// Đọc bằng đường thẳng, không qua proxy.
			if rows := identityRows(t, sourceEnv(pg), "TOKEN", "token", "list"); len(rows) != tc.stored {
				t.Errorf("kho có %d token, muốn %d", len(rows), tc.stored)
			}
		})
	}
}
