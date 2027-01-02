//go:build integration

package siemctl_test

import (
	"bytes"
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/siemctl"
	"github.com/duongbui234/siem-go/internal/source"
)

// Seam: siemctl.Run(source ...) trên PostgreSQL thật của lab (LLD 03 mục 3.2, 9). Mỗi bài một
// database riêng đã migrate.

// sourceEnv trả môi trường của các lệnh source: chỉ DSN quản trị của database test, đúng thứ duy
// nhất các lệnh đó cần.
func sourceEnv(pg logging.Secret) []string {
	return []string{"SIEM_POSTGRES_ADMIN_DSN=" + pg.Reveal()}
}

// ctl chạy một lệnh siemctl như một script gọi (không có terminal), và trả riêng stdout, stderr cùng lỗi
// để bài thử kiểm được dữ liệu đi ra đường nào.
func ctl(t *testing.T, env []string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	return ctlWith(t, siemctl.Stdin{}, env, args...)
}

// ctlWith như ctl, với đường vào do bài thử đưa: dùng cho lệnh hỏi lại người vận hành.
func ctlWith(t *testing.T, in siemctl.Stdin, env []string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var out, errOut bytes.Buffer
	err = siemctl.Run(t.Context(), args, env, in, &out, &errOut)
	return out.String(), errOut.String(), err
}

// listSources chạy `source list` và trả bốn cột đầu (tên, parser, múi giờ, lớp) của từng nguồn.
// Cột ngày tạo thay đổi theo lần chạy nên không so; khoảng trắng giữa các cột cũng không so.
func listSources(t *testing.T, env []string) []string {
	t.Helper()
	stdout, stderr, err := ctl(t, env, "source", "list")
	if err != nil {
		t.Fatalf("source list: %v\n%s", err, stderr)
	}
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if got := strings.Fields(lines[0]); !cmp.Equal(got, []string{"SOURCE", "PARSER", "TIMEZONE", "CLASS", "CREATED", "MASK", "LIMIT"}) {
		t.Fatalf("dòng tiêu đề = %q", lines[0])
	}
	var rows []string
	for _, l := range lines[1:] {
		f := strings.Fields(l)
		if len(f) != 7 {
			t.Fatalf("dòng %q không đủ bảy cột", l)
		}
		rows = append(rows, strings.Join(f[:4], " "))
	}
	return rows
}

// TestSourceCreate_ThenList: tạo nguồn xong thì `source list` thấy nó với giá trị mặc định (UTC,
// lớp 0) hay giá trị đã khai, xếp theo tên. Lời báo đi ra stderr, stdout của lệnh tạo để trống.
func TestSourceCreate_ThenList(t *testing.T) {
	t.Parallel()
	pg := testkit.MigratedPostgres(t)
	env := sourceEnv(pg)
	adminExec(t, pg, "INSERT INTO siem.storage_classes (class, retention_days) VALUES (2, 30)")

	stdout, stderr, err := ctl(t, env, "source", "create", "web-09", "-parser", "syslog3164", "-tz", "Asia/Ho_Chi_Minh", "-class", "2")
	if err != nil {
		t.Fatalf("source create web-09: %v\n%s", err, stderr)
	}
	if stdout != "" || !strings.Contains(stderr, "source web-09 created") {
		t.Errorf("stdout = %q, stderr = %q; muốn stdout trống, lời báo ở stderr", stdout, stderr)
	}
	if _, stderr, err = ctl(t, env, "source", "create", "bastion", "-parser", "sshd"); err != nil {
		t.Fatalf("source create bastion: %v\n%s", err, stderr)
	}

	want := []string{"bastion sshd UTC 0", "web-09 syslog3164 Asia/Ho_Chi_Minh 2"}
	if diff := cmp.Diff(want, listSources(t, env)); diff != "" {
		t.Errorf("source list (-muốn +nhận):\n%s", diff)
	}
}

// TestSourceConfirm: confirm ghi đúng phiên bản hiện tại là đã xác nhận, không tăng phiên bản, và in
// số dòng đang được xác nhận để người vận hành thấy mình đang đồng ý điều gì.
func TestSourceConfirm(t *testing.T) {
	t.Parallel()
	pg, env := identityEnv(t)
	createToken(t, env, "bastion")
	version := sourceVersion(t, pg)

	stdout, stderr, err := ctl(t, env, "source", "confirm")
	if err != nil {
		t.Fatalf("source confirm: %v\n%s", err, stderr)
	}
	want := "version " + strconv.FormatInt(version, 10) + " confirmed: 1 sources, 1 identities"
	if stdout != "" || !strings.Contains(stderr, want) {
		t.Errorf("stdout = %q, stderr = %q; muốn stderr có %q", stdout, stderr, want)
	}
	var confirmed int64
	err = connectPostgres(t, pg).QueryRow(t.Context(), "SELECT confirmed FROM siem.config_versions WHERE kind = 'sources'").Scan(&confirmed)
	if err != nil || confirmed != version || sourceVersion(t, pg) != version {
		t.Errorf("confirmed = %d, version = %d (%v), muốn cả hai là %d", confirmed, sourceVersion(t, pg), err, version)
	}
}

// unchanged bắt lỗi nếu bảng nguồn hay số phiên bản đã khác mức rows và version: dùng sau một lệnh
// bị từ chối để chắc nó không ghi gì.
func unchanged(t *testing.T, pg logging.Secret, rows []string, version int64) {
	t.Helper()
	if diff := cmp.Diff(rows, listSources(t, sourceEnv(pg))); diff != "" {
		t.Errorf("bảng nguồn đã đổi (-trước +sau):\n%s", diff)
	}
	if got := sourceVersion(t, pg); got != version {
		t.Errorf("số phiên bản = %d, muốn giữ %d", got, version)
	}
}

// sourceVersion đọc số phiên bản của bảng nguồn.
func sourceVersion(t *testing.T, pg logging.Secret) int64 {
	t.Helper()
	var v int64
	err := connectPostgres(t, pg).QueryRow(t.Context(), "SELECT version FROM siem.config_versions WHERE kind = 'sources'").Scan(&v)
	if err != nil {
		t.Fatalf("đọc số phiên bản: %v", err)
	}
	return v
}

// TestSourceCreate_ReservedNames: ba tên dành riêng và tên sai dạng bị từ chối với mã thoát 2, chưa
// ghi gì. Hai tên dài đúng 2 và 32 ký tự là hợp lệ.
func TestSourceCreate_ReservedNames(t *testing.T) {
	t.Parallel()
	pg := testkit.MigratedPostgres(t)
	env := sourceEnv(pg)
	long := strings.Repeat("a", 32)
	for _, name := range []string{"audit", "findings", "smoke", "a", long + "a", "Bastion", "1web", "web_09", "web 09", ""} {
		t.Run(name, func(t *testing.T) {
			_, stderr, err := ctl(t, env, "source", "create", name, "-parser", "sshd")
			if siemctl.ExitCode(err) != 2 || !strings.Contains(err.Error(), "reserved") {
				t.Errorf("tên %q: lỗi = %v, muốn mã 2 nêu luật đặt tên\n%s", name, err, stderr)
			}
		})
	}
	unchanged(t, pg, nil, 0)

	for _, name := range []string{"ab", long} {
		if _, stderr, err := ctl(t, env, "source", "create", name, "-parser", "sshd"); err != nil {
			t.Errorf("tên %q: %v\n%s", name, err, stderr)
		}
	}
}

// TestSourceCreate_RejectsBadInput: parser, múi giờ hay lớp thời hạn sai thì mã thoát 2, lỗi nêu giá
// trị sai, và không dòng nào hay số phiên bản nào đổi. Tên đã có là mã 1: dòng lệnh đúng, kho từ chối.
// Các ca dùng chung một database nên chạy lần lượt.
func TestSourceCreate_RejectsBadInput(t *testing.T) {
	t.Parallel()
	pg := testkit.MigratedPostgres(t)
	env := sourceEnv(pg)
	if _, stderr, err := ctl(t, env, "source", "create", "bastion", "-parser", "sshd"); err != nil {
		t.Fatalf("source create bastion: %v\n%s", err, stderr)
	}
	before, version := listSources(t, env), sourceVersion(t, pg)

	tests := []struct {
		name string
		args []string // phần đứng sau "source create web"
		want string   // một đoạn của thông điệp lỗi
	}{
		{name: "parser lạ", args: []string{"-parser", "khong-co"}, want: `"khong-co": this binary has apache, auditd, bind, cef, cloudtrail, dhcp, dnsmasq, docker, fortigate, iis, kubernetes-audit, leef, linux-auth, mysql, nginx, pfsense, postgresql, postgresql-json, powershell, sshd, suricata, syslog3164, syslog5424, sysmon, windows, windows-security, windows-system`},
		{name: "parser rỗng", args: []string{"-parser", ""}, want: "unknown parser"},
		{name: "múi giờ lạ", args: []string{"-parser", "sshd", "-tz", "Asia/Hanoi"}, want: `unknown timezone "Asia/Hanoi"`},
		{name: "múi giờ rỗng", args: []string{"-parser", "sshd", "-tz", ""}, want: "unknown timezone"},
		{name: "múi giờ của máy gõ lệnh", args: []string{"-parser", "sshd", "-tz", "Local"}, want: `unknown timezone "Local"`},
		{name: "lớp chưa khai", args: []string{"-parser", "sshd", "-class", "3"}, want: "storage class not declared"},
		{name: "lớp ngoài khoảng", args: []string{"-parser", "sshd", "-class", "100000"}, want: "storage class not declared"},
		{name: "lớp âm", args: []string{"-parser", "sshd", "-class", "-1"}, want: "storage class not declared"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, stderr, err := ctl(t, env, append([]string{"source", "create", "web"}, tt.args...)...)
			if siemctl.ExitCode(err) != 2 || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("source create web %q: lỗi = %v, muốn mã 2 chứa %q\n%s", tt.args, err, tt.want, stderr)
			}
		})
	}

	_, _, err := ctl(t, env, "source", "create", "bastion", "-parser", "syslog5424")
	if siemctl.ExitCode(err) != 1 || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("tên đã có: lỗi = %v, muốn mã 1 nói đã có", err)
	}
	unchanged(t, pg, before, version)
}

// TestSourceUpdate_ChangesOnlyGivenFlags: chỉ trường có cờ mới đổi, kể cả "-class 0"; nguồn không có
// và giá trị sai đều không đổi gì.
func TestSourceUpdate_ChangesOnlyGivenFlags(t *testing.T) {
	t.Parallel()
	pg := testkit.MigratedPostgres(t)
	env := sourceEnv(pg)
	adminExec(t, pg, "INSERT INTO siem.storage_classes (class, retention_days) VALUES (2, 30)")
	steps := []struct {
		args []string
		want string // dòng của nguồn sau bước này
	}{
		{args: []string{"create", "web", "-parser", "sshd", "-tz", "Asia/Tokyo", "-class", "2"}, want: "web sshd Asia/Tokyo 2"},
		{args: []string{"update", "web", "-parser", "syslog5424"}, want: "web syslog5424 Asia/Tokyo 2"},
		{args: []string{"update", "web", "-class", "0"}, want: "web syslog5424 Asia/Tokyo 0"},
		{args: []string{"update", "web", "-tz", "UTC"}, want: "web syslog5424 UTC 0"},
	}
	for i, s := range steps {
		if _, stderr, err := ctl(t, env, append([]string{"source"}, s.args...)...); err != nil {
			t.Fatalf("%v: %v\n%s", s.args, err, stderr)
		}
		unchanged(t, pg, []string{s.want}, int64(i+1))
	}

	before := []string{"web syslog5424 UTC 0"}
	for _, tt := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{name: "nguồn không có", args: []string{"update", "mail", "-parser", "sshd"}, code: 1, want: "unknown source"},
		{name: "múi giờ lạ kèm parser đúng", args: []string{"update", "web", "-parser", "sshd", "-tz", "Mars/Olympus"}, code: 2, want: "unknown timezone"},
		{name: "lớp chưa khai", args: []string{"update", "web", "-class", "5"}, code: 2, want: "storage class not declared"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := ctl(t, env, append([]string{"source"}, tt.args...)...)
			if siemctl.ExitCode(err) != tt.code || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("source %v: lỗi = %v, muốn mã %d chứa %q", tt.args, err, tt.code, tt.want)
			}
		})
	}
	unchanged(t, pg, before, int64(len(steps)))
}

// TestSourceMask_Flag_T39: nguồn mới được che, `-mask=false` tắt, `-mask` bật lại, và `update` không nhắc cờ thì giữ
// nguyên. Cột MASK của `source list` là chỗ người vận hành thấy nguồn nào đang giữ nguyên mật khẩu.
func TestSourceMask_Flag_T39(t *testing.T) {
	t.Parallel()
	env := sourceEnv(testkit.MigratedPostgres(t))
	column := func(args ...string) string {
		t.Helper()
		if _, stderr, err := ctl(t, env, append([]string{"source"}, args...)...); err != nil {
			t.Fatalf("source %v: %v\n%s", args, err, stderr)
		}
		out, stderr, err := ctl(t, env, "source", "list")
		if err != nil {
			t.Fatalf("source list: %v\n%s", err, stderr)
		}
		f := strings.Fields(strings.Split(out, "\n")[1])
		return f[5]
	}
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"create", "web", "-parser", "sshd", "-mask=false"}, "off"},
		{[]string{"update", "web", "-tz", "Asia/Tokyo"}, "off"},
		{[]string{"update", "web", "-mask"}, "on"},
		{[]string{"update", "web", "-parser", "syslog5424"}, "on"},
		{[]string{"update", "web", "-mask=false"}, "off"},
	} {
		if got := column(tt.args...); got != tt.want {
			t.Errorf("sau source %v: cột MASK = %q, muốn %q", tt.args, got, tt.want)
		}
	}
}

// TestSourceLimit: nguồn mới có 2 MB mỗi giây; `source limit` đổi được nó, nói khi nào có hiệu lực, và để lại đúng một dòng
// kiểm toán dù gõ hai lần; số không dùng được là mã thoát 2 và không đổi gì.
func TestSourceLimit(t *testing.T) {
	t.Parallel()
	pg := testkit.MigratedPostgres(t)
	env := sourceEnv(pg)
	if _, stderr, err := ctl(t, env, "source", "create", "fw-1", "-parser", "sshd"); err != nil {
		t.Fatalf("source create: %v\n%s", err, stderr)
	}
	// limit đọc cột LIMIT của nguồn duy nhất.
	limit := func() string {
		t.Helper()
		out, stderr, err := ctl(t, env, "source", "list")
		if err != nil {
			t.Fatalf("source list: %v\n%s", err, stderr)
		}
		return strings.Fields(strings.Split(out, "\n")[1])[6]
	}
	if got := limit(); got != "2000000" {
		t.Errorf("hạn mức của nguồn mới = %s, muốn 2000000", got)
	}
	for _, want := range []string{"source fw-1: limit 3000000 bytes per second, in effect within 10 seconds\n", "source fw-1 unchanged\n"} {
		stdout, stderr, err := ctl(t, env, "source", "limit", "fw-1", "3000000")
		if err != nil || stdout != "" || stderr != want {
			t.Errorf("source limit: %v, stdout %q, stderr %q; muốn %q", err, stdout, stderr, want)
		}
	}
	if got := limit(); got != "3000000" {
		t.Errorf("hạn mức sau khi đổi = %s, muốn 3000000", got)
	}

	for _, tt := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"fw-1", "99999"}, 2, "want 100000 to 1000000000"},
		{[]string{"fw-1", "1000000001"}, 2, "want 100000 to 1000000000"},
		{[]string{"fw-1", "-1"}, 2, "want 100000 to 1000000000"},
		{[]string{"fw-1", "3MB"}, 2, "whole number of bytes per second"},
		{[]string{"fw-1", "3000000.5"}, 2, "whole number of bytes per second"},
		{[]string{"fw-1"}, 2, "needs a source name"},
		{[]string{"fw-1", "3000000", "4000000"}, 2, "needs a source name"},
		{[]string{"khong-co", "3000000"}, 1, "unknown source"},
	} {
		_, _, err := ctl(t, env, append([]string{"source", "limit"}, tt.args...)...)
		if siemctl.ExitCode(err) != tt.code || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("source limit %v = %v, muốn mã %d chứa %q", tt.args, err, tt.code, tt.want)
		}
	}
	var lines int
	var detail string
	err := connectPostgres(t, pg).QueryRow(t.Context(),
		"SELECT count(*), coalesce(max(detail::text), '') FROM siem.audit_log WHERE action = 'source.update' AND object = 'fw-1' AND result = 'ok'").Scan(&lines, &detail)
	if err != nil || lines != 1 || strings.ReplaceAll(detail, " ", "") != `{"max_bytes_per_second":3000000}` {
		t.Errorf("kiểm toán = %d dòng, %s (%v); muốn một dòng mang hạn mức mới", lines, detail, err)
	}
}

// TestSourceCreate_AtCeiling: đủ trần số nguồn thì `source create` từ chối với mã 1 và không ghi gì.
func TestSourceCreate_AtCeiling(t *testing.T) {
	t.Parallel()
	pg := testkit.MigratedPostgres(t)
	adminExec(t, pg, "INSERT INTO siem.sources (source_id, parser) SELECT 's' || g, 'sshd' FROM generate_series(1, "+
		strconv.Itoa(source.MaxSources)+") g")

	_, _, err := ctl(t, sourceEnv(pg), "source", "create", "web", "-parser", "sshd")
	if siemctl.ExitCode(err) != 1 || !strings.Contains(err.Error(), "limit reached: 10000 sources") {
		t.Errorf("lỗi = %v, muốn mã 1 nói đã đủ 10000 nguồn", err)
	}
	if got := sourceVersion(t, pg); got != 0 {
		t.Errorf("số phiên bản = %d, muốn giữ 0", got)
	}
}

// adminExec chạy một câu SQL bằng tài khoản quản trị, để dựng tình huống mà siemctl không có lệnh
// (khai lớp thời hạn, sửa tay một dòng).
func adminExec(t *testing.T, pg logging.Secret, stmt string) {
	t.Helper()
	conn := connectPostgres(t, pg)
	if _, err := conn.Exec(t.Context(), stmt); err != nil {
		t.Fatalf("%s: %v", stmt, err)
	}
}

// connectPostgres mở một kết nối tới pg và đóng nó khi bài xong.
func connectPostgres(t *testing.T, pg logging.Secret) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), pg.Reveal())
	if err != nil {
		t.Fatalf("kết nối: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}
