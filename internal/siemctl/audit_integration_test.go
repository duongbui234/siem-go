//go:build integration

package siemctl_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/archive"
	"github.com/duongbui234/siem-go/internal/lookup/lookuptest"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/reconcile"
	"github.com/duongbui234/siem-go/internal/siemctl"
	"github.com/duongbui234/siem-go/internal/source"
)

// Seam: siemctl.Run trên PostgreSQL thật của lab, đọc lại siem.audit_log (LLD 07 mục 3.6).

// Loại của một lệnh trong bảng của TestSiemctl_EveryMutationAudited.
const (
	writes    = "đổi dữ liệu"        // bài này chạy nó và đòi dòng kiểm toán
	writesIn  = "đổi dữ liệu, riêng" // cần thứ bài này không dựng; dòng kiểm toán được giữ ở audit_internal_integration_test.go hay bài nêu cạnh lệnh
	reads     = "chỉ đọc"
	localOnly = "chỉ ghi tệp trên máy" // block --local, dùng khi PostgreSQL chết, nên không ghi được
)

// commandKinds xếp loại mọi lệnh của siemctl. Thêm lệnh mới mà không thêm vào đây thì bài thử đỏ.
var commandKinds = map[string]string{
	"migrate up": writes, "migrate down": writes,
	"source create": writes, "source update": writes, "source limit": writes, "source confirm": writes, "source list": reads, "source health": reads,
	"source accept-format": writes,
	"source cert add":      writes, "source cert revoke": writes, "source cert list": reads,
	"source cert block": localOnly, "source cert unblock": localOnly,
	"source address add": writes, "source address remove": writes, "source address list": reads,
	"parser add": writes, "parser update": writes, "parser list": reads, "parser show": reads,
	"parser test": reads, "parser samples": reads,
	"lookup load": writes, "lookup list": reads, "lookup show": reads,
	// Không danh sách đi kèm nào đòi khoá, nên "feed key" được giữ ở TestAudit_FeedKeyRecorded_T11.
	"feed list": reads, "feed enable": writes, "feed disable": writes, "feed key": writesIn,
	"token create": writes, "token revoke": writes, "token list": reads, "token block": localOnly, "token unblock": localOnly,
	"retention set": writes, "retention show": reads,
	"reconcile run": writes, "reconcile ack": writes, "reconcile status": reads,
	"archive ack": writes, "archive status": reads, "archive verify": reads,
	"backup run": writesIn, "backup kit check": writes, "backup status": reads, "backup kit": reads, "backup keygen": reads,
	"restore verify": writes,
	"issues":         reads,
	"notify add":     writes, "notify update": writes, "notify test": writes, "notify retry": writes, "notify drop": writes, "notify list": reads,
	"smoke": writesIn, "smoke setup": writes, "smoke status": reads,
	"role create": writes, "role update": writes, "role list": reads,
	"user create": writes, "user password": writes, "user role": writes, "user disable": writes, "user enable": writes,
	"user unlock": writes, "user mfa-remove": writes, "user list": reads,
	"user link": writes, "user unlink": writes, "user first-admin": writes,
	"apikey create": writes, "apikey revoke": writes, "apikey list": reads,
	"audit list": reads, "audit verify": reads, "audit restored": writesIn, // cần kho sự kiện: internal/e2e/auditcopy_test.go
	"install timezone": writes,
	// Ghi tệp của bản cài và gọi Docker. Mọi thay đổi trong kho đi qua lệnh siemctl khác chạy trong image, và mỗi lệnh
	// đó tự ghi kiểm toán.
	"install": localOnly,
	// Chạy docker compose của bản cài. Lệnh siemctl chạy trong đó tự ghi kiểm toán.
	"compose": localOnly,
	// Đổi tệp của bản cài và gọi Docker. Thứ duy nhất đổi trong kho là migration, chạy bằng `siemctl migrate up` trong
	// image mới và lệnh đó tự ghi kiểm toán; pg_dump chỉ đọc (LLD 13 mục 3.8).
	"upgrade": localOnly,
	// Chỉ đọc: hỏi Docker, /readyz, các kho và PostgreSQL.
	"doctor": reads,
	// Tải tệp GeoIP vào state_dir của máy này, không nối PostgreSQL, nên không có dòng kiểm toán (LLD 11d mục 6.2).
	"content update geoip": localOnly,
	"content import":       writes,
	"query":                reads, "rule validate": reads, "rule test": reads, "rule diff": reads, "rule sync": writes, "rule release": writes,
	"rule status": reads,
	// Đọc kho Sigma nằm trong binary, không nối tới đâu.
	"content report": reads,
}

// usageCommands tách tên mọi lệnh từ dòng hướng dẫn mà siemctl in ra: các chữ thường đứng đầu mỗi dòng, sau khi
// bỏ phần trong ngoặc; "a|b" là hai lệnh.
func usageCommands(t *testing.T) []string {
	t.Helper()
	err := siemctl.Run(t.Context(), nil, nil, siemctl.Stdin{}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("siemctl không đối số phải in hướng dẫn")
	}
	brackets, word := regexp.MustCompile(`\[[^\]]*\]|<[^>]*>`), regexp.MustCompile(`^[a-z]+(-[a-z]+)*(\|[a-z]+(-[a-z]+)*)*$`)
	var out []string
	for line := range strings.Lines(err.Error()) {
		_, rest, ok := strings.Cut(line, "siemctl ")
		if !ok {
			continue
		}
		names := []string{""}
		for field := range strings.FieldsSeq(brackets.ReplaceAllString(rest, " ")) {
			if !word.MatchString(field) {
				break
			}
			var next []string
			for _, name := range names {
				for alt := range strings.SplitSeq(field, "|") {
					next = append(next, strings.TrimSpace(name+" "+alt))
				}
			}
			names = next
		}
		out = append(out, names...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// auditRows đọc mọi dòng kiểm toán dạng "người thao-tác đối-tượng", theo thứ tự. Bảng chưa có thì không dòng nào.
func auditRows(t *testing.T, conn *pgx.Conn) []string {
	t.Helper()
	rows, err := conn.Query(t.Context(), "SELECT actor || ' ' || action || ' ' || object FROM siem.audit_log ORDER BY seq")
	if err != nil {
		t.Fatalf("đọc kiểm toán: %v", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatalf("đọc kiểm toán: %v", err)
	}
	return out
}

// auditBench là một PostgreSQL đã cài, đủ để chạy mọi lệnh ghi, cùng danh sách lệnh đã thấy để lại dòng.
type auditBench struct {
	conn    *pgx.Conn
	env     []string
	seen    int
	covered map[string]bool
}

// run chạy một lệnh với đường vào in, môi trường chung cộng extra, và hạn within (0 là không hạn). want là các
// dòng kiểm toán mới phải có, dạng "thao-tác đối-tượng" (đối tượng "*" là bất kỳ); không có want nghĩa là không
// được có dòng nào. wantErr nói lệnh phải trả lỗi hay không.
func (b *auditBench) run(t *testing.T, command string, in siemctl.Stdin, extra []string, within time.Duration,
	wantErr bool, args []string, want ...string,
) (stdout string) {
	t.Helper()
	ctx := t.Context()
	if within > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, within)
		defer cancel()
	}
	var out, errOut bytes.Buffer
	// Biến đứng sau đè biến đứng trước, nên extra đi trước: môi trường chung giữ DSN và khoá của bản cài.
	err := siemctl.Run(ctx, args, append(slices.Clone(extra), b.env...), in, &out, &errOut)
	if (err != nil) != wantErr {
		t.Errorf("siemctl %v: lỗi = %v, muốn lỗi = %t\n%s", args, err, wantErr, errOut.String())
	}
	rows := auditRows(t, b.conn)
	got := rows[b.seen:]
	b.seen = len(rows)
	matched := len(got) == len(want)
	for i := 0; matched && i < len(got); i++ {
		full := "cli:test-op " + want[i]
		if prefix, anyObject := strings.CutSuffix(full, "*"); anyObject {
			matched = strings.HasPrefix(got[i], prefix)
		} else {
			matched = got[i] == full
		}
	}
	if !matched {
		t.Errorf("siemctl %v: dòng kiểm toán mới = %q, muốn %q\n%s", args, got, want, errOut.String())
	}
	if len(want) > 0 {
		b.covered[command] = true
	}
	return out.String()
}

// exec chạy một câu SQL chuẩn bị bằng quyền quản trị.
func (b *auditBench) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := b.conn.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// newAuditBench dựng database đã migrate, có danh tính bản cài và khoá bản cài.
func newAuditBench(t *testing.T) *auditBench {
	t.Helper()
	pg := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, pg)
	conn := connectPostgres(t, pg)
	raw := secretbox.NewKey()
	key, err := secretbox.ParseKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := install.BindKey(t.Context(), conn, identity.ID, key); err != nil {
		t.Fatal(err)
	}
	env := append(sourceEnv(pg), "SIEM_INSTALL_KEY="+raw.Reveal(), "SIEM_OPERATOR=test-op")
	return &auditBench{conn: conn, env: env, covered: map[string]bool{}}
}

// TestSiemctl_EveryMutationAudited: đi qua mọi lệnh đổi dữ liệu và đòi đúng dòng kiểm toán của nó; lệnh hỏng,
// hay không đổi gì, thì không có dòng; bí mật không vào bảng. Lệnh có trong hướng dẫn mà chưa được xếp loại,
// hay đã xếp là đổi dữ liệu mà chưa chạy, thì đỏ.
func TestSiemctl_EveryMutationAudited(t *testing.T) {
	t.Parallel()
	commands := usageCommands(t)
	for _, c := range commands {
		if commandKinds[c] == "" {
			t.Errorf("lệnh %q chưa được xếp loại: đổi dữ liệu thì phải đi qua audited", c)
		}
	}
	for c := range commandKinds {
		if !slices.Contains(commands, c) {
			t.Errorf("bảng xếp loại có lệnh %q mà hướng dẫn không có", c)
		}
	}

	b := newAuditBench(t)
	no := siemctl.Stdin{}
	const fails, succeeds = true, false
	cmd := func(words string, extra ...string) []string { return append(strings.Fields(words), extra...) }

	// Nguồn và danh tính.
	b.run(t, "source create", no, nil, 0, succeeds, cmd("source create bastion -parser sshd"), "source.create bastion")
	b.run(t, "source create", no, nil, 0, fails, cmd("source create bastion -parser sshd"))
	b.run(t, "source update", no, nil, 0, succeeds, cmd("source update bastion -tz Asia/Ho_Chi_Minh"), "source.update bastion")
	b.run(t, "source update", no, nil, 0, succeeds, cmd("source update bastion -tz Asia/Ho_Chi_Minh")) // lần hai không đổi gì
	b.run(t, "source update", no, nil, 0, fails, cmd("source update khong-co -tz UTC"))
	b.run(t, "source limit", no, nil, 0, succeeds, cmd("source limit bastion 3000000"), "source.update bastion")
	b.run(t, "source limit", no, nil, 0, succeeds, cmd("source limit bastion 3000000")) // lần hai không đổi gì
	b.run(t, "source limit", no, nil, 0, fails, cmd("source limit khong-co 3000000"))
	b.run(t, "source confirm", no, nil, 0, succeeds, cmd("source confirm"), "source.confirm ")
	b.exec(t, "INSERT INTO siem.source_format_state (source_id, parser, thin, drifting, skewed, findings) VALUES ('bastion', 'sshd@1', false, true, false, '{}')")
	b.run(t, "source accept-format", no, nil, 0, succeeds, cmd("source accept-format bastion"), "source.accept_format bastion")
	b.run(t, "source accept-format", no, nil, 0, succeeds, cmd("source accept-format bastion")) // không còn gì để quên
	b.run(t, "source accept-format", no, nil, 0, fails, cmd("source accept-format khong-co"))
	address := cmd("source address add bastion -channel udp -cidr 192.168.1.1")
	b.run(t, "source address add", no, nil, 0, succeeds, address, "address.add bastion")
	b.run(t, "source address add", no, nil, 0, fails, address) // đã khai
	b.run(t, "source address list", no, nil, 0, succeeds, cmd("source address list"))
	b.run(t, "source address remove", no, nil, 0, succeeds, cmd("source address remove bastion -channel udp -cidr 192.168.1.1"), "address.remove bastion")
	b.run(t, "source address remove", no, nil, 0, fails, cmd("source address remove bastion -channel udp -cidr 192.168.1.1"))
	token := strings.TrimSpace(b.run(t, "token create", no, nil, 0, succeeds, cmd("token create bastion"), "token.create *"))
	short := shortSum([]byte(token))
	b.run(t, "token revoke", no, nil, 0, succeeds, cmd("token revoke", short), "token.revoke "+short)
	b.run(t, "token revoke", no, nil, 0, succeeds, cmd("token revoke", short)) // lần hai không đổi gì
	cert := testkit.NewPKI(t).Client(t, "bastion", time.Now().Add(time.Hour))
	mark := cert.Fingerprint[:12]
	b.run(t, "source cert add", no, nil, 0, succeeds, cmd("source cert add bastion -file", cert.CertFile), "cert.add "+mark)
	b.run(t, "source cert revoke", no, nil, 0, succeeds, cmd("source cert revoke", mark), "cert.revoke "+mark)

	// Bảng tra (T-13). Tệp đi qua stdin như siemctl.sh đưa vào container, hay từ một đường dẫn.
	csv := func(text string) siemctl.Stdin { return siemctl.Stdin{Reader: strings.NewReader(text)} }
	const bad = "ip,nguon\n192.0.2.1,tay\n"
	b.run(t, "lookup load", csv(bad), nil, 0, fails, cmd("lookup load ip_rieng -")) // bảng mới phải nói loại
	b.run(t, "lookup load", csv(bad), nil, 0, succeeds, cmd("lookup load ip_rieng - -kind ip -wait 0"), "lookup.load ip_rieng")
	b.run(t, "lookup load", csv(bad), nil, 0, succeeds, cmd("lookup load ip_rieng -")) // y hệt: không có gì để ghi
	b.run(t, "lookup load", csv(bad), nil, 0, fails, cmd("lookup load ip_rieng - -kind text"))
	b.run(t, "lookup load", csv("ip,nguon\n"), nil, 0, fails, cmd("lookup load ip_rieng -")) // tệp rỗng phải nói rõ
	b.run(t, "lookup load", csv("ip\n10.0.0.1/8\n"), nil, 0, fails, cmd("lookup load ip_rieng -"))
	b.run(t, "lookup load", csv("ip\n10.0.0.1\n"), nil, 0, fails, cmd("lookup load dia_chi_mien -")) // sai cột khoá
	mien := filepath.Join(t.TempDir(), "mien.csv")
	if err := os.WriteFile(mien, []byte("dia_chi,ghi_chu\n10.0.9.0/24,máy quét\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b.run(t, "lookup load", no, nil, 0, succeeds, cmd("lookup load dia_chi_mien", mien, "-wait", "0"), "lookup.load dia_chi_mien")
	b.run(t, "lookup load", csv("ip,nguon\n"), nil, 0, succeeds, cmd("lookup load ip_rieng - -allow-empty -wait 0"), "lookup.load ip_rieng")
	// Không có jobs chạy trong bài: đưa các bản vừa nạp lên "ready" như jobs sẽ làm.
	lookuptest.Promote(t, b.conn)
	if out := b.run(t, "lookup list", no, nil, 0, succeeds, cmd("lookup list")); !strings.Contains(out, "dia_chi_mien") ||
		!strings.Contains(out, "tai_khoan_quan_tri") || !strings.Contains(out, "ip_rieng") {
		t.Errorf("lookup list thiếu bảng:\n%s", out)
	}
	if out := b.run(t, "lookup show", no, nil, 0, succeeds, cmd("lookup show dia_chi_mien")); out != "dia_chi,ghi_chu\n10.0.9.0/24,máy quét\n" {
		t.Errorf("lookup show = %q", out)
	}
	b.run(t, "lookup show", no, nil, 0, fails, cmd("lookup show may_quan_trong")) // chưa có dữ liệu
	b.run(t, "lookup load", csv(bad), nil, 0, fails, cmd("lookup load ip_xau -")) // chỉ danh sách tải ghi được bảng này

	// content import: mỗi mục đổi một dòng; nhập lại không có gì để ghi.
	mineDir := t.TempDir()
	writeTree(t, mineDir, map[string]string{"lookups/nhap.text.csv": "ten\nweb-01\n"})
	b.run(t, "content import", no, nil, 0, succeeds, cmd("content import", mineDir), "lookup.load nhap")
	b.run(t, "content import", no, nil, 0, succeeds, cmd("content import", mineDir))

	// Danh sách tải (ADR-0056): chưa nhận điều khoản hay tên lạ thì không có dòng; tắt thứ đang tắt cũng không.
	b.run(t, "feed enable", no, nil, 0, fails, cmd("feed enable spamhaus_drop"))
	b.run(t, "feed enable", no, nil, 0, fails, cmd("feed enable khong-co -accept-terms"))
	b.run(t, "feed enable", no, nil, 0, succeeds, cmd("feed enable spamhaus_drop -accept-terms"), "feed.enable spamhaus_drop")
	if out := b.run(t, "feed list", no, nil, 0, succeeds, cmd("feed list")); !strings.Contains(out, "spamhaus_drop") ||
		!strings.Contains(out, "spamhaus_dropv6") {
		t.Errorf("feed list thiếu danh sách:\n%s", out)
	}
	b.run(t, "feed key", no, nil, 0, fails, cmd("feed key spamhaus_drop")) // danh sách không đòi khoá
	b.run(t, "feed disable", no, nil, 0, succeeds, cmd("feed disable spamhaus_drop"), "feed.disable spamhaus_drop")
	b.run(t, "feed disable", no, nil, 0, succeeds, cmd("feed disable spamhaus_drop"))

	// Parser người dùng (T-13). Tệp và mẫu đi qua stdin, ngăn bằng byte NUL, như siemctl.sh đưa vào container. Sửa một
	// parser đi kèm bị từ chối: đường duy nhất là chép ra dưới id khác, và bản chép đó có dòng kiểm toán.
	shippedYAML := b.run(t, "parser show", no, nil, 0, succeeds, cmd("parser show sshd"))
	samples := b.run(t, "parser samples", no, nil, 0, succeeds, cmd("parser samples sshd"))
	file := func(text string) siemctl.Stdin { return siemctl.Stdin{Reader: strings.NewReader(text)} }
	both := func(yaml string) siemctl.Stdin { return file(yaml + "\x00" + samples) }
	b.run(t, "parser add", both(shippedYAML), nil, 0, fails, cmd("parser add"))
	b.run(t, "parser update", both(shippedYAML), nil, 0, fails, cmd("parser update"))
	b.run(t, "parser add", file("id: hong\n"), nil, 0, fails, cmd("parser add")) // không biên dịch được: không ghi gì
	mine := strings.Replace(shippedYAML, "\nid: sshd\n", "\nid: sshd-cua-toi\n", 1)
	b.run(t, "parser add", file(mine), nil, 0, fails, cmd("parser add")) // không có mẫu thì không qua cổng
	b.run(t, "parser test", file(mine), nil, 0, fails, cmd("parser test"))
	if out := b.run(t, "parser test", both(mine), nil, 0, succeeds, cmd("parser test -")); strings.Count(out, "pass") != 6 {
		t.Errorf("parser test không in sáu cổng đạt:\n%s", out)
	}
	b.run(t, "parser add", both(mine), nil, 0, succeeds, cmd("parser add -"), "parser.add sshd-cua-toi")
	b.run(t, "parser add", both(mine), nil, 0, fails, cmd("parser add"))
	b.run(t, "parser update", both(mine), nil, 0, succeeds, cmd("parser update")) // y hệt: không có gì để ghi
	newer := strings.Replace(mine, "version: 1.3.0", "version: 1.3.1", 1)
	dir := t.TempDir()
	path := filepath.Join(dir, "sshd-cua-toi.yaml")
	for name, text := range map[string]string{path: newer, filepath.Join(dir, "sshd-cua-toi.ndjson"): samples} {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Bản mới bỏ một trường mà mẫu của bản đang chạy đòi, mẫu mới cũng bỏ theo: chỉ cổng 6 bắt được.
	lossy := strings.Replace(newer, "      unmapped.ssh_version: {from: ban}\n", "", 1)
	b.run(t, "parser update", file(lossy+"\x00"+strings.Replace(samples, `,"unmapped.ssh_version":"ssh2"`, "", 1)),
		nil, 0, fails, cmd("parser update"))
	b.run(t, "parser update", no, nil, 0, succeeds, cmd("parser update", path), "parser.update sshd-cua-toi")
	if out := b.run(t, "parser show", no, nil, 0, succeeds, cmd("parser show sshd-cua-toi")); out != newer {
		t.Errorf("parser show sau khi sửa khác tệp đã nạp:\n%s", out)
	}
	if out := b.run(t, "parser samples", no, nil, 0, succeeds, cmd("parser samples sshd-cua-toi")); out != samples {
		t.Errorf("parser samples khác tệp mẫu đã nạp:\n%s", out)
	}
	list := b.run(t, "parser list", no, nil, 0, succeeds, cmd("parser list"))
	for _, want := range []string{"sshd-cua-toi", "1.3.1", "syslog5424", "6/6"} {
		if !strings.Contains(list, want) {
			t.Errorf("parser list thiếu %q:\n%s", want, list)
		}
	}

	// Hạn giữ.
	b.run(t, "retention set", no, nil, 0, succeeds, cmd("retention set 0 30 -confirm 30"), "retention.set class 0")
	b.run(t, "retention set", no, nil, 0, succeeds, cmd("retention set 0 30"))

	// Đối soát và bản lưu. Không có jobs nào nên phần chờ hết hạn; yêu cầu và dòng của nó đã ghi trước đó.
	for _, job := range []string{reconcile.JobName, archive.AuditJobName} {
		b.exec(t, "INSERT INTO siem.job_state (job, period, next_run_at) VALUES ($1, '1 day', now() + interval '1 day')", job)
	}
	b.run(t, "reconcile run", no, nil, 3*time.Second, fails, cmd("reconcile run"), "reconcile.run ")
	b.exec(t, `INSERT INTO siem.reconcile_excused (topic_id, partition, from_offset, to_offset, reason)
		VALUES (gen_random_uuid(), 0, 1, 5, 'lost')`)
	b.run(t, "reconcile ack", no, nil, 0, succeeds, cmd("reconcile ack"), "reconcile.ack ")
	b.run(t, "reconcile ack", no, nil, 0, succeeds, cmd("reconcile ack"))
	b.exec(t, "INSERT INTO siem.archive_findings (file_key, kind, version_id, why) VALUES ('events/a', 'tampered', 'v', 'bị đè')")
	b.run(t, "archive ack", typed("1\n"), nil, 3*time.Second, fails, cmd("archive ack"), "archive.ack ")
	b.run(t, "archive ack", typed("1\n"), nil, 0, succeeds, cmd("archive ack"))

	// Múi giờ của bản cài.
	b.run(t, "install timezone", no, nil, 0, succeeds, cmd("install timezone Asia/Ho_Chi_Minh"), "install.timezone *")
	b.run(t, "install timezone", no, nil, 0, succeeds, cmd("install timezone Asia/Ho_Chi_Minh")) // lần hai không đổi gì
	b.run(t, "install timezone", no, nil, 0, fails, cmd("install timezone Asia/Sai_Gon_Moi"))

	// Sự kiện thử.
	b.run(t, "smoke setup", no, nil, 0, succeeds, cmd("smoke setup"), "smoke.setup *")

	// Kênh gửi. Địa chỉ webhook và mật khẩu là chuỗi mồi, đi tìm ở cuối.
	hidden := siemctl.Stdin{Terminal: true, Secret: func(context.Context) (logging.Secret, error) { return "moi-mat-khau-thu", nil }}
	mail := cmd("notify add mail -kind email -target nhan@vi-du.test -server smtp.vi-du.test:587")
	b.run(t, "notify add", hidden, nil, 0, succeeds, mail, "notify.add mail")
	b.run(t, "notify add", hidden, nil, 0, fails, mail)
	b.run(t, "notify add", typed("https://vi-du.test/moi-duong-hook moi-khoa-ky-du-dai-cho-webhook"), nil, 0, succeeds,
		cmd("notify add hook -kind webhook"), "notify.add hook")
	b.run(t, "notify update", no, nil, 0, succeeds, cmd("notify update mail -min-severity 4"), "notify.update mail")
	b.run(t, "notify test", no, nil, 3*time.Second, fails, cmd("notify test mail"), "notify.test mail")
	b.run(t, "notify retry", no, nil, 0, succeeds, cmd("notify retry mail"), "notify.retry mail")
	b.exec(t, "INSERT INTO siem.outbox (channel_id, kind, ref_id, payload) SELECT id, 'alert', 'x', '{}' FROM siem.notify_channels WHERE name = 'mail'")
	b.run(t, "notify drop", no, nil, 0, succeeds, cmd("notify drop mail"), "notify.drop mail")
	b.run(t, "notify drop", no, nil, 0, succeeds, cmd("notify drop mail"))

	// Phiếu khôi phục và khôi phục thử: kho đối tượng trỏ vào cổng đóng nên không đạt, và lần không đạt cũng được ghi.
	typedKeys := siemctl.Stdin{Terminal: true, Secret: func(context.Context) (logging.Secret, error) { return "moi-khoa-phieu", nil }}
	b.run(t, "backup kit check", typedKeys, kitEnv(), 0, fails, cmd("backup kit check"), "backup.kit_check ")
	b.run(t, "restore verify", no, kitEnv(), 2*time.Minute, fails, cmd("restore verify"), "restore.verify ")
	// backup run từ chối trước khi ghi vì PostgreSQL của lab không đẩy WAL đi đâu.
	b.run(t, "backup run", no, []string{"SIEM_RECOVERY_POSTGRES_CONTAINER=khong-co"}, 0, fails, cmd("backup run"))

	// Vai trò và người.
	const firstPassword, secondPassword = "moi-mat-khau-dau-tien", "moi-mat-khau-thu-hai" //nolint:gosec // G101: chuỗi mồi của bài thử
	piped := func(text string) siemctl.Stdin { return siemctl.Stdin{Reader: strings.NewReader(text + "\n")} }
	b.run(t, "role create", no, nil, 0, succeeds, cmd("role create truc -like analyst -source bastion"), "role.create truc")
	b.run(t, "role create", no, nil, 0, fails, cmd("role create truc -like analyst"))
	b.run(t, "role update", no, nil, 0, succeeds, cmd("role update truc -like viewer"), "role.update truc")
	b.run(t, "role update", no, nil, 0, succeeds, cmd("role update truc -like viewer"))
	// Quản trị đầu tiên chạy trước mọi "user create": đã có quản trị thì nó không làm gì.
	b.run(t, "user first-admin", no, nil, 0, succeeds, cmd("user first-admin dau"), "user.create dau")
	b.run(t, "user first-admin", no, nil, 0, succeeds, cmd("user first-admin dau"))
	b.run(t, "user first-admin", no, nil, 0, succeeds, cmd("user first-admin dau -reissue"), "user.password dau")
	b.exec(t, "UPDATE siem.users SET must_change_password = false WHERE login = 'dau'")
	b.run(t, "user first-admin", no, nil, 0, succeeds, cmd("user first-admin dau -reissue")) // đã tự đổi: không ghi đè
	b.exec(t, "DELETE FROM siem.users WHERE login = 'dau'")
	b.run(t, "user create", piped(firstPassword), nil, 0, succeeds, cmd("user create sep -role admin -password-stdin"), "user.create sep")
	b.run(t, "user create", piped(firstPassword), nil, 0, fails, cmd("user create sep -role admin -password-stdin"))
	b.run(t, "user create", piped(firstPassword), nil, 0, succeeds, cmd("user create truc-1 -role truc -password-stdin"), "user.create truc-1")
	b.run(t, "user password", piped(secondPassword), nil, 0, succeeds, cmd("user password truc-1 -password-stdin"), "user.password truc-1")
	b.run(t, "user role", no, nil, 0, succeeds, cmd("user role truc-1 viewer"), "user.role truc-1")
	b.run(t, "user role", no, nil, 0, succeeds, cmd("user role truc-1 viewer"))
	b.run(t, "user disable", no, nil, 0, succeeds, cmd("user disable truc-1"), "user.disable truc-1")
	b.run(t, "user disable", no, nil, 0, succeeds, cmd("user disable truc-1"))
	b.run(t, "user disable", no, nil, 0, fails, cmd("user disable sep")) // quản trị cuối
	b.run(t, "user enable", no, nil, 0, succeeds, cmd("user enable truc-1"), "user.enable truc-1")
	b.run(t, "user unlock", no, nil, 0, succeeds, cmd("user unlock truc-1"))
	b.exec(t, "UPDATE siem.users SET failed_logins = 6, retry_at = now() + interval '1 minute' WHERE login = 'truc-1'")
	b.run(t, "user unlock", no, nil, 0, succeeds, cmd("user unlock truc-1"), "user.unlock truc-1")
	b.run(t, "user mfa-remove", no, nil, 0, succeeds, cmd("user mfa-remove truc-1")) // chưa đăng ký: không có gì để ghi
	b.exec(t, "UPDATE siem.users SET totp_secret = '\\x00' WHERE login = 'truc-1'")
	b.run(t, "user mfa-remove", no, nil, 0, succeeds, cmd("user mfa-remove truc-1"), "user.mfa_remove truc-1")
	oidc := filepath.Join(t.TempDir(), "siem.yaml")
	if err := os.WriteFile(oidc, []byte("oidc:\n  issuer: https://id.lab.example\n  client_id: siem-go\n"+
		"  client_secret_file: /khong-doc\n  redirect_url: https://may-siem.lab.example/login/oidc/callback\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := cmd("user link truc-1 -subject sub-truc", "-config", oidc)
	b.run(t, "user link", no, nil, 0, succeeds, link, "user.link truc-1")
	b.run(t, "user link", no, nil, 0, succeeds, link) // đã nối đúng danh tính đó: không có gì để ghi
	b.run(t, "user link", no, nil, 0, fails, cmd("user link sep -subject sub-truc", "-config", oidc))
	b.run(t, "user unlink", no, nil, 0, succeeds, cmd("user unlink truc-1"), "user.unlink truc-1")
	b.run(t, "user unlink", no, nil, 0, succeeds, cmd("user unlink truc-1"))

	b.run(t, "apikey create", no, nil, 0, succeeds, cmd("apikey create script-1 -user sep -perm alerts.read -expires-in 1d"), "apikey.create sep/script-1")
	b.run(t, "apikey create", no, nil, 0, fails, cmd("apikey create script-1 -user sep -perm alerts.read -expires-in 1d"))
	b.run(t, "apikey list", no, nil, 0, succeeds, cmd("apikey list"))
	b.run(t, "apikey revoke", no, nil, 0, succeeds, cmd("apikey revoke script-1 -user sep"), "apikey.revoke sep/script-1")
	b.run(t, "apikey revoke", no, nil, 0, succeeds, cmd("apikey revoke script-1 -user sep"))

	// Luật giữ trong Git. TestRuleSync_* đi đủ các nhánh; ở đây chỉ cần mỗi lệnh ghi để lại đúng dòng của nó.
	rulesDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(rulesDir, "tu-git.yaml"), []byte(gitRule("tu-git", "record", 10)), 0o600); err != nil {
		t.Fatal(err)
	}
	b.run(t, "rule sync", no, nil, 0, succeeds, cmd("rule sync", rulesDir), "rule.create tu-git")
	b.run(t, "rule diff", no, nil, 0, succeeds, cmd("rule diff", rulesDir))
	b.run(t, "rule release", no, nil, 0, succeeds, cmd("rule release tu-git"), "rule.release tu-git")

	// Ghi kiểm toán hỏng thì thay đổi cũng không còn: hai thứ cùng một giao dịch.
	b.exec(t, "ALTER TABLE siem.audit_log ADD CONSTRAINT chan CHECK (actor <> 'cli:test-op') NOT VALID")
	b.run(t, "source create", no, nil, 0, fails, cmd("source create khong-duoc -parser sshd"))
	b.exec(t, "ALTER TABLE siem.audit_log DROP CONSTRAINT chan")
	if out := b.run(t, "source list", no, nil, 0, succeeds, cmd("source list")); strings.Contains(out, "khong-duoc") {
		t.Errorf("nguồn còn lại dù không ghi được kiểm toán:\n%s", out)
	}

	listed := b.run(t, "audit list", no, nil, 0, succeeds, cmd("audit list -last 1000"))
	for _, secret := range []string{token, "moi-mat-khau", "moi-duong-hook", "moi-khoa", "nhan@vi-du.test", "argon2"} {
		if strings.Contains(listed, secret) {
			t.Errorf("kiểm toán mang %q:\n%s", secret, listed)
		}
	}
	if out := b.run(t, "audit verify", no, nil, 0, succeeds, cmd("audit verify -chain-only")); !strings.Contains(out, fmt.Sprintf("%d dòng, chuỗi liền", b.seen)) || !strings.Contains(out, "CHƯA so") {
		t.Errorf("audit verify:\n%s", out)
	}

	b.checkMigrate(t)
	for c, kind := range commandKinds {
		if kind == writes && !b.covered[c] {
			t.Errorf("lệnh %q được xếp là đổi dữ liệu mà bài này chưa thấy nó để lại dòng nào", c)
		}
	}
}

// checkMigrate chạy `migrate up` rồi `down` trên hai kho mới, và đòi mỗi bước để lại một dòng. Bước gỡ lấy mất
// chính bảng kiểm toán thì chỉ được nói ra, không thành lỗi.
func (b *auditBench) checkMigrate(t *testing.T) {
	t.Helper()
	pg, _ := testkit.PostgresDatabase(t)
	env := migrateEnv(topicPrefix(t), testkit.ClickHouseDatabase(t), pg, "SIEM_OPERATOR=test-op", "SIEM_INSTALL_ID="+idA)
	if out, err := migrate(t, env); err != nil {
		t.Fatalf("migrate up: %v\n%s", err, out)
	}
	conn := connectPostgres(t, pg)
	if diff := auditRows(t, conn); !slices.Equal(diff, []string{"cli:test-op migrate.up "}) {
		t.Errorf("sau migrate up: %q", diff)
	}
	b.covered["migrate up"] = true

	unlock := testkit.LockPostgresRoles(t)
	defer unlock()
	var out bytes.Buffer
	if err := siemctl.Run(t.Context(), []string{"migrate", "down"}, env, siemctl.Stdin{}, &out, &out); err != nil {
		t.Fatalf("migrate down: %v\n%s", err, out.String())
	}
	var exists bool
	if err := conn.QueryRow(t.Context(), "SELECT to_regclass('siem.audit_log') IS NOT NULL").Scan(&exists); err != nil {
		t.Fatal(err)
	}
	switch {
	case !exists && !strings.Contains(out.String(), "removed the audit log"):
		t.Errorf("bảng kiểm toán đã bị gỡ mà lệnh không nói:\n%s", out.String())
	case exists:
		if rows := auditRows(t, conn); len(rows) != 2 || rows[1] != "cli:test-op migrate.down " {
			t.Errorf("sau migrate down: %q", rows)
		}
	}
	b.covered["migrate down"] = true
}

// TestTokenCreate_CommitUnknown: mạng đứt đúng lúc COMMIT thì token vẫn được in, kèm cảnh báo, vì nếu PostgreSQL
// đã ghi mà không in thì không ai lấy lại được nó. Danh tính và dòng kiểm toán cùng có hay cùng không.
func TestTokenCreate_CommitUnknown(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		deliver bool // PostgreSQL có nhận được COMMIT không
		saved   int
	}{
		{name: "PostgreSQL đã ghi", deliver: true, saved: 1},
		{name: "COMMIT không tới nơi", deliver: false, saved: 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			pg, _ := identityEnv(t)
			dsn, err := url.Parse(pg.Reveal())
			if err != nil {
				t.Fatal(err)
			}
			proxy := testkit.NewProxy(t, dsn.Host)
			dsn.Host = proxy.Addr()
			proxy.CutAt("commit", tt.deliver)

			stdout, stderr, err := ctl(t, sourceEnv(logging.Secret(dsn.String())), "token", "create", "bastion")
			if !errors.Is(err, source.ErrCommitUnknown) || !strings.HasPrefix(stdout, "sgo_") || !strings.Contains(stderr, "may not work") {
				t.Fatalf("token create = %q, %v; muốn in token, cảnh báo và trả ErrCommitUnknown\n%s", stdout, err, stderr)
			}
			conn := connectPostgres(t, pg)
			var identities, logged int
			// PostgreSQL làm nốt COMMIT sau khi đường đã đứt: chờ tới khi phiên đó xong.
			for range 100 {
				err := conn.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM siem.source_identities),
					(SELECT count(*) FROM siem.audit_log WHERE action = 'token.create')`).Scan(&identities, &logged)
				if err != nil {
					t.Fatal(err)
				}
				if identities == tt.saved {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if identities != tt.saved || logged != tt.saved {
				t.Errorf("danh tính %d, dòng kiểm toán %d; muốn cả hai là %d", identities, logged, tt.saved)
			}
		})
	}
}
