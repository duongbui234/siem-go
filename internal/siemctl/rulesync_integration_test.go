//go:build integration

package siemctl_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/siemctl"
)

// Seam: siemctl.Run(rule diff|sync|release ...) trên PostgreSQL thật đã migrate, kiểm bảng luật và nhật ký kiểm toán.

// gitRule là tệp của luật id ở chế độ mode, báo từ threshold lần đăng nhập hỏng, đủ mẫu để qua "rule validate".
func gitRule(id, mode string, threshold int) string {
	return fmt.Sprintf(`id: %s
version: 1
name: Dò mật khẩu
severity: high
mode: %s
every: 1m
window: 5m
entity: [src_endpoint.ip]
query: "class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip | where lan >= %d"
tests:
  - match: {class_uid: 3002, status_id: 2}
  - no_match: {class_uid: 3002, status_id: 1}
`, id, mode, threshold)
}

// shippedCopy là tệp đi kèm của luật do-mat-khau ở chế độ record, như người chép nó vào kho Git của mình.
func shippedCopy(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../content/rules/do-mat-khau.yaml")
	if err != nil {
		t.Fatal(err)
	}
	out := strings.Replace(string(data), "\nmode: alert\n", "\nmode: record\n", 1)
	if out == string(data) {
		t.Fatal("do-mat-khau đi kèm không còn ở chế độ alert: sửa bài này")
	}
	return out
}

// ruleTable đọc mọi dòng luật thành "mã bản chế-độ dấu", theo mã.
func ruleTable(t *testing.T, conn *pgx.Conn) string {
	t.Helper()
	var out string
	err := conn.QueryRow(t.Context(), `SELECT coalesce(string_agg(rule_id || ' ' || version || ' ' || mode ||
		CASE WHEN managed THEN ' managed' ELSE '' END || CASE WHEN removed_at IS NOT NULL THEN ' removed' ELSE '' END,
		', ' ORDER BY rule_id), '') FROM siem.rules`).Scan(&out)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// syncBench là một thư mục luật và một database, cùng các lệnh chạy trên chúng.
type syncBench struct {
	*auditBench
	dir string
}

// newSyncBench dựng database đã cài và thư mục luật rỗng.
func newSyncBench(t *testing.T) *syncBench {
	t.Helper()
	return &syncBench{auditBench: newAuditBench(t), dir: t.TempDir()}
}

// write ghi tệp <name>.yaml trong thư mục; data rỗng là xoá tệp.
func (b *syncBench) write(t *testing.T, name, data string) {
	t.Helper()
	path := filepath.Join(b.dir, name+".yaml")
	if data == "" {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

// sync chạy "rule sync" và đòi đúng các dòng kiểm toán want; fails nói lệnh phải trả lỗi.
func (b *syncBench) sync(t *testing.T, fails bool, flags []string, want ...string) string {
	t.Helper()
	args := append([]string{"rule", "sync", b.dir}, flags...)
	return b.run(t, "rule sync", siemctl.Stdin{}, nil, 0, fails, args, want...)
}

// TestRuleSync_Idempotent: lần đầu thêm luật và ghi mỗi luật một dòng kiểm toán; lần hai không đổi bảng, không thêm
// dòng. Đổi ngưỡng thì đúng một phiên bản mới, và chạy lại lại không đổi gì, dù tệp vẫn ghi version 1.
func TestRuleSync_Idempotent(t *testing.T) {
	t.Parallel()
	b := newSyncBench(t)
	b.write(t, "a", gitRule("a", "record", 10))
	b.write(t, "b", gitRule("b", "draft", 10))

	out := b.run(t, "rule diff", siemctl.Stdin{}, nil, 0, false, []string{"rule", "diff", b.dir})
	if !strings.Contains(out, "+ a\tadd\tv1 record") || ruleTable(t, b.conn) != "" {
		t.Fatalf("diff = %q, bảng %q; muốn nói sẽ thêm mà chưa thêm", out, ruleTable(t, b.conn))
	}
	b.sync(t, false, nil, "rule.create a", "rule.create b")
	const first = "a 1 record managed, b 1 draft managed"
	if got := ruleTable(t, b.conn); got != first {
		t.Fatalf("bảng = %q", got)
	}
	if out := b.sync(t, false, nil); strings.TrimSpace(out) != "no changes" {
		t.Errorf("lần hai in %q, muốn no changes", out)
	}
	if got := ruleTable(t, b.conn); got != first {
		t.Errorf("lần hai đổi bảng: %q", got)
	}

	b.write(t, "a", gitRule("a", "record", 20))
	out = b.run(t, "rule diff", siemctl.Stdin{}, nil, 0, false, []string{"rule", "diff", b.dir})
	for _, want := range []string{"~ a\tupdate\tv1 -> v2 record", "    - query:", "    + query:", "lan >= 20"} {
		if !strings.Contains(out, want) {
			t.Errorf("diff thiếu %q:\n%s", want, out)
		}
	}
	b.sync(t, false, nil, "rule.update a")
	b.sync(t, false, nil)
	var version int
	var source, author string
	err := b.conn.QueryRow(t.Context(),
		`SELECT version, source, author FROM siem.rule_versions WHERE rule_id = 'a' ORDER BY version DESC LIMIT 1`).
		Scan(&version, &source, &author)
	if err != nil || version != 2 || source != strings.Replace(gitRule("a", "record", 20), "version: 1", "version: 2", 1) || author != "cli:test-op" {
		t.Errorf("bản mới nhất = %d %q %q, %v", version, author, source, err)
	}

	// Bật cảnh báo qua tệp: một phiên bản, dòng rule.mode mang băm của tệp.
	b.write(t, "a", gitRule("a", "alert", 20))
	b.sync(t, false, nil, "rule.mode a")
	var detail string
	if err := b.conn.QueryRow(t.Context(),
		`SELECT detail FROM siem.audit_log WHERE action = 'rule.mode' AND object = 'a'`).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"from":2`, `"to":3`, `"mode_from":"record"`, `"mode_to":"alert"`, `"sha256":"`} {
		if !strings.Contains(detail, want) {
			t.Errorf("chi tiết %s thiếu %s", detail, want)
		}
	}
}

// TestRuleSync_Refusals: có một chỗ bị từ chối thì không tệp nào được ghi, kể cả tệp đúng, và lệnh nói mọi chỗ.
func TestRuleSync_Refusals(t *testing.T) {
	t.Parallel()
	b := newSyncBench(t)
	b.write(t, "a", gitRule("a", "record", 10))
	b.write(t, "do-mat-khau", shippedCopy(t))
	b.sync(t, false, nil, "rule.create a", "rule.create do-mat-khau")
	table := ruleTable(t, b.conn)

	b.write(t, "a", gitRule("a", "record", 20))
	b.write(t, "moi", gitRule("moi", "alert", 10))
	b.write(t, "do-mat-khau", strings.Replace(shippedCopy(t), "lan >= 10", "lan >= 11", 1))
	err := siemctlError(t, b.env, "rule", "sync", b.dir)
	for _, want := range []string{
		"nothing was written", "moi.yaml:5: mode: a new rule starts as draft or record", `"do-mat-khau" ships with siem-go`,
	} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("sync = %v, muốn có %q", err, want)
		}
	}
	b.sync(t, true, nil)
	out := b.run(t, "rule diff", siemctl.Stdin{}, nil, 0, true, []string{"rule", "diff", b.dir})
	if !strings.Contains(out, "sync would refuse:") || !strings.Contains(out, "~ a\tupdate") {
		t.Errorf("diff = %q", out)
	}
	if got := ruleTable(t, b.conn); got != table {
		t.Errorf("bảng đổi dù bị từ chối: %q", got)
	}

	// Tệp sai thì dừng trước khi nối tới đâu; thư mục rỗng cũng là lỗi, nên -prune trỏ nhầm chỗ không gỡ gì.
	b.write(t, "moi", "id: moi\n")
	if err := siemctlError(t, nil, "rule", "sync", b.dir); siemctl.ExitCode(err) != 2 || !strings.Contains(err.Error(), "checked 3 files, 1 invalid") {
		t.Errorf("tệp sai = %v", err)
	}
	empty := &syncBench{auditBench: b.auditBench, dir: t.TempDir()}
	empty.sync(t, true, []string{"-prune"})
	if got := ruleTable(t, b.conn); got != table {
		t.Errorf("bảng đổi: %q", got)
	}
}

// siemctlError chạy một lệnh và chỉ trả lỗi của nó.
func siemctlError(t *testing.T, env []string, args ...string) error {
	t.Helper()
	_, _, err := ctl(t, env, args...)
	return err
}

// TestRuleSync_Prune: mất tệp mà không -prune thì giữ; có -prune thì gỡ luật của người dùng, trả luật đi kèm về web,
// không đụng luật viết trên web. Tệp trở lại thì luật sống lại. "rule release" trả một luật về cho web.
func TestRuleSync_Prune(t *testing.T) {
	t.Parallel()
	b := newSyncBench(t)
	for _, id := range []string{"a", "b"} {
		b.write(t, id, gitRule(id, "record", 10))
	}
	b.write(t, "do-mat-khau", shippedCopy(t))
	b.sync(t, false, nil, "rule.create a", "rule.create b", "rule.create do-mat-khau")
	// Một luật viết trên web: có trong bảng, không do Git quản.
	b.exec(t, `INSERT INTO siem.rules (rule_id, version, mode) VALUES ('cua-web', 1, 'record')`)
	b.exec(t, `INSERT INTO siem.rule_versions (rule_id, version, source, author) VALUES ('cua-web', 1, $1, 'truc-1')`,
		gitRule("cua-web", "record", 10))

	b.write(t, "b", "")
	b.write(t, "do-mat-khau", "")
	out := b.sync(t, false, nil)
	for _, want := range []string{"kept b:", "kept do-mat-khau:"} {
		if !strings.Contains(out, want) {
			t.Errorf("không -prune: %q thiếu %q", out, want)
		}
	}
	b.sync(t, false, []string{"-prune"}, "rule.remove b", "rule.release do-mat-khau")
	const pruned = "a 1 record managed, b 1 record managed removed, cua-web 1 record, do-mat-khau 2 record"
	if got := ruleTable(t, b.conn); got != pruned {
		t.Fatalf("bảng = %q, muốn %q", got, pruned)
	}
	b.sync(t, false, []string{"-prune"})
	if out := b.run(t, "rule status", siemctl.Stdin{}, nil, 0, false, []string{"rule", "status"}); strings.Contains(out, "\nb ") {
		t.Errorf("rule status còn in luật đã gỡ:\n%s", out)
	}

	b.write(t, "b", gitRule("b", "record", 10))
	b.sync(t, false, nil, "rule.create b")
	if got := ruleTable(t, b.conn); !strings.Contains(got, "b 2 record managed, ") {
		t.Errorf("sống lại: %q", got)
	}

	release := []string{"rule", "release", "a"}
	b.run(t, "rule release", siemctl.Stdin{}, nil, 0, false, release, "rule.release a")
	out = b.run(t, "rule release", siemctl.Stdin{}, nil, 0, false, release)
	if !strings.Contains(out, "not managed by Git") {
		t.Errorf("release lần hai = %q", out)
	}
	b.run(t, "rule release", siemctl.Stdin{}, nil, 0, true, []string{"rule", "release", "khong-co"})
	// Lần sync sau lại nhận luật đã trả, khi chế độ trong tệp bằng chế độ đang chạy.
	b.sync(t, false, nil, "rule.manage a")
}

// TestRuleSync_AuditFailure: không ghi được kiểm toán thì cả lần sync không xảy ra.
func TestRuleSync_AuditFailure(t *testing.T) {
	t.Parallel()
	b := newSyncBench(t)
	b.write(t, "a", gitRule("a", "record", 10))
	b.write(t, "b", gitRule("b", "record", 10))
	b.exec(t, "ALTER TABLE siem.audit_log ADD CONSTRAINT chan CHECK (object <> 'b') NOT VALID")
	b.sync(t, true, nil)
	if got := ruleTable(t, b.conn); got != "" {
		t.Errorf("bảng = %q, muốn rỗng", got)
	}
	err := siemctlError(t, b.env, "rule", "sync", b.dir)
	if err == nil || errors.As(err, new(*siemctl.UsageError)) {
		t.Errorf("lỗi kiểm toán = %v, muốn lỗi chạy (mã 1)", err)
	}
}
