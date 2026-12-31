//go:build integration

package siemctl_test

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/siemctl"
)

// Seam: siemctl.Run(content import) trên PostgreSQL thật đã migrate, kiểm bảng luật, parser, bảng tra và nhật ký kiểm toán.

// ownPage là một tệp trang của người dùng, đủ để nhập.
func ownPage(id, title string) string {
	return "# Trang của đội trực.\nid: " + id + "\nname: " + title + "\npanels:\n" +
		"  - {title: Tổng, viz: number, query: '* | stats count()', size: {w: 3, h: 2}}\n"
}

// ownContent trả nội dung của một người dùng: một luật, một parser chép từ sshd dưới id khác, một bảng tra mới và một
// trang dashboard.
func ownContent(t *testing.T) map[string]string {
	t.Helper()
	read := func(path string) string {
		data, err := os.ReadFile(path) //nolint:gosec // G304: đường dẫn viết sẵn trong bài, trỏ vào repo
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	parser := strings.Replace(read("../../content/parsers/sshd.yaml"), "\nid: sshd\n", "\nid: sshd-cua-toi\n", 1)
	return map[string]string{
		"rules/luat-nhap.yaml":                gitRule("luat-nhap", "record", 5),
		"parsers/sshd-cua-toi.yaml":           parser,
		"parsers/samples/sshd-cua-toi.ndjson": read("../../content/parsers/samples/sshd.ndjson"),
		"lookups/tai_san.text.csv":            "ten,chu\nweb-01,an\n",
		"dashboards/truc.yaml":                ownPage("truc-ca", "Trực ca"),
	}
}

// TestContentImport_ChecksAllThenWrites_T13: cả bốn loại vào với mỗi mục một dòng kiểm toán mang SHA-256; chạy lại không
// đổi gì; một tệp sai thì không thứ gì được ghi, kể cả những tệp tốt đi cùng.
func TestContentImport_ChecksAllThenWrites_T13(t *testing.T) {
	t.Parallel()
	b := newAuditBench(t)
	dir := t.TempDir()
	files := ownContent(t)
	writeTree(t, dir, files)
	run := func(wantErr bool, want ...string) string {
		t.Helper()
		return b.run(t, "content import", siemctl.Stdin{}, nil, 0, wantErr, []string{"content", "import", dir}, want...)
	}

	out := run(false, "rule.create luat-nhap", "parser.add sshd-cua-toi", "dashboard.create u-*", "lookup.load tai_san")
	for _, want := range []string{"+ luat-nhap", "parser sshd-cua-toi", "dashboard truc-ca added as u-"} {
		if !strings.Contains(out, want) {
			t.Errorf("đầu ra thiếu %q:\n%s", want, out)
		}
	}
	var unsigned int
	if err := b.conn.QueryRow(t.Context(),
		`SELECT count(*) FROM siem.audit_log WHERE action IN ('rule.create', 'parser.add', 'dashboard.create', 'lookup.load')
		AND detail::jsonb->>'sha256' IS NULL`).
		Scan(&unsigned); err != nil || unsigned != 0 {
		t.Errorf("%d dòng kiểm toán không mang sha256 (%v)", unsigned, err)
	}
	run(false) // y hệt: không có gì để ghi, không dòng nào

	// Một parser hỏng đi cùng một luật đã sửa: luật cũng không được ghi.
	writeTree(t, dir, map[string]string{
		"rules/luat-nhap.yaml": strings.Replace(gitRule("luat-nhap", "record", 9), "version: 1", "version: 2", 1),
		"parsers/hong.yaml":    "id: hong\n",
	})
	before := ruleTable(t, b.conn)
	run(true)
	if after := ruleTable(t, b.conn); after != before {
		t.Errorf("luật đổi dù có tệp sai: %q thành %q", before, after)
	}
	if err := os.Remove(dir + "/parsers/hong.yaml"); err != nil {
		t.Fatal(err)
	}
	// Sync từ chối (luật mới vào thẳng chế độ cảnh báo) cũng là không ghi gì, kể cả bảng tra đã đổi.
	writeTree(t, dir, map[string]string{
		"rules/moi.yaml":           gitRule("moi", "alert", 3),
		"lookups/tai_san.text.csv": "ten,chu\nweb-02,an\n",
	})
	run(true)
	if err := os.Remove(dir + "/rules/moi.yaml"); err != nil {
		t.Fatal(err)
	}
	run(false, "rule.update luat-nhap", "lookup.load tai_san")
}

// TestSiemctl_ImportDashboards_AllOrNothing: một tệp trang sai, hay hai tệp cùng "id", là không ghi gì, kể cả luật tốt
// đi cùng; trang vào là trang chia sẻ không chủ; chạy lại không đổi gì; tệp đã sửa cập nhật đúng trang đó, giữ mã cũ.
func TestSiemctl_ImportDashboards_AllOrNothing(t *testing.T) {
	t.Parallel()
	b := newAuditBench(t)
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"rules/luat-nhap.yaml": gitRule("luat-nhap", "record", 5),
		"dashboards/a.yaml":    ownPage("a", "Trang A"),
		"dashboards/b.yaml":    ownPage("b", "Trang B"),
	})
	run := func(wantErr bool, want ...string) string {
		t.Helper()
		return b.run(t, "content import", siemctl.Stdin{}, nil, 0, wantErr, []string{"content", "import", dir}, want...)
	}
	// pages trả mỗi trang một dòng: "id" của tệp, tên, chủ, chia sẻ, bản, mã trang.
	pages := func() []string {
		t.Helper()
		rows, err := b.conn.Query(t.Context(), `SELECT file_id || ' ' || name || ' ' || coalesce(owner_id::text, '-') || ' ' ||
			shared || ' ' || revision || ' ' || page_key FROM siem.dashboards ORDER BY file_id`)
		if err != nil {
			t.Fatal(err)
		}
		out, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	for name, broken := range map[string]string{
		"khoá lạ":   ownPage("c", "Trang C") + "mau: do\n",
		"câu sai":   strings.Replace(ownPage("c", "Trang C"), "stats count()", "stats nope()", 1),
		"cùng id":   ownPage("a", "Trang A nữa"),
		"quá 64KiB": ownPage("c", "Trang C") + "#" + strings.Repeat("x", 64<<10) + "\n",
	} {
		writeTree(t, dir, map[string]string{"dashboards/c.yaml": broken})
		run(true)
		var rules int
		if err := b.conn.QueryRow(t.Context(), "SELECT count(*) FROM siem.rules").Scan(&rules); err != nil {
			t.Fatal(err)
		}
		if got := pages(); len(got) != 0 || rules != 0 {
			t.Errorf("%s: vẫn ghi %d luật, trang %q", name, rules, got)
		}
	}
	if err := os.Remove(dir + "/dashboards/c.yaml"); err != nil {
		t.Fatal(err)
	}

	run(false, "rule.create luat-nhap", "dashboard.create u-*", "dashboard.create u-*")
	first := pages()
	if len(first) != 2 || !strings.HasPrefix(first[0], "a Trang A - true 1 u-") || !strings.HasPrefix(first[1], "b Trang B - true 1 u-") {
		t.Fatalf("trang = %q", first)
	}
	run(false) // y hệt: không dòng nào, không tăng bản
	if got := pages(); !slices.Equal(got, first) {
		t.Errorf("chạy lại đổi trang: %q", got)
	}
	writeTree(t, dir, map[string]string{"dashboards/a.yaml": ownPage("a", "Trang A mới")})
	out := run(false, "dashboard.update u-*")
	key := first[0][strings.LastIndexByte(first[0], ' ')+1:]
	if want := "a Trang A mới - true 2 " + key; pages()[0] != want || !strings.Contains(out, "dashboard a updated as "+key) {
		t.Errorf("trang sau khi sửa = %q, muốn %q; đầu ra:\n%s", pages()[0], want, out)
	}
}
