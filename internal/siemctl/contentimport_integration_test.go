//go:build integration

package siemctl_test

import (
	"os"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/siemctl"
)

// Seam: siemctl.Run(content import) trên PostgreSQL thật đã migrate, kiểm bảng luật, parser, bảng tra và nhật ký kiểm toán.

// ownContent trả nội dung của một người dùng: một luật, một parser chép từ sshd dưới id khác, và một bảng tra mới.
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
		"dashboards/a.yaml":                   "chưa nhận",
	}
}

// TestContentImport_ChecksAllThenWrites_T13: cả ba loại vào với mỗi mục một dòng kiểm toán mang SHA-256; chạy lại không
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

	out := run(false, "rule.create luat-nhap", "parser.add sshd-cua-toi", "lookup.load tai_san")
	for _, want := range []string{"+ luat-nhap", "parser sshd-cua-toi"} {
		if !strings.Contains(out, want) {
			t.Errorf("đầu ra thiếu %q:\n%s", want, out)
		}
	}
	var unsigned int
	if err := b.conn.QueryRow(t.Context(),
		"SELECT count(*) FROM siem.audit_log WHERE action IN ('rule.create', 'parser.add', 'lookup.load') AND detail::jsonb->>'sha256' IS NULL").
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
