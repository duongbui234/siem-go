//go:build integration

package siemctl_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/siemctl"
)

// TestIssues_Command: gấp đứng trước, mỗi sự cố nói khoá, từ bao giờ, việc nào thấy và câu mô tả; -all thêm phần đã đóng trong 7 ngày. Việc canh không chạy thì lệnh thoát lỗi: danh sách
// trống khi đó không có nghĩa là không có gì hỏng.
func TestIssues_Command(t *testing.T) {
	t.Parallel()
	dsn := testkit.MigratedPostgres(t)
	db, err := pgx.Connect(t.Context(), dsn.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(t.Context()) })
	exec := func(sql string) {
		t.Helper()
		if _, err := db.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	run := func(args ...string) (string, error) {
		var out, errOut bytes.Buffer
		err := siemctl.Run(t.Context(), append([]string{"issues"}, args...), []string{"SIEM_POSTGRES_ADMIN_DSN=" + dsn.Reveal()}, siemctl.Stdin{}, &out, &errOut)
		return out.String(), err
	}

	if out, err := run(); siemctl.ExitCode(err) != 1 || strings.Contains(out, "Không có sự cố") || !strings.Contains(out, "CHƯA BIẾT") {
		t.Errorf("việc canh chưa chạy lần nào: %v\n%s", err, out)
	}
	exec("INSERT INTO siem.job_state (job, period, last_ok_at, detail) VALUES ('issues', '30 seconds', now(), '{\"report\":{\"open\":0,\"urgent\":0}}')")
	if out, err := run(); err != nil || out != "Không có sự cố nào đang mở.\n" {
		t.Errorf("không có gì hỏng: %v\n%s", err, out)
	}

	exec(`INSERT INTO siem.health_issues (issue_key, origin, urgent, summary, opened_at, closed_at) VALUES
('wal-late', 'wal-check', false, 'WAL chưa ra khỏi máy', now() - interval '20 minutes', NULL),
('archive-full', 'archive', true, 'bản lưu đã chạm trần', now() - interval '3 hours', NULL),
('backup-late', 'wal-check', true, 'bản sao lưu cũ', now() - interval '3 days', now() - interval '2 days'),
('reconcile-stuck', 'reconcile', true, 'đã lâu', now() - interval '9 days', now() - interval '8 days')`)
	out, err := run()
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(out, "\n")
	if len(lines) < 5 || !strings.HasPrefix(lines[0], "Đang mở 2 sự cố, 1 gấp") || !strings.Contains(lines[1], "GẤP") || !strings.Contains(lines[1], "archive-full") ||
		!strings.Contains(lines[1], "3h0m") || !strings.Contains(lines[2], "bản lưu đã chạm trần") || !strings.Contains(lines[3], "wal-late") {
		t.Errorf("siemctl issues:\n%s", out)
	}
	if strings.Contains(out, "backup-late") {
		t.Errorf("không có -all mà in cả cái đã đóng:\n%s", out)
	}
	if out, err := run("-all"); err != nil || !strings.Contains(out, "backup-late") || strings.Contains(out, "reconcile-stuck") || strings.Index(out, "wal-late") > strings.Index(out, "backup-late") {
		t.Errorf("siemctl issues -all: %v\n%s", err, out)
	}

	exec("UPDATE siem.job_state SET last_ok_at = now() - interval '10 minutes' WHERE job = 'issues'")
	if out, err := run(); siemctl.ExitCode(err) != 1 || !strings.Contains(out, "archive-full") || !strings.Contains(out, "CHƯA BIẾT") {
		t.Errorf("việc canh dừng 10 phút trước: %v\n%s", err, out)
	}
	exec("UPDATE siem.job_state SET last_ok_at = now() + interval '7 hours' WHERE job = 'issues'")
	if out, err := run(); siemctl.ExitCode(err) != 1 || !strings.Contains(out, "ở tương lai") || !strings.Contains(out, "đồng hồ") {
		t.Errorf("đồng hồ vừa bị chỉnh lùi: %v\n%s", err, out)
	}
	if _, err := run("thua"); siemctl.ExitCode(err) != 2 {
		t.Errorf("tham số thừa: %v, muốn mã 2", err)
	}
}
