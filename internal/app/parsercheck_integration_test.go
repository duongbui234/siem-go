//go:build integration

package app

import (
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/content"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: việc canh parser như jobs chạy nó, trên PostgreSQL của lab bằng role siem_app.

// TestParserCheck_Ticket08: parser lành thì không có sự cố; tệp đã lưu mà không biên dịch được thì có đúng một sự cố gấp
// nêu tên nó. Tệp hỏng được ghi thẳng vào database, vì mọi lệnh đều biên dịch trước khi ghi.
func TestParserCheck_Ticket08(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	admin := testkit.MigratedPostgres(t)
	testkit.InstallPostgres(t, admin)
	conn, err := pgx.Connect(ctx, admin.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(t.Context()) })
	job := parserCheck(sourcePool(t, admin, "siem_app"))

	const good = "id: lanh\nversion: 1.0.0\nauthor: a\nlicense: MIT\nread: [syslog]\ncases:\n  - name: ca\n" +
		"    when: {field: msg, eq: x}\n    class: 3002\n    activity: 1\n    set: {}\n"
	if _, err := content.NewParserStore(conn, nil, compileOnly).Add(ctx, []byte(good), nil); err != nil {
		t.Fatal(err)
	}
	if out, err := job.Run(ctx, nil); err != nil || len(out.Problems) != 0 {
		t.Fatalf("parser lành: %+v, %v", out.Problems, err)
	}
	for _, stmt := range []string{
		"INSERT INTO siem.parsers (name, revision) VALUES ('hong', 1)",
		"INSERT INTO siem.parser_versions (name, revision, version, source) VALUES ('hong', 1, '1.0.0', 'id: hong')",
	} {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	out, err := job.Run(ctx, nil)
	if err != nil || len(out.Problems) != 1 || out.Problems[0].Key != "parser:hong" || !out.Problems[0].Urgent {
		t.Fatalf("parser hỏng: %+v, %v; muốn một sự cố gấp parser:hong", out.Problems, err)
	}
}

// compileOnly đứng thay sáu cổng ở bài này: bài cần một parser nằm trong bảng, không thử cổng.
func compileOnly(src, _, _ []byte) (string, string, error) { return normalize.CheckParser(src) }
