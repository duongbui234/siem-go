//go:build integration

package content_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/siem-go/internal/content"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: ParserStore và Loader trên PostgreSQL thật của lab, mỗi bài một database riêng đã migrate (LLD 11 mục 3.4).

// shipped là tên các parser đi kèm giả của bài: kho chỉ so tên.
var shipped = []string{"sshd", "syslog5424"}

// check đứng thay sáu cổng: kho chỉ cần id, phiên bản và lỗi của chúng. Tệp thiếu dòng "version:" là tệp hỏng, mẫu
// "bad" là mẫu hỏng, còn "keep:X" ở mẫu của bản trước đòi tệp mới còn chứa X (cổng 6). Sáu cổng thật được thử ở gói
// normalize/gate và qua siemctl.
func check(src, samples, previous []byte) (string, string, error) {
	var name, ver string
	for line := range strings.SplitSeq(string(src), "\n") {
		if v, ok := strings.CutPrefix(line, "id: "); ok {
			name = v
		}
		if v, ok := strings.CutPrefix(line, "version: "); ok {
			ver = v
		}
	}
	if name == "" || ver == "" {
		return name, ver, errors.New("line 1: missing key")
	}
	if string(samples) == "bad" {
		return name, ver, errors.New("gate 3: samples do not match")
	}
	if want, ok := strings.CutPrefix(string(previous), "keep:"); ok && !strings.Contains(string(src), want) {
		return name, ver, errors.New("gate 6: old samples no longer match")
	}
	return name, ver, nil
}

// parserFile trả một tệp parser hợp lệ mang id và version.
func parserFile(id, version string) []byte {
	return []byte(fmt.Sprintf(`id: %s
version: %s
author: test
license: MIT
read: [syslog]
cases:
  - name: ca
    when: {field: msg, eq: x}
    class: 3002
    activity: 1
    set: {}
`, id, version))
}

// connect mở một kết nối tới dsn và đóng nó khi bài xong.
func connect(t *testing.T, dsn logging.Secret) *pgx.Conn {
	t.Helper()
	c, err := pgx.Connect(t.Context(), dsn.Reveal())
	if err != nil {
		t.Fatalf("kết nối: %v", err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

// version đọc số phiên bản của bảng parser, thứ normalizer hỏi mỗi 5 giây.
func version(t *testing.T, conn *pgx.Conn) int64 {
	t.Helper()
	var v int64
	if err := conn.QueryRow(t.Context(), "SELECT version FROM siem.config_versions WHERE kind = 'parsers'").Scan(&v); err != nil {
		t.Fatalf("đọc config_versions: %v", err)
	}
	return v
}

// TestParserStore_AddUpdate_T13 khoá đường ghi: thêm rồi sửa giữ cả hai bản, bản chụp đọc bản mới nhất, mỗi lần ghi được
// tăng số phiên bản đúng một, và mọi lần ghi bị từ chối không đổi gì. Id của parser đi kèm bị từ chối, nên muốn sửa nó
// phải chép ra id khác.
func TestParserStore_AddUpdate_T13(t *testing.T) {
	t.Parallel()
	admin := testkit.MigratedPostgres(t)
	testkit.InstallPostgres(t, admin)
	conn := connect(t, admin)
	store := content.NewParserStore(conn, shipped, check)
	ctx := t.Context()
	before := version(t, conn)

	added, err := store.Add(ctx, parserFile("nginx-login", "1.0.0"), []byte("keep:when"))
	if err != nil || added.Name != "nginx-login" || added.Version != "1.0.0" || added.Revision != 1 || added.UpdatedAt.IsZero() {
		t.Fatalf("Add = %+v, %v", added, err)
	}
	updated, err := store.Update(ctx, parserFile("nginx-login", "1.0.1"), []byte("keep:when"))
	if err != nil || updated.Revision != 2 || updated.Version != "1.0.1" {
		t.Fatalf("Update = %+v, %v", updated, err)
	}
	for _, tt := range []struct {
		name  string
		write func() error
		want  error
	}{
		{"thêm lại id đã có", func() error { _, err := store.Add(ctx, parserFile("nginx-login", "2.0.0"), nil); return err }, content.ErrExists},
		{"thêm id của parser đi kèm", func() error { _, err := store.Add(ctx, parserFile("sshd", "9.0.0"), nil); return err }, content.ErrShipped},
		{"id đi kèm được báo trước lỗi mẫu", func() error { _, err := store.Add(ctx, parserFile("sshd", "9.0.0"), []byte("bad")); return err }, content.ErrShipped},
		{"sửa parser đi kèm", func() error { _, err := store.Update(ctx, parserFile("sshd", "9.0.0"), nil); return err }, content.ErrShipped},
		{"sửa id chưa có", func() error { _, err := store.Update(ctx, parserFile("la", "1.0.0"), nil); return err }, content.ErrUnknown},
		{"sửa mà tệp và mẫu y hệt", func() error {
			_, err := store.Update(ctx, parserFile("nginx-login", "1.0.1"), []byte("keep:when"))
			return err
		}, content.ErrUnchanged},
		{"bản mới không còn khớp mẫu cũ (cổng 6)", func() error {
			_, err := store.Update(ctx, []byte("id: nginx-login\nversion: 2.0.0\n"), nil)
			return err
		}, content.ErrInvalid},
		{"mẫu không qua cổng", func() error {
			_, err := store.Update(ctx, parserFile("nginx-login", "1.0.2"), []byte("bad"))
			return err
		}, content.ErrInvalid},
		{"tệp không biên dịch được", func() error { _, err := store.Add(ctx, []byte("id: hong\n"), nil); return err }, content.ErrInvalid},
	} {
		if err := tt.write(); !errors.Is(err, tt.want) {
			t.Errorf("%s: lỗi %v, muốn %v", tt.name, err, tt.want)
		}
	}
	if got := version(t, conn) - before; got != 2 {
		t.Errorf("số phiên bản tăng %d, muốn 2: chỉ hai lần ghi được", got)
	}

	files, rev, err := content.ReadFiles(ctx, conn)
	if err != nil {
		t.Fatalf("ReadFiles: %v", err)
	}
	want := []content.File{{Name: "nginx-login", Source: string(parserFile("nginx-login", "1.0.1"))}}
	if diff := cmp.Diff(want, files); diff != "" || rev.Version != version(t, conn) {
		t.Errorf("ReadFiles: phiên bản %d (-muốn +nhận):\n%s", rev.Version, diff)
	}
	var revisions int
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM siem.parser_versions WHERE name = 'nginx-login'").Scan(&revisions); err != nil || revisions != 2 {
		t.Errorf("parser_versions giữ %d bản, %v; muốn 2", revisions, err)
	}
	if src, err := store.Source(ctx, "nginx-login"); err != nil || !strings.Contains(src, "version: 1.0.1") {
		t.Errorf("Source = %q, %v", src, err)
	}
	if samples, err := store.Samples(ctx, "nginx-login"); err != nil || samples != "keep:when" {
		t.Errorf("Samples = %q, %v", samples, err)
	}
	if _, err := store.Source(ctx, "la"); !errors.Is(err, content.ErrUnknown) {
		t.Errorf("Source của id lạ: %v", err)
	}
}

// TestParserStore_Ceiling khoá trần số parser: cả bảng được biên dịch trong bộ nhớ của normalizer.
func TestParserStore_Ceiling(t *testing.T) {
	t.Parallel()
	conn := connect(t, testkit.MigratedPostgres(t))
	ctx := t.Context()
	// Chèn thẳng cho nhanh: đúng MaxParsers dòng tên.
	if _, err := conn.Exec(ctx, "INSERT INTO siem.parsers (name, revision) SELECT 'p' || i, 1 FROM generate_series(1, $1) AS i", content.MaxParsers); err != nil {
		t.Fatal(err)
	}
	if _, err := content.NewParserStore(conn, shipped, check).Add(ctx, parserFile("thua", "1.0.0"), nil); !errors.Is(err, content.ErrTooMany) {
		t.Errorf("Add khi đã đủ: %v, muốn ErrTooMany", err)
	}
}

// TestAppRole_ReadsParsersOnly_T13 khoá rằng siem_app (ingest, normalizer, event-sink, jobs) chỉ đọc được parser: chiếm
// được normalizer cũng không đổi được cách log được đọc.
func TestAppRole_ReadsParsersOnly_T13(t *testing.T) {
	t.Parallel()
	deniedParserStatements(t, "siem_app",
		"INSERT INTO siem.parsers (name, revision) VALUES ('evil', 1)",
		"UPDATE siem.parsers SET revision = 1",
		"DELETE FROM siem.parsers",
		"INSERT INTO siem.parser_versions (name, revision, version, source) VALUES ('app', 2, '1.0.1', 'x')",
		"UPDATE siem.parser_versions SET source = 'x'",
		"DELETE FROM siem.parser_versions",
	)
}

// TestAPIRole_KeepsParserHistory_T13 khoá mức quyền của siem_api: trang "Parser" thêm được parser và bản mới (đường đó
// được TestParserAdmin_SiemAPI_T13 đi), nhưng không sửa hay xoá được bản đã có và không đổi tên được parser. Nhờ vậy cột
// parser_version của sự kiện cũ và mã băm trong kiểm toán vẫn tra lại được đúng tệp đã chạy.
func TestAPIRole_KeepsParserHistory_T13(t *testing.T) {
	t.Parallel()
	deniedParserStatements(t, "siem_api",
		"UPDATE siem.parsers SET name = name",
		"UPDATE siem.parsers SET created_at = now()",
		"DELETE FROM siem.parsers",
		"TRUNCATE siem.parsers, siem.parser_versions",
		"UPDATE siem.parser_versions SET source = 'x'",
		"DELETE FROM siem.parser_versions",
	)
}

// deniedParserStatements dựng một bản cài có sẵn một parser, nối bằng role rồi đòi: đọc được parser đó, và mọi lệnh
// trong stmts bị PostgreSQL từ chối vì thiếu quyền (SQLSTATE 42501). Lỗi khác 42501 cũng là trượt, vì nó có thể che một
// quyền đã bị cấp nhầm.
func deniedParserStatements(t *testing.T, role string, stmts ...string) {
	t.Helper()
	admin := testkit.MigratedPostgres(t)
	testkit.InstallPostgres(t, admin)
	if _, err := content.NewParserStore(connect(t, admin), shipped, check).Add(t.Context(), parserFile("app", "1.0.0"), nil); err != nil {
		t.Fatal(err)
	}
	conn := connect(t, testkit.PostgresDSNAs(t, admin, role, testkit.PostgresServicePassword))
	if files, _, err := content.ReadFiles(t.Context(), conn); err != nil || len(files) != 1 {
		t.Errorf("%s đọc parser: %d tệp, %v", role, len(files), err)
	}
	for _, stmt := range stmts {
		_, err := conn.Exec(t.Context(), stmt)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" { // insufficient_privilege
			t.Errorf("%s: %s: lỗi %v, muốn SQLSTATE 42501", role, stmt, err)
		}
	}
}
