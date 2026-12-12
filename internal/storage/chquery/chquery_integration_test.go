//go:build integration

package chquery_test

import (
	"log/slog"
	"testing"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/mini-siem/internal/platform/logging"
	"github.com/duongbui234/mini-siem/internal/platform/testkit"
	"github.com/duongbui234/mini-siem/internal/storage/chquery"
	"github.com/duongbui234/mini-siem/internal/storage/chquery/chmigrate"
	"github.com/duongbui234/mini-siem/internal/tenant/tenanttest"
	"github.com/duongbui234/mini-siem/migrations"
)

// Seam: chquery và row policy trên ClickHouse lab (LLD 06-13 mục 8.1; 06-1 mục 9 dòng Row policy).
// Mọi tài khoản dùng mật khẩu công khai của lab.

const labPassword = logging.Secret("lab-only-clickhouse")

// migrated áp migration lên database ngẫu nhiên và ghi hai dòng, một của acme, một của globex,
// bằng tài khoản siem_sink qua bảng Null như Event Sink.
func migrated(t *testing.T) string {
	t.Helper()
	db := testkit.ClickHouseDatabase(t)
	user, pw := testkit.ClickHouseAdmin()
	passwords := map[string]logging.Secret{}
	for _, a := range []string{"siem_sink", "siem_search", "siem_detect", "siem_archive", "siem_monitor"} {
		passwords[a] = labPassword
	}
	m, err := chmigrate.New(t.Context(), chquery.Config{Addr: testkit.ClickHouseAddr(), Database: db, Username: user, Password: pw},
		migrations.ClickHouse(), passwords, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("chmigrate.New: %v", err)
	}
	defer func() { _ = m.Close() }()
	if _, err := m.Up(t.Context()); err != nil {
		t.Fatalf("Up: %v", err)
	}
	sink := raw(t, db, "siem_sink", labPassword)
	err = sink.Exec(t.Context(), "INSERT INTO events_raw_local (tenant_id, source_id, event_id) VALUES "+
		"('acme', 's1', 'aaaaaaaaaaaaaaaa'), ('globex', 's1', 'bbbbbbbbbbbbbbbb')")
	if err != nil {
		t.Fatalf("INSERT bằng siem_sink: %v", err)
	}
	return db
}

// raw mở kết nối clickhouse-go thô (được phép trong cây chquery) để làm điều mà chquery cố ý
// không cho: truy vấn không đặt tenant.
func raw(t *testing.T, db, user string, pw logging.Secret) driver.Conn {
	t.Helper()
	c, err := clickhouse.Open(&clickhouse.Options{
		Addr: testkit.ClickHouseAddr(),
		Auth: clickhouse.Auth{Database: db, Username: user, Password: pw.Reveal()},
	})
	if err != nil {
		t.Fatalf("clickhouse.Open(%s): %v", user, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func count(t *testing.T, c driver.Conn, sql string) uint64 {
	t.Helper()
	rows, err := c.Query(t.Context(), sql)
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	defer func() { _ = rows.Close() }()
	var n uint64
	if rows.Next() {
		if err := rows.Scan(&n); err != nil {
			t.Fatalf("Scan: %v", err)
		}
	}
	return n
}

func tenants(t *testing.T, rows chquery.Rows) []string {
	t.Helper()
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatalf("Scan: %v", err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}
	return out
}

func TestRowPolicy_F03(t *testing.T) {
	t.Parallel()
	db := migrated(t)
	search, err := chquery.Open(t.Context(), chquery.Config{
		Addr: testkit.ClickHouseAddr(), Database: db, Username: "siem_search", Password: labPassword,
	})
	if err != nil {
		t.Fatalf("chquery.Open(siem_search): %v", err)
	}
	t.Cleanup(func() { _ = search.Close() })

	tests := []struct {
		name   string
		tenant string
		sql    string
		want   []string
	}{
		// Câu SQL có tham số tenant nhưng không lọc theo nó: lớp hai (row policy) vẫn chỉ cho thấy acme.
		{name: "SQL quên lọc, phiên acme", tenant: "acme", sql: "SELECT tenant_id FROM events WHERE {tenant:String} != '' ORDER BY tenant_id", want: []string{"acme"}},
		{name: "SQL lọc đúng, phiên globex", tenant: "globex", sql: "SELECT tenant_id FROM events WHERE tenant_id = {tenant:String}", want: []string{"globex"}},
		{name: "SQL lọc tenant khác bằng chữ, phiên acme", tenant: "acme", sql: "SELECT tenant_id FROM events WHERE tenant_id = 'globex' AND {tenant:String} != ''", want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rows, err := search.Query(t.Context(), tenanttest.New(t, tt.tenant), tt.sql, nil)
			if err != nil {
				t.Fatalf("Query: %v", err)
			}
			if diff := cmp.Diff(tt.want, tenants(t, rows)); diff != "" {
				t.Errorf("tenant thấy được (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// siem_search không đặt SQL_siem_tenants (đường vòng qua driver thô) thấy 0 dòng.
func TestReaderWithoutTenantSeesNothing_F03(t *testing.T) {
	t.Parallel()
	db := migrated(t)
	c := raw(t, db, "siem_search", labPassword)
	if n := count(t, c, "SELECT count() FROM events"); n != 0 {
		t.Errorf("siem_search không đặt tenant thấy %d dòng, muốn 0", n)
	}
	archive := raw(t, db, "siem_archive", labPassword)
	if n := count(t, archive, "SELECT count() FROM events"); n != 2 {
		t.Errorf("siem_archive thấy %d dòng, muốn 2 (policy archive_all)", n)
	}
}

// Tài khoản đọc mới tạo, có quyền SELECT nhưng chưa có row policy, thấy 0 dòng: cần
// users_without_row_policies_can_read_rows = false của 06-1 mục 6.1 (T-15).
func TestNoPolicyUserSeesNothing_T15(t *testing.T) {
	t.Parallel()
	db := migrated(t)
	const pw = "lab-only-clickhouse" //nolint:gosec // G101: mật khẩu lab công khai
	user := testkit.ClickHouseUser(t, pw)
	testkit.ClickHouseExec(t, "GRANT SELECT ON "+db+".events TO "+user)
	testkit.ClickHouseExec(t, "GRANT SELECT ON "+db+".events_local TO "+user)
	c := raw(t, db, user, pw)
	if n := count(t, c, "SELECT count() FROM events"); n != 0 {
		t.Errorf("tài khoản không policy thấy %d dòng, muốn 0 (lab thiếu deploy/clickhouse/config.d/siem.xml?)", n)
	}
}

// Setting làm hỏng row policy bị khoá CONST trong profile siem_reader.
func TestReaderCannotLoosenSettings_F03(t *testing.T) {
	t.Parallel()
	db := migrated(t)
	c := raw(t, db, "siem_search", labPassword)
	for _, setting := range []string{"serialize_query_plan = 1", "use_query_cache = 1", "readonly = 0"} {
		if err := c.Exec(t.Context(), "SELECT 1 SETTINGS "+setting); err == nil {
			t.Errorf("siem_search đặt %s được, muốn bị từ chối", setting)
		}
	}
	if err := c.Exec(t.Context(), "INSERT INTO events_raw_local (tenant_id) VALUES ('acme')"); err == nil {
		t.Errorf("siem_search INSERT được, muốn bị từ chối")
	}
}
