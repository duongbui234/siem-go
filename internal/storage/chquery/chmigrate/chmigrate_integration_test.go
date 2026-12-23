//go:build integration

package chmigrate_test

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chmigrate"
	"github.com/duongbui234/siem-go/migrations"
)

// Seam: chmigrate trên ClickHouse lab (LLD 06-13 mục 8.1), database tên ngẫu nhiên.

const labPassword = logging.Secret("lab-only-clickhouse")

func newMigrator(t *testing.T, db string) *chmigrate.Migrator {
	t.Helper()
	user, pw := testkit.ClickHouseAdmin()
	passwords := map[string]logging.Secret{}
	for _, a := range []string{"siem_sink", "siem_search", "siem_detect", "siem_archive", "siem_monitor"} {
		passwords[a] = labPassword
	}
	m, err := chmigrate.New(t.Context(), chquery.Config{
		Addr: testkit.ClickHouseAddr(), Database: db, Username: user, Password: pw,
	}, migrations.ClickHouse(), passwords, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("chmigrate.New: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

// TestUpRerunDownUp: lên, chạy lại, xuống từng bước, lên lại trên database rỗng (06-1 mục 9 dòng Migration).
func TestUpRerunDownUp(t *testing.T) {
	t.Parallel()
	db := testkit.ClickHouseDatabase(t)
	m := newMigrator(t, db)
	ctx := t.Context()

	got, err := m.Up(ctx)
	if err != nil {
		t.Fatalf("Up lần 1: %v", err)
	}
	if diff := cmp.Diff([]int{1, 2, 3}, got); diff != "" {
		t.Errorf("Up lần 1 áp (-muốn +nhận):\n%s", diff)
	}
	tables := testkit.ClickHouseExec(t, "SELECT name FROM system.tables WHERE database = '"+db+"' ORDER BY name")
	if want := "events\nevents_local\nevents_raw_local\ninstall\nmv_events\nschema_migrations\n"; tables != want {
		t.Errorf("bảng sau Up = %q, muốn %q", tables, want)
	}

	got, err = m.Up(ctx)
	if err != nil {
		t.Fatalf("Up lần 2: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("Up lần 2 áp %v, muốn không áp gì", got)
	}

	for _, want := range []int{3, 2, 1, 0} {
		v, err := m.Down(ctx)
		if err != nil {
			t.Fatalf("Down (muốn gỡ %d): %v", want, err)
		}
		if v != want {
			t.Errorf("Down() = %d, muốn %d", v, want)
		}
	}
	tables = testkit.ClickHouseExec(t, "SELECT name FROM system.tables WHERE database = '"+db+"' ORDER BY name")
	if tables != "schema_migrations\n" {
		t.Errorf("bảng sau Down hết = %q, muốn chỉ còn schema_migrations", tables)
	}
	policies := testkit.ClickHouseExec(t, "SELECT count() FROM system.row_policies WHERE database = '"+db+"'")
	if strings.TrimSpace(policies) != "0" {
		t.Errorf("row policy sau Down hết = %s, muốn 0", policies)
	}

	got, err = m.Up(ctx)
	if err != nil {
		t.Fatalf("Up sau Down: %v", err)
	}
	if diff := cmp.Diff([]int{1, 2, 3}, got); diff != "" {
		t.Errorf("Up sau Down áp (-muốn +nhận):\n%s", diff)
	}
}

// TestServerConfig: máy chủ phải có cấu hình 06-1 mục 6.1; thiếu thì row policy không đủ một lớp phòng thủ (T-15).
func TestServerConfig(t *testing.T) {
	t.Parallel()
	if got := testkit.ClickHouseExec(t, "SELECT count() FROM system.clusters WHERE cluster = 'siem'"); strings.TrimSpace(got) != "1" {
		t.Errorf("cụm siem: %s bản sao, muốn 1 (deploy/clickhouse/config.d/siem.xml chưa nạp?)", strings.TrimSpace(got))
	}
	if got := testkit.ClickHouseExec(t, "SELECT count() FROM system.storage_policies WHERE policy_name = 'siem_tiered'"); strings.TrimSpace(got) != "2" {
		t.Errorf("storage policy siem_tiered: %s volume, muốn 2", strings.TrimSpace(got))
	}
}

func TestMissingPasswordFailsBeforeDDL(t *testing.T) {
	t.Parallel()
	db := testkit.ClickHouseDatabase(t)
	user, pw := testkit.ClickHouseAdmin()
	m, err := chmigrate.New(t.Context(), chquery.Config{Addr: testkit.ClickHouseAddr(), Database: db, Username: user, Password: pw},
		migrations.ClickHouse(), map[string]logging.Secret{"siem_sink": labPassword}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("chmigrate.New: %v", err)
	}
	defer func() { _ = m.Close() }()
	if _, err := m.Up(t.Context()); err == nil || !strings.Contains(err.Error(), "siem_search_sha256") {
		t.Fatalf("Up thiếu mật khẩu = %v, muốn lỗi nêu siem_search", err)
	}
	if got := testkit.ClickHouseExec(t, "SELECT count() FROM system.databases WHERE name = '"+db+"'"); strings.TrimSpace(got) != "0" {
		t.Errorf("database %s đã được tạo dù thiếu mật khẩu", db)
	}
}

func TestRejectsBadDatabaseName(t *testing.T) {
	t.Parallel()
	_, err := chmigrate.New(t.Context(), chquery.Config{Addr: testkit.ClickHouseAddr(), Database: "siem; DROP TABLE x"},
		migrations.ClickHouse(), nil, slog.New(slog.DiscardHandler))
	if err == nil {
		t.Fatalf("New với tên database có ';' = nil, muốn ErrBadDatabase")
	}
}
