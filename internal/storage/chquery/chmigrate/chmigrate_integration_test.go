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
	for _, a := range []string{"siem_writer", "siem_reader"} {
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

// TestUpRerunDownUp: lên, chạy lại, xuống từng bước, lên lại trên database rỗng.
func TestUpRerunDownUp(t *testing.T) {
	t.Parallel()
	db := testkit.ClickHouseDatabase(t)
	m := newMigrator(t, db)
	ctx := t.Context()

	got, err := m.Up(ctx)
	if err != nil {
		t.Fatalf("Up lần 1: %v", err)
	}
	if diff := cmp.Diff([]int{1, 2, 3, 4}, got); diff != "" {
		t.Errorf("Up lần 1 áp (-muốn +nhận):\n%s", diff)
	}
	tables := testkit.ClickHouseExec(t, "SELECT name FROM system.tables WHERE database = '"+db+"' ORDER BY name")
	if want := "events\ninstall\nschema_migrations\n"; tables != want {
		t.Errorf("bảng sau Up = %q, muốn %q", tables, want)
	}

	got, err = m.Up(ctx)
	if err != nil {
		t.Fatalf("Up lần 2: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("Up lần 2 áp %v, muốn không áp gì", got)
	}

	for _, want := range []int{4, 3, 2, 1, 0} {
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
	got, err = m.Up(ctx)
	if err != nil {
		t.Fatalf("Up sau Down: %v", err)
	}
	if diff := cmp.Diff([]int{1, 2, 3, 4}, got); diff != "" {
		t.Errorf("Up sau Down áp (-muốn +nhận):\n%s", diff)
	}
}

// TestServerConfig: máy chủ phải có cấu hình của LLD 02 mục 4.1 (Keeper, macros, đĩa siem_hot);
// thiếu thì không tạo được bảng nhân bản, và lỗi của CREATE TABLE không nói rõ thiếu gì.
func TestServerConfig(t *testing.T) {
	t.Parallel()
	for what, sql := range map[string]string{
		"Keeper":                  "SELECT count() FROM system.zookeeper WHERE path = '/' AND name = 'keeper'",
		"storage policy siem_hot": "SELECT count() FROM system.storage_policies WHERE policy_name = 'siem_hot'",
		"macro shard":             "SELECT count() FROM system.macros WHERE macro = 'shard'",
		"macro replica":           "SELECT count() FROM system.macros WHERE macro = 'replica'",
	} {
		if got := strings.TrimSpace(testkit.ClickHouseExec(t, sql)); got != "1" {
			t.Errorf("%s: %s, muốn 1 (deploy/clickhouse/config.d/siem.xml chưa nạp?)", what, got)
		}
	}
}

// Mọi bảng của siem-go nhân bản và có đủ ba cấu hình fsync, kể cả bảng phiên bản (ADR-0037): một
// bảng thiếu là chỗ mất dữ liệu sau mất điện mà không ai thấy cho tới lúc mất.
func TestTablesReplicatedAndSynced_INV01(t *testing.T) {
	t.Parallel()
	db := testkit.ClickHouseDatabase(t)
	if _, err := newMigrator(t, db).Up(t.Context()); err != nil {
		t.Fatalf("Up: %v", err)
	}
	out := testkit.ClickHouseExec(t, "SELECT name, engine, engine_full FROM system.tables WHERE database = '"+db+
		"' ORDER BY name FORMAT TabSeparatedRaw")
	seen := 0
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		name, rest, _ := strings.Cut(line, "\t")
		engine, full, _ := strings.Cut(rest, "\t")
		seen++
		if !strings.HasPrefix(engine, "Replicated") {
			t.Errorf("bảng %s dùng %s, muốn Replicated*", name, engine)
		}
		for _, want := range []string{
			"storage_policy = 'siem_hot'", "fsync_after_insert = 1", "fsync_part_directory = 1", "min_rows_to_fsync_after_merge = 1",
		} {
			if !strings.Contains(full, want) {
				t.Errorf("bảng %s thiếu %s: %s", name, want, full)
			}
		}
	}
	if seen != 3 {
		t.Errorf("thấy %d bảng, muốn 3: %s", seen, out)
	}
}

func TestMissingPasswordFailsBeforeDDL(t *testing.T) {
	t.Parallel()
	db := testkit.ClickHouseDatabase(t)
	user, pw := testkit.ClickHouseAdmin()
	m, err := chmigrate.New(t.Context(), chquery.Config{Addr: testkit.ClickHouseAddr(), Database: db, Username: user, Password: pw},
		migrations.ClickHouse(), map[string]logging.Secret{"siem_writer": labPassword}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("chmigrate.New: %v", err)
	}
	defer func() { _ = m.Close() }()
	if _, err := m.Up(t.Context()); err == nil || !strings.Contains(err.Error(), "siem_reader_sha256") {
		t.Fatalf("Up thiếu mật khẩu = %v, muốn lỗi nêu siem_reader", err)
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
