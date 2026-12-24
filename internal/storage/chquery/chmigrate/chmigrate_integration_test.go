//go:build integration

package chmigrate_test

import (
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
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
	if diff := cmp.Diff([]int{1, 2, 3, 4, 5}, got); diff != "" {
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

	for _, want := range []int{5, 4, 3, 2, 1, 0} {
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
	if diff := cmp.Diff([]int{1, 2, 3, 4, 5}, got); diff != "" {
		t.Errorf("Up sau Down áp (-muốn +nhận):\n%s", diff)
	}
}

// TestUp_EventSizeOnInstallWithData: bản cài đang có dữ liệu ở lược đồ trước 0005 lên được, dòng ghi
// trước đó đọc ra 0 ở truncated và original_size. Trước khi lên, INSERT mang cột mới bị từ chối bằng
// lỗi nhóm Bug: event-sink mới chạy trước migrate thì dừng và giữ offset. Lỗi nhóm Data thì nó sẽ tách
// từng dòng đẩy vào topic lỗi, tức sự kiện biến mất khỏi kho chỉ vì sai thứ tự nâng cấp.
func TestUp_EventSizeOnInstallWithData(t *testing.T) {
	t.Parallel()
	db := testkit.ClickHouseDatabase(t)
	m := newMigrator(t, db)
	ctx := t.Context()
	if _, err := m.Up(ctx); err != nil {
		t.Fatalf("Up: %v", err)
	}
	// Lùi đúng một bước: lược đồ của bản cài trước 0005.
	if v, err := m.Down(ctx); err != nil || v != 5 {
		t.Fatalf("Down = %d, %v; muốn gỡ 5", v, err)
	}
	testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (event_id, source_id, time, received_at, expires_at) "+
		"VALUES ('0123456789abcdef', 'web-01', now(), now(), now() + INTERVAL 30 DAY)")

	ins, err := chquery.OpenInserter(chquery.Config{
		Addr: testkit.ClickHouseAddr(), Database: db, Username: "siem_writer", Password: labPassword,
	})
	if err != nil {
		t.Fatalf("OpenInserter: %v", err)
	}
	t.Cleanup(func() { _ = ins.Close() })
	cols := []chquery.Column{
		{Name: "event_id", Values: [][]byte{[]byte("fedcba9876543210")}},
		{Name: "expires_at", Values: []time.Time{time.Now().Add(24 * time.Hour)}},
		{Name: "truncated", Values: []uint8{1}},
	}
	if err := ins.Insert(ctx, "events", "upgrade-1", cols); err == nil || errclass.Of(err) != errclass.Bug {
		t.Errorf("INSERT cột mới vào lược đồ cũ = %v (nhóm %v), muốn lỗi nhóm Bug", err, errclass.Of(err))
	}

	got, err := m.Up(ctx)
	if err != nil {
		t.Fatalf("Up trên bảng có dữ liệu: %v", err)
	}
	if diff := cmp.Diff([]int{5}, got); diff != "" {
		t.Errorf("Up áp (-muốn +nhận):\n%s", diff)
	}
	old := testkit.ClickHouseExec(t, "SELECT truncated, original_size FROM "+db+".events")
	if old != "0\t0\n" {
		t.Errorf("dòng ghi trước migration đọc ra %q, muốn hai số 0", old)
	}
	if err := ins.Insert(ctx, "events", "upgrade-1", cols); err != nil {
		t.Errorf("INSERT sau khi lên lược đồ: %v", err)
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
