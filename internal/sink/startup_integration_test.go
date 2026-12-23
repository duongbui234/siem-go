//go:build integration

package sink_test

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/sink"
)

// refused chạy sink với cfg, chờ nó tự thoát, và đòi lỗi nêu đủ want; sink chưa được commit hay
// ghi gì.
func (w *world) refused(cfg sink.Config, want ...string) {
	w.t.Helper()
	r := w.start(cfg)
	err := r.exited()
	_ = r.stop()
	if err == nil {
		w.t.Fatal("Run = nil, muốn từ chối kho")
	}
	for _, s := range want {
		if !strings.Contains(err.Error(), s) {
			w.t.Errorf("lỗi %q không nêu %q", err, s)
		}
	}
	if at, _ := w.committed(0); at > 0 {
		w.t.Errorf("đã commit tới %d dù kho bị từ chối", at)
	}
}

// Nhầm kho: kho của bản cài khác, database trống (gắn ổ mới vào chỗ cũ), database không tồn tại,
// hay bảng mã bị làm trống. Sink thoát trước khi ghi gì, lỗi nói thứ đang có và thứ cần.
func TestStartup_WrongClickHouseVolume(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 1)
	w.produce(0, 3, root)

	other := uuid.MustParse("0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516")
	cfg := w.config()
	cfg.Gate = install.NewGate(other, nil, nil)
	w.refused(cfg, "belongs to install", testkit.InstallID.String(), other.String())

	empty := testkit.ClickHouseDatabase(t)
	testkit.ClickHouseExec(t, "CREATE DATABASE "+empty)
	cfg = w.config()
	cfg.ClickHouse.Database = empty
	w.refused(cfg, empty, "no table events", "wrong volume or database")

	cfg = w.config()
	cfg.ClickHouse.Database = testkit.ClickHouseDatabase(t) // chưa tạo
	w.refused(cfg, cfg.ClickHouse.Database, "no table events")

	testkit.ClickHouseExec(t, "TRUNCATE TABLE "+w.db+".install")
	w.refused(w.config(), w.db, "no install id", testkit.InstallID.String())

	if rows, _ := w.stored(); rows != 0 {
		t.Errorf("kho có %d dòng, muốn 0", rows)
	}
}

// Bảng thiếu một trong ba cấu hình fsync thì sink không ghi; đặt lại đủ thì chạy và ghi đủ.
func TestStartup_TableWithoutFsync_INV01(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 1)
	w.produce(0, 3, root)
	for _, setting := range []string{"fsync_after_insert", "fsync_part_directory", "min_rows_to_fsync_after_merge"} {
		testkit.ClickHouseExec(t, "ALTER TABLE "+w.db+".events MODIFY SETTING "+setting+" = 0")
		w.refused(w.config(), w.db+".events lacks "+setting+" = 1,", "it has: ReplicatedMergeTree")
		testkit.ClickHouseExec(t, "ALTER TABLE "+w.db+".events MODIFY SETTING "+setting+" = 1")
	}
	testkit.ClickHouseExec(t, "ALTER TABLE "+w.db+".events RESET SETTING fsync_after_insert")
	w.refused(w.config(), "lacks fsync_after_insert = 1")
	testkit.ClickHouseExec(t, "ALTER TABLE "+w.db+".events MODIFY SETTING fsync_after_insert = 1")

	r := w.start(w.config())
	w.drained(30 * time.Second)
	if err := r.stop(); err != nil {
		t.Errorf("Run = %v, muốn nil", err)
	}
	w.exactlyOnce(0)
}

// Kho chưa trả lời lúc khởi động (đang khởi động lại, mạng chưa thông) thì sink chờ, không thoát và
// không đọc bản ghi nào; kho trả lời thì ghi đủ.
func TestStartup_StoreDownWaits(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 1)
	w.produce(0, 3, root)
	p := testkit.NewProxy(t, testkit.ClickHouseAddr()[0])
	p.Cut()
	cfg := w.config()
	cfg.ClickHouse.Addr = []string{p.Addr()}
	r := w.start(cfg)
	w.eventually("readyz 200, clickhouse down", 20*time.Second, func() bool { return dependencyState(r, "clickhouse", "down") })
	select {
	case err := <-r.done:
		t.Fatalf("Run đã thoát khi kho chưa trả lời: %v", err)
	case <-time.After(3 * time.Second):
	}
	if at, _ := w.committed(0); at > 0 {
		t.Errorf("đã commit tới %d khi kho chưa trả lời", at)
	}

	p.Restore()
	w.drained(60 * time.Second)
	w.eventually("clickhouse up trở lại", 10*time.Second, func() bool { return dependencyState(r, "clickhouse", "up") })
	if err := r.stop(); err != nil {
		t.Errorf("Run = %v, muốn nil", err)
	}
	w.exactlyOnce(0)
}
