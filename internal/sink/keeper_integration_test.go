//go:build integration

package sink_test

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// runbook là tệp mà người vận hành làm theo; bài dưới đây chạy đúng các câu SQL trong đó, nên
// runbook sai là bài đỏ.
const runbook = "../../docs/van-hanh/keeper-mat-du-lieu.md"

// runbookSQL trả các khối ```sql của runbook, mỗi khối là một danh sách câu lệnh, đã đổi database
// siem thành db.
func runbookSQL(t *testing.T, db string) [][]string {
	t.Helper()
	md, err := os.ReadFile(runbook)
	if err != nil {
		t.Fatalf("đọc runbook: %v", err)
	}
	var blocks [][]string
	for _, m := range regexp.MustCompile("(?s)```sql\n(.*?)```").FindAllStringSubmatch(string(md), -1) {
		sql := strings.NewReplacer("siem.", db+".", "'siem'", "'"+db+"'").Replace(m[1])
		var stmts []string
		for s := range strings.SplitSeq(sql, ";\n") {
			if s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), ";")); s != "" {
				stmts = append(stmts, s)
			}
		}
		blocks = append(blocks, stmts)
	}
	return blocks
}

// loseKeeper làm Keeper quên mọi bảng của database db, như mất thư mục coordination, mà không đụng tới bảng của bài
// khác đang chạy trên cùng máy chủ: gỡ bảng, xoá nhánh Keeper của nó, gắn lại. Bảng lên ở trạng thái chỉ đọc. Danh sách
// bảng hỏi thẳng ClickHouse chứ không chép tay: thêm một bảng nhân bản mà quên runbook thì bước 4 của runbook còn thấy
// bảng chỉ đọc và bài đỏ. Trả số bảng đã làm quên. Mọi lỗi là t.Fatalf.
func loseKeeper(t *testing.T, db string) int {
	t.Helper()
	tables := strings.Fields(testkit.ClickHouseExec(t,
		"SELECT name FROM system.tables WHERE database = '"+db+"' AND engine LIKE 'Replicated%' ORDER BY name"))
	for _, table := range tables {
		testkit.ClickHouseExec(t, "DETACH TABLE "+db+"."+table)
		testkit.ClickHouseExec(t, "SYSTEM DROP REPLICA 'r1' FROM ZKPATH '/clickhouse/tables/01/"+db+"/"+table+"'")
		testkit.ClickHouseExec(t, "ATTACH TABLE "+db+"."+table)
	}
	return len(tables)
}

// Keeper mất dữ liệu giữa chừng: sink không ghi được và không nhích offset; làm theo runbook thì
// ghi tiếp, không mất dòng nào.
func TestSink_KeeperLostThenRestored_INV11(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 1)
	r := w.start(w.config())
	w.produce(0, 100, root)
	w.drained(60 * time.Second)

	lost := loseKeeper(t, w.db)
	blocks := runbookSQL(t, w.db)
	if len(blocks) != 4 {
		t.Fatalf("runbook có %d khối sql, muốn 4 (tìm bảng chỉ đọc, dựng lại, đếm chỉ đọc, đếm sự kiện)", len(blocks))
	}
	find, restore, check, total := blocks[0], blocks[1], blocks[2], blocks[3]
	if got := testkit.ClickHouseExec(t, find[0]); lost == 0 || strings.Count(got, "\t1\t") != lost {
		t.Fatalf("bước 2 trả %q, muốn cả %d bảng nhân bản chỉ đọc", got, lost)
	}

	w.produce(0, 100, root)
	w.eventually("readyz 200, clickhouse down", 30*time.Second, func() bool { return dependencyState(r, "clickhouse", "down") })
	if at, _ := w.committed(0); at != 100 {
		t.Errorf("offset commit = %d khi bảng chỉ đọc, muốn đứng ở 100", at)
	}

	for _, stmt := range restore {
		testkit.ClickHouseExec(t, stmt)
	}
	if got := strings.TrimSpace(testkit.ClickHouseExec(t, check[0])); got != "0" {
		t.Fatalf("bước 4: còn %s bảng chỉ đọc", got)
	}
	w.drained(90 * time.Second)
	w.eventually("clickhouse up trở lại", 10*time.Second, func() bool { return dependencyState(r, "clickhouse", "up") })
	if err := r.stop(); err != nil {
		t.Errorf("Run = %v, muốn nil", err)
	}
	w.exactlyOnce(0)
	if got := strings.TrimSpace(testkit.ClickHouseExec(t, total[0])); got != "200\t200" {
		t.Errorf("bước 4 đếm sự kiện = %q, muốn 200 dòng, 200 sự kiện", got)
	}
}

// Bảng sự kiện vắng mặt một lúc giữa chừng, như khi SYSTEM RESTART REPLICA gỡ rồi gắn lại nó:
// INSERT nhận UNKNOWN_TABLE. Sink phải đứng chờ chứ không thoát, và ghi tiếp khi bảng trở lại.
func TestSink_TableBeingRestarted_INV11(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 1)
	r := w.start(w.config())
	w.produce(0, 100, root)
	w.drained(60 * time.Second)

	testkit.ClickHouseExec(t, "DETACH TABLE "+w.db+".events")
	w.produce(0, 100, root)
	w.eventually("readyz 200, clickhouse down", 30*time.Second, func() bool { return dependencyState(r, "clickhouse", "down") })
	select {
	case err := <-r.done:
		t.Fatalf("Run = %v khi bảng vắng mặt, muốn chờ", err)
	case <-time.After(2 * time.Second):
	}
	if at, _ := w.committed(0); at != 100 {
		t.Errorf("offset commit = %d khi chưa ghi được, muốn đứng ở 100", at)
	}

	testkit.ClickHouseExec(t, "ATTACH TABLE "+w.db+".events")
	w.drained(60 * time.Second)
	w.eventually("clickhouse up trở lại", 10*time.Second, func() bool { return dependencyState(r, "clickhouse", "up") })
	if err := r.stop(); err != nil {
		t.Errorf("Run = %v, muốn nil", err)
	}
	w.exactlyOnce(0)
}
