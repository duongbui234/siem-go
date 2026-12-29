package testkit

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/twmb/franz-go/pkg/kadm"
)

// Dọn rác của những lượt test bị giết giữa chừng. Cleanup chỉ chạy khi tiến trình test còn sống, nên Ctrl-C, go test
// quá hạn hay bị kill đều để lại database và topic trên lab. Đã đo trước khi có tệp này, sau bốn ngày chạy test dày:
// 197 database PostgreSQL chưa từng được xoá (cùng 596 cái bị cắt giữa lệnh xoá), hàng chục database ClickHouse và
// hơn nghìn partition Kafka. Lượt sau dọn hộ, mỗi tiến trình một lần, trước database PostgreSQL đầu tiên của nó.

// sweepLock là khoá advisory của việc dọn: chục tiến trình test cùng khởi động thì một tiến trình dọn, phần còn lại
// đi tiếp.
const sweepLock = 0x51E3_0002

// firstStamped là mốc mà trước đó chưa tên nào mang giờ tạo. Tên cũ hơn (toàn ngẫu nhiên, hay gõ tay) đọc ra một giờ
// bất kỳ; đòi giờ nằm sau mốc này thì gần như không tên nào như thế bị nhận nhầm là rác.
var firstStamped = time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)

var sweepOnce sync.Once

// stampedName khớp tên do Name sinh, có thể có đuôi "-..." như topic của một bản cài e2e (e2e_<16 hex>-ingest.raw).
// Database siem của lab, topic ingest.raw hay demo.ingest.raw không khớp.
var stampedName = regexp.MustCompile(`^[a-z0-9]+_([0-9a-f]{16})(-.*)?$`)

// nameAt dựng tên của Name từ giờ tạo at và số ngẫu nhiên r: 28 bit cao là số phút, 36 bit thấp lấy của r.
func nameAt(prefix string, at time.Time, r uint64) string {
	const low = 36
	minutes := uint64(at.Unix() / 60) //nolint:gosec // G115: giờ hiện tại là số dương
	return fmt.Sprintf("%s_%016x", prefix, minutes<<low|r&(1<<low-1))
}

// stale báo name là tên do Name sinh mà đã cũ hơn staleAfter tính tới now, tức của một lượt không còn chạy.
func stale(name string, now time.Time) bool {
	m := stampedName.FindStringSubmatch(name)
	if m == nil {
		return false
	}
	v, err := strconv.ParseUint(m[1], 16, 64)
	if err != nil {
		return false
	}
	at := time.Unix(int64(v>>36)*60, 0) //nolint:gosec // G115: 28 bit luôn vừa int64
	return !at.Before(firstStamped) && at.Before(now.Add(-staleAfter))
}

// staleOf giữ lại những tên trong names là rác.
func staleOf(names []string, now time.Time) []string {
	var out []string
	for _, n := range names {
		if stale(n, now) {
			out = append(out, n)
		}
	}
	return out
}

// sweepStale xoá database PostgreSQL, database ClickHouse và topic Kafka của những lượt test đã bỏ đi. Hỏng ở đâu chỉ
// ghi log rồi làm phần kế: dọn hộ lượt trước không phải việc của bài đang chạy, và phần còn lại để lượt sau.
func sweepStale(t testing.TB) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), dropTimeout)
	defer cancel()
	conn, err := pgx.Connect(ctx, PostgresDSN().Reveal())
	if err != nil {
		t.Logf("testkit.sweepStale: kết nối: %v", err)
		return
	}
	defer func() { _ = conn.Close(ctx) }() // đóng kết nối cũng là nhả sweepLock
	var mine bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", int64(sweepLock)).Scan(&mine); err != nil || !mine {
		return
	}
	now := time.Now()
	sweepPostgres(ctx, t, conn, now)
	sweepClickHouse(t, now)
	sweepKafka(ctx, t, now)
}

// sweepPostgres xoá các database rác. Không dùng WITH (FORCE): database còn ai đang nối thì để yên.
func sweepPostgres(ctx context.Context, t testing.TB, conn *pgx.Conn, now time.Time) {
	t.Helper()
	rows, err := conn.Query(ctx, "SELECT datname FROM pg_database")
	if err != nil {
		t.Logf("testkit.sweepPostgres: liệt kê: %v", err)
		return
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Logf("testkit.sweepPostgres: liệt kê: %v", err)
		return
	}
	for _, name := range staleOf(names, now) {
		if _, err := conn.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{name}.Sanitize()); err != nil {
			t.Logf("testkit.sweepPostgres: xoá %s: %v", name, err)
		}
	}
}

// sweepClickHouse xoá các database rác, gỡ quyền trước như lúc dọn sau bài.
func sweepClickHouse(t testing.TB, now time.Time) {
	t.Helper()
	out, err := clickHouseHTTP("SHOW DATABASES")
	if err != nil {
		t.Logf("testkit.sweepClickHouse: liệt kê: %v", err)
		return
	}
	for _, name := range staleOf(strings.Fields(out), now) {
		if err := dropClickHouseDatabase(t, name); err != nil {
			t.Logf("testkit.sweepClickHouse: xoá %s: %v", name, err)
		}
	}
}

// sweepKafka xoá các topic rác trong một lệnh.
func sweepKafka(ctx context.Context, t testing.TB, now time.Time) {
	t.Helper()
	adm := kadm.NewClient(client(t))
	topics, err := adm.ListTopics(ctx)
	if err != nil {
		t.Logf("testkit.sweepKafka: liệt kê: %v", err)
		return
	}
	old := staleOf(topics.Names(), now)
	if len(old) == 0 {
		return
	}
	resp, err := adm.DeleteTopics(ctx, old...)
	if err == nil {
		err = resp.Error()
	}
	if err != nil {
		t.Logf("testkit.sweepKafka: xoá %d topic: %v", len(old), err)
	}
}
