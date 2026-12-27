//go:build integration

package storage_test

import (
	"strconv"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage"
)

// Seam: storage.Events như một query.Aggregator, qua query.Run.

// compile biên dịch một câu mà bài test cần phải đúng cú pháp.
func compile(t *testing.T, src string) *query.Plan {
	t.Helper()
	p, err := query.Compile(src)
	if err != nil {
		t.Fatalf("Compile(%q): %v", src, err)
	}
	return p
}

// stats chạy một câu có stats với kho làm cả hai việc quét và gom, đúng như siemctl và jobs chạy.
func stats(t *testing.T, events *storage.Events, src string) (query.Table, error) {
	t.Helper()
	return query.Run(t.Context(), query.Store{Scanner: events, Aggregator: events}, compile(t, src), window, query.AllSources(), query.DefaultLimits())
}

// Điều kiện không dịch đúng hẳn thì kho từ chối gom: đếm trên một tập thừa là đếm sai (INV-08).
func TestAggregate_RefusesInexactFilter_INV08(t *testing.T) {
	t.Parallel()
	_, events := kho(t, nil)
	for _, src := range []string{
		"user.name=7 | stats count",
		"NOT user.name=7 | stats count by user.name",
		"class_uid=1 user.name>3 | stats count",
		"class_uid=1 OR user.name=7 | stats count",
	} {
		p := compile(t, src)
		_, ok, err := events.Aggregate(t.Context(), query.AggPlan{Filter: p.Filter, Range: window, Sources: query.AllSources(), By: p.Stats.By, MaxGroups: 10})
		if ok || err != nil {
			t.Errorf("Aggregate(%q) = ok %v, %v; muốn từ chối êm để Go gom", src, ok, err)
		}
	}
}

// Quá trần nhóm: giữ các nhóm lớn nhất với số đúng, bảng mang cờ "chưa đủ", và hai đường giữ cùng
// nhóm (INV-10). 250.000 sự kiện cũng vượt trần 200.000 dòng kết quả của hồ sơ tài khoản đọc.
func TestAggregate_ManyGroups_INV10(t *testing.T) {
	t.Parallel()
	const n = 250_000
	db, events := kho(t, nil)
	at := base.Add(time.Second).Format("2006-01-02 15:04:05")
	// Câu của test, mọi mảnh do test đặt: không có giá trị người dùng nào để tiêm. Người dùng 100 tới
	// 104 có ba sự kiện, mọi người khác một.
	insertUsers := func(numbers, userExpr string) {
		testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (event_id, time, received_at, expires_at, user_name, source_id)"+
			" SELECT reinterpretAsFixedString(toUInt128(number + 1)), toDateTime64('"+at+"', 3, 'UTC'), now64(3), now() + INTERVAL 3 DAY, "+userExpr+", 'bastion'"+
			" FROM "+numbers)
	}
	insertUsers("numbers("+strconv.Itoa(n)+")", "toString(number)")
	insertUsers("numbers("+strconv.Itoa(n)+", 10)", "toString(100 + number % 5)")

	got, err := stats(t, events, "* | stats count by user.name")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got.Path != query.PathClickHouse || !got.Partial || len(got.Rows) != 100_000 {
		t.Fatalf("đường %s, Partial=%v, %d nhóm; muốn clickhouse, true, 100000", got.Path, got.Partial, len(got.Rows))
	}
	want := [][]string{{"100", "3"}, {"101", "3"}, {"102", "3"}, {"103", "3"}, {"104", "3"}, {"0", "1"}, {"1", "1"}}
	if diff := cmp.Diff(want, got.Rows[:len(want)]); diff != "" {
		t.Errorf("các nhóm đầu (-muốn +được):\n%s", diff)
	}

	viaGo, err := run(t, events, "* | stats count by user.name")
	if err != nil {
		t.Fatalf("Run đường Go: %v", err)
	}
	viaGo.Path = got.Path
	if diff := cmp.Diff(viaGo, got); diff != "" {
		t.Errorf("hai đường khác nhau (-go +clickhouse):\n%s", diff)
	}
}
