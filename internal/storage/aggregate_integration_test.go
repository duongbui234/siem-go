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
		_, ok, err := events.Aggregate(t.Context(), query.AggPlan{Filter: p.Filter, Range: window, Sources: query.AllSources(), Stats: p.Stats, Zone: time.UTC, MaxGroups: 10})
		if ok || err != nil {
			t.Errorf("Aggregate(%q) = ok %v, %v; muốn từ chối êm để Go gom", src, ok, err)
		}
	}
}

// Quá trần nhóm: câu tìm giữ các nhóm có khoá nhỏ nhất, luật giữ các nhóm lớn nhất; số của mỗi nhóm đúng, bảng mang cờ
// "chưa đủ", và hai đường giữ cùng nhóm (INV-10, INV-08). 250.000 sự kiện cũng vượt trần 200.000 dòng kết quả của hồ sơ
// tài khoản đọc.
func TestAggregate_ManyGroups_INV10(t *testing.T) {
	t.Parallel()
	const n = 250_000
	db, events := kho(t, nil)
	at := base.Add(time.Second).Format("2006-01-02 15:04:05")
	// Câu của test, mọi mảnh do test đặt: không có giá trị người dùng nào để tiêm. Người dùng zz0 tới zz4 có ba sự
	// kiện và mang khoá lớn nhất, mọi người khác một.
	insertUsers := func(numbers, userExpr string) {
		testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (event_id, time, received_at, expires_at, user_name, source_id)"+
			" SELECT reinterpretAsFixedString(toUInt128(number + 1)), toDateTime64('"+at+"', 3, 'UTC'), now64(3), now() + INTERVAL 3 DAY, "+userExpr+", 'bastion'"+
			" FROM "+numbers)
	}
	insertUsers("numbers("+strconv.Itoa(n)+")", "toString(number)")
	insertUsers("numbers("+strconv.Itoa(n)+", 15)", "concat('zz', toString(number % 5))")

	for _, tc := range []struct {
		name    string
		largest bool
		first   [][]string
	}{
		{"câu tìm giữ khoá nhỏ nhất", false, [][]string{{"0", "1"}, {"1", "1"}, {"10", "1"}}},
		{"luật giữ nhóm lớn nhất", true, [][]string{{"zz0", "3"}, {"zz1", "3"}, {"zz2", "3"}, {"zz3", "3"}, {"zz4", "3"}, {"0", "1"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			l := query.DefaultLimits()
			l.LargestGroups = tc.largest
			run := func(store query.Store) query.Table {
				got, err := query.Run(t.Context(), store, compile(t, "* | stats count by user.name"), window, query.AllSources(), l)
				if err != nil {
					t.Fatalf("Run: %v", err)
				}
				return got
			}
			got := run(query.Store{Scanner: events, Aggregator: events})
			if got.Path != query.PathClickHouse || !got.Partial || len(got.Rows) != 100_000 {
				t.Fatalf("đường %s, Partial=%v, %d nhóm; muốn clickhouse, true, 100000", got.Path, got.Partial, len(got.Rows))
			}
			if diff := cmp.Diff(tc.first, got.Rows[:len(tc.first)]); diff != "" {
				t.Errorf("các nhóm đầu (-muốn +được):\n%s", diff)
			}
			viaGo := run(query.Store{Scanner: events})
			viaGo.Path = got.Path
			if diff := cmp.Diff(viaGo, got); diff != "" {
				t.Errorf("hai đường khác nhau (-go +clickhouse):\n%s", diff)
			}
		})
	}
}

// Quá trần nhóm thì số của nhóm ĐƯỢC GIỮ vẫn phải đủ. Mỗi người dùng có sự kiện rải trên tám phần dữ liệu, để nhiều
// luồng cùng gom một nhóm: cách chặn nhóm ngay lúc đọc (group_by_overflow_mode = "any") sẽ cho số thiếu ở đây. Câu của
// kho gom hết rồi mới xếp và cắt.
func TestAggregate_GroupCapKeepsWholeGroups_INV10(t *testing.T) {
	t.Parallel()
	const users, parts, perPart = 5_000, 8, 20_000
	db, events := kho(t, nil)
	at := base.Add(time.Second).Format("2006-01-02 15:04:05")
	for part := range parts {
		// Câu của test, mọi mảnh do test đặt: không có giá trị người dùng nào để tiêm.
		testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (event_id, time, received_at, expires_at, user_name, src_port, source_id)"+
			" SELECT reinterpretAsFixedString(toUInt128(number + 1)), toDateTime64('"+at+"', 3, 'UTC'), now64(3), now() + INTERVAL 3 DAY,"+
			" leftPad(toString(number % "+strconv.Itoa(users)+"), 4, '0'), 1 + number % 7, 'bastion'"+
			" FROM numbers("+strconv.Itoa(part*perPart)+", "+strconv.Itoa(perPart)+")")
	}
	each := strconv.Itoa(parts * perPart / users)
	l := query.DefaultLimits()
	l.Groups = 100
	plan := compile(t, "* | stats count, dc(src_endpoint.port) by user.name")
	got, err := query.Run(t.Context(), query.Store{Scanner: events, Aggregator: events}, plan, window, query.AllSources(), l)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got.Path != query.PathClickHouse || !got.Partial || len(got.Rows) != l.Groups {
		t.Fatalf("đường %s, Partial=%v, %d nhóm; muốn clickhouse, true, %d", got.Path, got.Partial, len(got.Rows), l.Groups)
	}
	for _, row := range got.Rows {
		// Khoá nhỏ nhất là 0000 tới 0099; mỗi người đủ số sự kiện và đủ 7 cổng.
		if row[0] > "0099" || row[1] != each || row[2] != "7" {
			t.Errorf("nhóm %v, muốn người 0000..0099 với %s sự kiện và 7 cổng", row, each)
		}
	}
	viaGo, err := query.Run(t.Context(), query.Store{Scanner: events}, plan, window, query.AllSources(), l)
	if err != nil {
		t.Fatalf("Run bằng Go: %v", err)
	}
	viaGo.Path = got.Path
	if diff := cmp.Diff(viaGo, got); diff != "" {
		t.Errorf("hai đường khác nhau (-go +clickhouse):\n%s", diff)
	}
}
