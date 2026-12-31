//go:build integration

package storage_test

import (
	"context"
	"iter"
	"strconv"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// seenFile là băm tệp của sự kiện đầu.
const seenFile = "abababababababababababababababababababababababababababababababab"

// historyRow là một dòng đặt thẳng vào bảng first_seen.
type historyRow struct {
	kind, key   string
	first, last time.Time
}

// putHistory xoá bảng first_seen rồi ghi rows, mỗi dòng một câu để khoá trùng nằm ở hai part chưa gộp, như sau nhiều lượt
// gom.
func putHistory(t *testing.T, db string, rows []historyRow) {
	t.Helper()
	testkit.ClickHouseExec(t, "TRUNCATE TABLE "+db+".first_seen")
	at := func(v time.Time) string { return "'" + v.UTC().Format("2006-01-02 15:04:05.000") + "'" }
	for _, r := range rows {
		testkit.ClickHouseExec(t, "INSERT INTO "+db+".first_seen VALUES ('"+r.kind+"', '"+r.key+"', "+at(r.first)+", "+at(r.last)+")")
	}
}

// fullHistory là một bảng đã gom bù xong, lịch sử mọi loại từ 30 ngày trước base.
func fullHistory() []historyRow {
	day := func(n int) time.Time { return base.Add(-time.Duration(n) * 24 * time.Hour) }
	rows := []historyRow{{"_since", "_init", day(40), day(40)}, {"_since", "_ready", day(40), day(40)}}
	for _, k := range query.SeenKinds() {
		rows = append(rows, historyRow{"_since", k.String(), day(30), day(1)})
	}
	return append(rows,
		historyRow{"domain", "cu.example", day(29), day(29)},
		historyRow{"domain", "cu.example", day(3), day(1)}, // phần sau của cùng khoá: câu phải lấy giờ sớm nhất
		historyRow{"dst_ip", "::ffff:203.0.113.9", day(20), day(1)},
		historyRow{"file_hash", seenFile, day(10), day(1)},
		historyRow{"user_ip", "root\x1f::ffff:10.1.1.1", day(2), day(1)},
	)
}

// seenEvents là ba sự kiện: đủ bốn loại khoá; chỉ một tên miền chưa ai hỏi, viết hoa và có dấu chấm cuối; không khoá nào.
func seenEvents() []seenRow {
	at := func(n int) time.Time { return base.Add(time.Duration(n) * time.Second) }
	return []seenRow{
		{received: at(10), domain: "cu.example", dst: "203.0.113.9", file: seenFile, user: "Root", src: "10.1.1.1"},
		{received: at(20), domain: "Moi.Example."},
		{received: at(30)},
	}
}

// scanCounter đếm số dòng kho đưa lên, để thấy điều kiện đã chạy ở kho hay ở Go.
type scanCounter struct {
	query.Scanner
	rows int
}

// Scan đếm từng dòng của scanner bên trong.
func (c *scanCounter) Scan(ctx context.Context, p query.ScanPlan) iter.Seq2[query.Row, error] {
	inner := c.Scanner.Scan(ctx, p)
	return func(yield func(query.Row, error) bool) {
		for r, err := range inner {
			c.rows++
			if !yield(r, err) {
				return
			}
		}
	}
}

// Bốn loại được tra đúng khoá mà việc gom ghi, known và age tính theo giờ nhận của chính sự kiện, và lịch sử thiếu,
// quãng bảng đầy hay chưa gom bù đều ra "chưa biết" (ADR-0061, LLD 14 mục 3.1 và 4.2). Chạy bằng tài khoản câu tìm, để
// quyền đọc first_seen cũng được thử.
func TestSeenLookup_KeysAndStates(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	insertSeen(t, db, seenEvents()...)
	events := reader(t, chtest.Config(db, "siem_search"))
	const src = "* | lookup first_seen_domain query.hostname as a | lookup first_seen_dst_ip dst_endpoint.ip as b" +
		" | lookup first_seen_file_hash file.hashes.sha256 as c | lookup first_seen_user_ip user.name, src_endpoint.ip as d" +
		" | table query.hostname, a.known, a.age, b.known, b.age, c.known, c.age, d.known, d.age"
	day := func(n int) string { return strconv.Itoa(n*86400 + 10) }
	age := func(n int) time.Time { return base.Add(-time.Duration(n) * 24 * time.Hour) }
	none := []string{"", "", "", "", "", "", ""}
	for _, tc := range []struct {
		name    string
		history []historyRow
		want    [][]string // mới nhất trước
	}{
		{"đủ lịch sử", fullHistory(), [][]string{
			append([]string{"", ""}, none...),
			append([]string{"Moi.Example.", "yes", "0"}, "", "", "", "", "", ""),
			{"cu.example", "yes", day(29), "yes", day(20), "yes", day(10), "yes", day(2)},
		}},
		{
			"lịch sử tên miền mới 13 ngày", append(without(fullHistory(), "_since", "domain"), historyRow{"_since", "domain", age(13), age(1)}),
			[][]string{
				append([]string{"", ""}, none...),
				append([]string{"Moi.Example.", "no", ""}, "", "", "", "", "", ""),
				{"cu.example", "no", "", "yes", day(20), "yes", day(10), "yes", day(2)},
			},
		},
		{"chưa gom bù xong", without(fullHistory(), "_since", "_ready"), [][]string{
			append([]string{"", ""}, none...),
			append([]string{"Moi.Example.", "no", ""}, "", "", "", "", "", ""),
			{"cu.example", "no", "", "no", "", "no", "", "no", ""},
		}},
		{"bảng tên miền đầy tuần trước", append(fullHistory(), historyRow{"_gap", "domain", age(9), age(7)}), [][]string{
			append([]string{"", ""}, none...),
			append([]string{"Moi.Example.", "no", ""}, "", "", "", "", "", ""),
			{"cu.example", "no", "", "yes", day(20), "yes", day(10), "yes", day(2)},
		}},
		{"quãng đầy đã qua hơn 14 ngày", append(fullHistory(), historyRow{"_gap", "domain", age(25), age(20)}), [][]string{
			append([]string{"", ""}, none...),
			append([]string{"Moi.Example.", "yes", "0"}, "", "", "", "", "", ""),
			{"cu.example", "yes", day(29), "yes", day(20), "yes", day(10), "yes", day(2)},
		}},
	} {
		putHistory(t, db, tc.history)
		got, err := query.Run(t.Context(), query.Store{Scanner: events}, compile(t, src), window, query.AllSources(), query.DefaultLimits())
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if diff := cmp.Diff(tc.want, got.Rows); diff != "" {
			t.Errorf("%s (-muốn +nhận):\n%s", tc.name, diff)
		}
	}
}

// TestSeenLookup_IngestedBefore: kế hoạch chặn theo giờ vào kho (luật đọc first_seen_*) chỉ đọc sự kiện vào kho trước mốc,
// ở cả câu danh sách lẫn câu gom đẩy xuống kho, có phần nối first_seen. Không chặn thì đọc đủ (LLD 14 mục 3.2).
func TestSeenLookup_IngestedBefore(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	mark := time.Now().UTC().Truncate(time.Second)
	rows := seenEvents() // mới nhất là dòng không khoá, ở cuối
	for i := range rows {
		rows[i].ingested = mark.Add(-time.Hour)
	}
	rows[1].ingested = mark // đúng mốc: không còn là "trước"
	insertSeen(t, db, rows...)
	putHistory(t, db, fullHistory())
	events := reader(t, chtest.Config(db, "siem_search"))
	store := query.Store{Scanner: events, Aggregator: events}
	const lookup = "* | lookup first_seen_domain query.hostname as a"
	for _, tc := range []struct {
		src     string
		all     [][]string // không chặn
		bounded [][]string // chỉ sự kiện vào kho trước mark
		path    string     // nơi phép tính chạy: câu gom phải đẩy xuống kho
	}{
		{
			src: lookup + " | table query.hostname", path: query.PathGo,
			all: [][]string{{""}, {"Moi.Example."}, {"cu.example"}}, bounded: [][]string{{""}, {"cu.example"}},
		},
		{
			src: lookup + " | stats count() by a.known", path: query.PathClickHouse,
			all: [][]string{{"yes", "2"}, {"", "1"}}, bounded: [][]string{{"", "1"}, {"yes", "1"}},
		},
	} {
		plan := compile(t, tc.src)
		for _, run := range []struct {
			name string
			plan *query.Plan
			want [][]string
		}{{"không chặn", plan, tc.all}, {"chặn", plan.IngestedBefore(mark), tc.bounded}} {
			got, err := query.Run(t.Context(), store, run.plan, window, query.AllSources(), query.DefaultLimits())
			if err != nil {
				t.Fatalf("%s, %s: %v", tc.src, run.name, err)
			}
			if diff := cmp.Diff(run.want, got.Rows); diff != "" {
				t.Errorf("%s, %s (-muốn +nhận):\n%s", tc.src, run.name, diff)
			}
			if got.Path != tc.path {
				t.Errorf("%s, %s: chạy ở %q, muốn %q", tc.src, run.name, got.Path, tc.path)
			}
		}
	}
}

// without trả rows bớt dòng (kind, key).
func without(rows []historyRow, kind, key string) []historyRow {
	var out []historyRow
	for _, r := range rows {
		if r.kind != kind || r.key != key {
			out = append(out, r)
		}
	}
	return out
}

// Kho gom hộ và lọc hộ hai cột seen cho đúng cùng bảng với đường Go (INV-08). Điều kiện ngưỡng tuổi phải chạy ở kho: câu
// gom ra đường ClickHouse, và câu danh sách chỉ kéo về sự kiện khớp.
func TestSeenLookup_TwoPaths_INV08(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	insertSeen(t, db, seenEvents()...)
	// Một sự kiện gửi hai lần (at-least-once) chỉ được tính một lần ở cả hai đường.
	testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (event_id, source_id, time, received_at, expires_at, dns_query)"+
		" SELECT event_id, source_id, time, received_at, expires_at, dns_query FROM "+db+".events WHERE dns_query = 'Moi.Example.'")
	putHistory(t, db, fullHistory())
	events := reader(t, chtest.Config(db, "siem_reader"))
	const a = "* | lookup first_seen_domain query.hostname as a"
	for _, tc := range []struct {
		src   string
		store bool // câu phải chạy ở ClickHouse
	}{
		{a + " | where a.age < 86400 | stats count() by query.hostname", true},
		{a + " | where a.age >= 0 | stats count() by a.known, a.age", true},
		{a + " | where not a.age < 86400 | stats count()", true},
		{a + " | where a.age != 0 | stats count() by query.hostname", true},
		{a + " | where a.age = 0 OR a.known = no | stats count() by query.hostname", true},
		{a + " | where a.age IN (0, 7) | stats dc(query.hostname)", true},
		{a + " | where a.age=* | stats count() by a.known", true},
		// count(eval(…)) trên cột câu tạo ra chạy ở Go, như với cột của bảng tra.
		{a + " | stats count(eval(a.age < 86400)) as moi, count() by a.known", false},
		{a + " | top 3 a.known", true},
		{a + " | stats max(a.age), values(a.known)", false},
		{a + " | chart count over a.known by query.hostname", true},
		{a + " | chart count over query.hostname by a.known", false},
		{"* | lookup first_seen_user_ip user.name, src_endpoint.ip as d | where d.known = yes | stats count() by user.name, d.age", true},
	} {
		plan := compile(t, tc.src)
		want, err := query.Run(t.Context(), query.Store{Scanner: events}, plan, window, query.AllSources(), query.DefaultLimits())
		if err != nil {
			t.Fatalf("%s bằng Go: %v", tc.src, err)
		}
		got, err := query.Run(t.Context(), query.Store{Scanner: events, Aggregator: events}, plan, window, query.AllSources(), query.DefaultLimits())
		if err != nil {
			t.Fatalf("%s ở kho: %v", tc.src, err)
		}
		if tc.store != (got.Path == query.PathClickHouse) {
			t.Errorf("%s chạy ở %s", tc.src, got.Path)
		}
		if diff := cmp.Diff(want.Rows, got.Rows); diff != "" {
			t.Errorf("%s (-Go +kho):\n%s", tc.src, diff)
		}
		if len(want.Rows) == 0 {
			t.Errorf("%s ra bảng rỗng: bài không so được gì", tc.src)
		}
		if !tc.store {
			continue
		}
		// Đường đếm nhanh của câu tìm (hợp của phần bỏ trùng và phần đếm thẳng) nối first_seen ở ngoài cả hai phần.
		fast := events.ForSearch(marks{scanned: time.Now()})
		quick, err := query.Run(t.Context(), query.Store{Scanner: events, Aggregator: fast}, plan, window, query.AllSources(), query.DefaultLimits())
		if err != nil || quick.Path != query.PathClickHouse {
			t.Fatalf("%s ở đường đếm nhanh: %v, đường %s", tc.src, err, quick.Path)
		}
		if diff := cmp.Diff(got.Rows, quick.Rows); diff != "" {
			t.Errorf("%s (-kho +đếm nhanh):\n%s", tc.src, diff)
		}
	}

	list := a + " | where a.age < 86400 | table query.hostname, a.age"
	counter := &scanCounter{Scanner: events}
	got, err := query.Run(t.Context(), query.Store{Scanner: counter}, compile(t, list), window, query.AllSources(), query.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([][]string{{"Moi.Example.", "0"}}, got.Rows); diff != "" {
		t.Errorf("%s (-muốn +nhận):\n%s", list, diff)
	}
	// Hai bản của cùng một sự kiện; hai sự kiện còn lại bị điều kiện tuổi loại ngay ở kho.
	if counter.rows != 2 {
		t.Errorf("kho đưa lên %d dòng, muốn 2", counter.rows)
	}
}
