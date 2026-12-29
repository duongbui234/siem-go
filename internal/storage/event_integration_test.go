//go:build integration

package storage_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Đọc một sự kiện cho trang xem sự kiện: đủ mọi cột trang hiện, một lần dù kho có hai bản, và không bao giờ ra
// ngoài tập nguồn được đọc.
func TestEvent_ReadOne_INV11(t *testing.T) {
	t.Parallel()
	one := event{
		n: 1, user: "root", host: "web-1", src: "10.1.1.1", port: 4022, class: 3002, status: 2,
		raw: "Failed password for root", dns: "evil.example", unmapped: `{"sig":"1010"}`,
	}
	_, events := kho(t, []event{one, one, {n: 2, raw: "khác nguồn", source: "vpn"}})
	at := base.Add(time.Second)

	for _, tc := range []struct {
		name    string
		at      time.Time
		id      string
		sources query.Sources
		found   bool
	}{
		{name: "trong phạm vi", at: at, id: id(1), sources: query.OnlySources([]string{"bastion"}), found: true},
		{name: "mọi nguồn", at: at, id: id(1), sources: query.AllSources(), found: true},
		{name: "nguồn ngoài phạm vi", at: at, id: id(1), sources: query.OnlySources([]string{"vpn"})},
		{name: "nguồn bị loại", at: at, id: id(1), sources: query.AllSources("bastion")},
		{name: "không nguồn nào", at: at, id: id(1), sources: query.OnlySources(nil)},
		{name: "sai giờ", at: at.Add(time.Millisecond), id: id(1), sources: query.AllSources()},
		{name: "không có mã đó", at: at, id: id(9), sources: query.AllSources()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, found, err := events.Event(t.Context(), tc.at, tc.id, tc.sources)
			if err != nil {
				t.Fatal(err)
			}
			if found != tc.found {
				t.Fatalf("found = %v", found)
			}
			if !found {
				return
			}
			want := map[query.Field]string{
				query.FieldEventID: id(1), query.FieldSourceID: "bastion", query.FieldUserName: "root",
				query.FieldDeviceHostname: "web-1", query.FieldSrcIP: "10.1.1.1", query.FieldSrcPort: "4022",
				query.FieldClassUID: "3002", query.FieldStatusID: "2", query.FieldRawData: "Failed password for root",
				query.FieldDNSQuery: "evil.example", query.FieldUnmapped: `{"sig":"1010"}`,
			}
			for f, v := range want {
				if got.Row.Values[f] != v {
					t.Errorf("trường %d = %q, muốn %q", f, got.Row.Values[f], v)
				}
			}
			if !got.Row.Time.Equal(at) || !got.ReceivedAt.Equal(at) || got.IngestedAt.IsZero() {
				t.Errorf("giờ: %v, nhận %v, vào kho %v", got.Row.Time, got.ReceivedAt, got.IngestedAt)
			}
			names := make([]string, len(got.Others))
			for i, c := range got.Others {
				names[i] = c.Name
			}
			if diff := cmp.Diff([]string{
				"source_auth", "parser_version", "ocsf_version", "src_endpoint.location.lat", "src_endpoint.location.long", "dst_endpoint.location.lat", "dst_endpoint.location.long", "geo_version",
			}, names); diff != "" {
				t.Errorf("cột chỉ để xem (-muốn +được):\n%s", diff)
			}
		})
	}
}

// Liên kết mang giờ của sự kiện để kho chỉ đọc vài granule. Nếu điều kiện giờ không đi vào khoá chính thì số dòng đọc
// bằng cả bảng, và bài này đỏ.
func TestEvent_ReadsOnlyItsHour(t *testing.T) {
	t.Parallel()
	events, ids, times := manyHours(t)
	const which = 57*perHour + 1234 // một dòng ở giữa bảng
	ctx, read := countRows(t)
	_, found, err := events.Event(ctx, times[which], hexOf(ids[which]), query.AllSources())
	if err != nil || !found {
		t.Fatalf("Event: found=%v err=%v", found, err)
	}
	wantFewRows(t, read.Load())
}

// Câu tìm, câu gom và lượt chạy luật đọc theo một khoảng giờ: kho chỉ được đọc những giờ của khoảng đó, không phải mọi
// dòng của những ngày còn giữ.
func TestRange_ReadsOnlyItsHours(t *testing.T) {
	t.Parallel()
	events, _, _ := manyHours(t)
	// Giờ thứ 57 lùi về trước có 2.000 sự kiện, mỗi giây một, từ phút 0; khoảng 10 tới 25 phút chứa 900.
	from := base.Add(-57 * time.Hour).Add(10 * time.Minute)
	window := query.TimeRange{From: from, To: from.Add(15 * time.Minute)}
	arrivedNow := query.TimeRange{From: time.Now().Add(-time.Hour), To: time.Now().Add(time.Hour)}

	t.Run("quét", func(t *testing.T) {
		t.Parallel()
		ctx, read := countRows(t)
		n := 0
		for _, err := range events.Scan(ctx, query.ScanPlan{Range: window, Sources: query.AllSources(), Fields: []query.Field{query.FieldEventID}}) {
			if err != nil {
				t.Fatal(err)
			}
			n++
		}
		if n != 900 {
			t.Errorf("quét ra %d sự kiện, muốn 900", n)
		}
		wantFewRows(t, read.Load())
	})
	t.Run("gom", func(t *testing.T) {
		t.Parallel()
		ctx, read := countRows(t)
		p := compile(t, "* | stats count")
		groups, ok, err := events.Aggregate(ctx, query.AggPlan{Range: window, Sources: query.AllSources(), Stats: p.Stats, Zone: time.UTC, MaxGroups: 10})
		if err != nil || !ok || len(groups) != 1 || groups[0].Evidence.Events != 900 {
			t.Fatalf("Aggregate: %+v, ok=%v, err=%v", groups, ok, err)
		}
		wantFewRows(t, read.Load())
	})
	t.Run("cửa sổ bị chạm", func(t *testing.T) {
		t.Parallel()
		ctx, read := countRows(t)
		windows, err := events.TouchedWindows(ctx, nil, arrivedNow, base.Add(-time.Hour), time.Hour)
		if err != nil || len(windows) != 2 {
			t.Fatalf("TouchedWindows: %v, %v", windows, err)
		}
		wantFewRows(t, read.Load())
	})
	t.Run("sự kiện quá cũ", func(t *testing.T) {
		t.Parallel()
		ctx, read := countRows(t)
		old, err := events.TooOld(ctx, nil, arrivedNow, base.Add(-97*time.Hour))
		if err != nil || old.Events != 2*perHour {
			t.Fatalf("TooOld: %+v, %v", old, err)
		}
		wantFewRows(t, read.Load())
	})
}

// hourCount và perHour là cỡ của bảng mà hai bài đo số dòng đọc dùng.
const hourCount, perHour = 100, 2000

// manyHours dựng một bảng 200.000 sự kiện trải 100 giờ lùi từ base, mỗi giờ 2.000 sự kiện mỗi giây một, rồi trả cửa đọc,
// mã thô và giờ của từng dòng. Đủ lớn để mỗi giờ chỉ chiếm một phần của một granule 8.192 dòng.
func manyHours(t *testing.T) (*storage.Events, []string, []time.Time) {
	t.Helper()
	db := chtest.Database(t)
	ins, err := chquery.OpenInserter(chtest.Config(db, "siem_writer"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ins.Close() })
	n := hourCount * perHour
	ids, sources, times, expires := make([]string, n), make([]string, n), make([]time.Time, n), make([]time.Time, n)
	for i := range ids {
		b := make([]byte, 16)
		_, _ = rand.Read(b) // crypto/rand.Read không bao giờ trả lỗi
		ids[i], sources[i] = string(b), "bastion"
		times[i] = base.Add(-time.Duration(i/perHour) * time.Hour).Add(time.Duration(i%perHour) * time.Second)
		expires[i] = base.Add(72 * time.Hour)
	}
	err = ins.Insert(t.Context(), "events", "bulk-"+strconv.Itoa(n), []chquery.Column{
		{Name: "event_id", Values: ids},
		{Name: "time", Values: times},
		{Name: "received_at", Values: times},
		{Name: "expires_at", Values: expires},
		{Name: "source_id", Values: sources},
	})
	if err != nil {
		t.Fatal(err)
	}
	return reader(t, chtest.Config(db, "siem_reader")), ids, times
}

// countRows trả context đếm số dòng ClickHouse đọc cho các câu chạy bằng nó.
func countRows(t *testing.T) (context.Context, *atomic.Uint64) {
	t.Helper()
	read := new(atomic.Uint64)
	return chquery.WithProgress(t.Context(), func(rows, _ uint64) { read.Add(rows) }), read
}

// wantFewRows đòi kho đã đọc không quá ba granule: những giờ cần đọc nằm gọn trong hai, và câu "ORDER BY … LIMIT 1"
// còn đọc lại một granule khi lấy các cột còn lại (lazy materialization của ClickHouse). Giờ nào rơi vào mấy granule
// tuỳ giờ trong ngày lúc chạy, nên trần hai từng đỏ theo giờ. Thiếu điều kiện toStartOfHour thì kho đọc hơn 50.000 dòng.
func wantFewRows(t *testing.T, read uint64) {
	t.Helper()
	if read == 0 || read > 3*8192 {
		t.Errorf("kho đọc %d trong %d dòng", read, hourCount*perHour)
	}
}

// hexOf đổi event_id 16 byte thô thành dạng hex mà kho và địa chỉ trang dùng.
func hexOf(raw string) string { return hex.EncodeToString([]byte(raw)) }

// Câu danh sách ở trần dòng mặc định (LIMIT 11.101) không được giữ log gốc của cả khoảng trong bộ nhớ (NFR-21): ở 86
// triệu sự kiện, giữ vậy là "*" hết 800 MB của kiểu một máy. Ở đây 400 MB log gốc và trần 200 MB, cả khi xếp mới nhất
// trước lẫn khi người dùng xếp theo cột khác.
func TestScan_ListFitsInMemory_NFR21(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	at := base.Add(-200 * time.Hour)
	const rows = 2_000_000
	// Câu của test, mọi mảnh do test đặt: không có giá trị người dùng nào để tiêm.
	testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (event_id, time, received_at, expires_at, src_port, raw_data)"+
		" SELECT reinterpretAsFixedString(toUInt128(number + 1)), toDateTime64('"+at.Format("2006-01-02 15:04:05")+"', 3, 'UTC')"+
		" + toIntervalMillisecond(number * 360), now64(3), now() + INTERVAL 3 DAY, cityHash64(number) % 60000, repeat('x', 200)"+
		" FROM numbers("+strconv.Itoa(rows)+")")
	events := reader(t, chtest.Config(db, "siem_reader"))
	all := query.TimeRange{From: at, To: base.Add(time.Hour)}
	for name, order := range map[string][]query.SortKey{
		"mới nhất trước":          nil,
		"sort -src_endpoint.port": {{Field: query.FieldSrcPort, Desc: true}},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := chtest.MemoryCap(t.Context(), 200_000_000)
			n := 0
			plan := query.ScanPlan{Range: all, Sources: query.AllSources(), Fields: []query.Field{query.FieldEventID, query.FieldRawData}, Order: order, Max: 11101}
			for _, err := range events.Scan(ctx, plan) {
				if err != nil {
					t.Fatal(err)
				}
				n++
			}
			if n != 11101 {
				t.Errorf("%d dòng, muốn 11101", n)
			}
		})
	}
}

// Thứ tự của câu danh sách đúng cả ở giờ trước 1970 và sau 2106, nơi toStartOfHour chặn lại: khoá giờ tròn đứng trước
// time chỉ để kho đọc đúng chiều, không được đổi thứ tự.
func TestScan_OrderAtTimeEdges(t *testing.T) {
	t.Parallel()
	db := chtest.Database(t)
	want := []string{
		"2110-05-01 00:00:00.000", "2105-05-01 00:00:00.000", "2026-12-28 10:00:00.000", "2026-12-28 09:59:59.999",
		"1970-01-01 00:30:00.000", "1970-01-01 00:00:00.000", "1969-12-31 23:59:59.000", "1960-05-01 00:00:00.000",
	}
	values := make([]string, len(want))
	for i, at := range want {
		values[i] = "(reinterpretAsFixedString(toUInt128(" + strconv.Itoa(i+1) + ")), toDateTime64('" + at + "', 3, 'UTC'), now64(3), now() + INTERVAL 3 DAY)"
	}
	// Câu của test, mọi mảnh do test đặt: không có giá trị người dùng nào để tiêm.
	testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (event_id, time, received_at, expires_at) VALUES "+strings.Join(values, ", "))
	events := reader(t, chtest.Config(db, "siem_reader"))
	all := query.TimeRange{From: time.Date(1950, 1, 1, 0, 0, 0, 0, time.UTC), To: time.Date(2150, 1, 1, 0, 0, 0, 0, time.UTC)}

	backwards := slices.Clone(want)
	slices.Reverse(backwards)
	for name, tc := range map[string]struct {
		order []query.SortKey
		want  []string
	}{
		"mới nhất trước": {want: want},
		"sort time":      {order: []query.SortKey{{Field: query.FieldTime}}, want: backwards},
		"sort -time":     {order: []query.SortKey{{Field: query.FieldTime, Desc: true}}, want: want},
	} {
		t.Run(name, func(t *testing.T) {
			var got []string
			for row, err := range events.Scan(t.Context(), query.ScanPlan{Range: all, Sources: query.AllSources(), Order: tc.order, Max: 100}) {
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, row.Time.Format("2006-01-02 15:04:05.000"))
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("thứ tự (-muốn +được):\n%s", diff)
			}
		})
	}
}
