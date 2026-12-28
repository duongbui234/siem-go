//go:build integration

package storage_test

import (
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Ai được thấy tín hiệu nào (ca nano số 16, LLD 09 mục 3.4). Tín hiệu nằm ở nguồn "findings" nhưng kể lại chuyện của
// những nguồn đã làm nên nó, nên quyền xét theo origin_source_ids: người bị giới hạn phải được xem MỌI nguồn gốc, và
// tín hiệu không ghi nguồn gốc nào thì ẩn. Ba đường đọc phải nói giống nhau: câu danh sách (SQL rồi Go lọc lại), câu
// gom của màn hình tìm (chỉ có SQL chặn), và trang một sự kiện.
func TestSignal_ScopeByOrigin_Nano16(t *testing.T) {
	t.Parallel()
	_, events := kho(t, []event{
		{n: 1, source: "web", class: 3002},
		{n: 2, source: "bastion", class: 3002},
		{n: 3, source: query.FindingsSource, class: 2004, origin: []string{"web"}},
		{n: 4, source: query.FindingsSource, class: 2004, origin: []string{"bastion"}},
		{n: 5, source: query.FindingsSource, class: 2004, origin: []string{"web", "bastion"}},
		{n: 6, source: query.FindingsSource, class: 2004},
	})
	tests := []struct {
		name    string
		sources query.Sources
		want    []byte // số thứ tự các sự kiện được thấy, tăng dần
	}{
		{"mọi nguồn", query.AllSources(), []byte{1, 2, 3, 4, 5, 6}},
		{"chỉ web", query.OnlySources([]string{"web"}), []byte{1, 3}},
		{"web và bastion", query.OnlySources([]string{"web", "bastion"}), []byte{1, 2, 3, 4, 5}},
		{"ghi findings vào quyền không mở được gì", query.OnlySources([]string{query.FindingsSource}), nil},
		{"web và bastion, bỏ tín hiệu", query.OnlySources([]string{"web", "bastion"}).Without(query.FindingsSource), []byte{1, 2}},
		{"mọi nguồn trừ bastion", query.AllSources("bastion"), []byte{1, 3}},
		{"trừ findings", query.AllSources(query.FindingsSource), []byte{1, 2}},
		{"không nguồn nào", query.OnlySources(nil), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			want := make([]string, len(tt.want))
			for i, n := range tt.want {
				want[i] = id(n)
			}

			list, err := query.Run(t.Context(), query.Store{Scanner: events}, compile(t, "*"), window, tt.sources, query.DefaultLimits())
			if err != nil {
				t.Fatalf("câu danh sách: %v", err)
			}
			column := slices.Index(list.Columns, "event_id")
			var got []string
			for _, row := range list.Rows {
				got = append(got, row[column])
			}
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Errorf("câu danh sách thấy %v, muốn %v", got, want)
			}

			// Đường của màn hình tìm không thu bằng chứng, nên Go không kiểm lại được: SQL là chốt duy nhất.
			search := events.ForSearch(nil)
			total, err := query.Run(t.Context(), query.Store{Scanner: search, Aggregator: search},
				compile(t, "* | stats count"), window, tt.sources, query.DefaultLimits())
			if err != nil {
				t.Fatalf("câu gom: %v", err)
			}
			if total.Path != query.PathClickHouse || len(total.Rows) != 1 || total.Rows[0][0] != strconv.Itoa(len(want)) {
				t.Errorf("câu gom đi đường %s và đếm %v, muốn kho đếm %d", total.Path, total.Rows, len(want))
			}

			for n := byte(1); n <= 6; n++ {
				_, found, err := events.Event(t.Context(), base.Add(time.Duration(n)*time.Second), id(n), tt.sources)
				if err != nil {
					t.Fatalf("trang sự kiện %d: %v", n, err)
				}
				if found != slices.Contains(tt.want, n) {
					t.Errorf("trang sự kiện %d: found = %v", n, found)
				}
			}
		})
	}
}

// Tín hiệu được ghi lại nhiều lần với cùng mã, nên nó luôn đi đường bỏ trùng: nếu đường đếm thẳng nhận nó thì mỗi lần
// ghi lại là một lần đếm thừa, còn nếu câu tìm bản trùng tính nó thì mỗi lần ghi lại làm cả giờ đó mất đường nhanh
// (LLD 09 mục 3.4).
func TestSignal_FastCountAndDuplicates_INV11(t *testing.T) {
	t.Parallel()
	const at = -3 * time.Hour
	row := func(event int, offset time.Duration, signal bool) countedEvent {
		return countedEvent{event: event, at: offset, ingest: offset + time.Second, signal: signal, user: "alice", port: 1}
	}
	db := chtest.Database(t)
	insertCounted(t, db, []countedEvent{
		row(1, at, false), row(2, at, false), row(3, at, false),
		// Một tín hiệu và lần ghi lại của nó: cùng mã, giờ lùi 1 ms.
		row(200, at, true), row(200, at+time.Millisecond, true),
	})
	events := reader(t, chtest.Config(db, "siem_reader"))

	hours, _, err := events.DuplicateHours(t.Context(), time.Unix(0, 0))
	if err != nil {
		t.Fatalf("DuplicateHours: %v", err)
	}
	if len(hours) != 0 {
		t.Errorf("giờ có bản trùng = %v, muốn không giờ nào: tín hiệu không tính", hours)
	}
	fast := events.ForSearch(marks{scanned: time.Now()})
	got, err := query.Run(t.Context(), query.Store{Scanner: events, Aggregator: fast}, compile(t, "* | stats count by source_id"),
		query.TimeRange{From: base.Add(-4 * time.Hour), To: base}, query.AllSources(), query.DefaultLimits())
	if err != nil {
		t.Fatalf("đếm: %v", err)
	}
	counts := map[string]string{}
	for _, r := range got.Rows {
		counts[r[0]] = r[1]
	}
	if counts[query.FindingsSource] != "1" || counts["web-01"] != "2" || counts["web-00"] != "1" {
		t.Errorf("số đếm theo nguồn = %v, muốn findings 1, web-01 2, web-00 1", counts)
	}
}

// Cửa sổ đang mở được tính nhiều lần, và khi số đếm gấp đôi thì tín hiệu được ghi lại với cùng mã, giờ lùi muộn hơn
// 1 ms mỗi phiên bản (LLD 09 mục 3.4). Cả ba bản đều nằm trong kho, nên câu danh sách (Go giữ bản đến trước) và câu gom
// (kho lấy bản có giờ lớn nhất) phải cùng chọn bản ghi sau cùng; một trong hai chọn khác thì hai màn hình nói hai số.
// Các bản được chèn xáo trộn thứ tự, để test không đúng nhờ may rủi của thứ tự ghi.
func TestSignal_RewriteTakesNewest(t *testing.T) {
	t.Parallel()
	const at = -2 * time.Hour
	version := func(revision int) countedEvent {
		offset := at + time.Duration(revision-1)*time.Millisecond
		return countedEvent{event: 7, at: offset, ingest: offset + time.Second, signal: true, user: "v" + strconv.Itoa(revision), port: revision}
	}
	db := chtest.Database(t)
	insertCounted(t, db, []countedEvent{version(2), version(3), version(1)})
	events := reader(t, chtest.Config(db, "siem_reader"))
	tr := query.TimeRange{From: base.Add(-3 * time.Hour), To: base}
	fast := events.ForSearch(marks{scanned: time.Now()})

	tests := []struct {
		name  string
		text  string
		store query.Store
		want  [][]string
	}{
		{
			"câu danh sách", "source_id=findings | table user.name, src_endpoint.port",
			query.Store{Scanner: events},
			[][]string{{"v3", "3"}},
		},
		{
			"câu gom ở kho", "source_id=findings | stats count, sum(src_endpoint.port) by user.name",
			query.Store{Scanner: events, Aggregator: events},
			[][]string{{"v3", "1", "3"}},
		},
		{
			"câu gom của màn hình tìm", "source_id=findings | stats count, sum(src_endpoint.port) by user.name",
			query.Store{Scanner: events, Aggregator: fast},
			[][]string{{"v3", "1", "3"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := query.Run(t.Context(), tt.store, compile(t, tt.text), tr, query.AllSources(), query.DefaultLimits())
			if err != nil {
				t.Fatalf("%q: %v", tt.text, err)
			}
			if !slices.EqualFunc(got.Rows, tt.want, slices.Equal) {
				t.Errorf("%q = %v, muốn %v", tt.text, got.Rows, tt.want)
			}
		})
	}
}
