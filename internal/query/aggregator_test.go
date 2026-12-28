package query_test

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/query"
)

// Bản trùng có thể mang giá trị khác (parser đổi giữa hai lần nạp, ADR-0033). Lệnh gom tính mỗi sự kiện một lần, theo
// bản mới nhất, đúng bản mà danh sách hiện; giờ đầu, giờ cuối vẫn tính trên mọi bản.
func TestRun_StatsNewestCopy_INV08(t *testing.T) {
	t.Parallel()
	rows := []query.Row{
		ev(1, 10, values{query.FieldUserName: "cũ"}),
		ev(1, 50, values{query.FieldUserName: "mới"}),
	}
	got := table(t, "* | stats count by user.name", rows)
	if diff := cmp.Diff([][]string{{"mới", "1"}}, got.Rows); diff != "" {
		t.Errorf("Rows (-muốn +được):\n%s", diff)
	}
	want := query.Evidence{Events: 1, Sources: []string{"bastion"}, First: t0.Add(10 * time.Second), Last: t0.Add(50 * time.Second)}
	if diff := cmp.Diff([]query.Evidence{want}, got.Evidence); diff != "" {
		t.Errorf("Evidence (-muốn +được):\n%s", diff)
	}
}

// Kho gom hộ timechart có đường: đường nhiều sự kiện nhất thành cột, nhóm kho đã gộp thành cột "khác", ô thời gian
// trống vẫn hiện.
func TestRun_AggregatorPivot_INV08(t *testing.T) {
	t.Parallel()
	groups := []query.StoreGroup{
		{Bucket: t0, Series: "bastion", By: []string{}, Evidence: query.Evidence{Events: 3}, Values: [][]string{{"2"}}},
		{Bucket: t0, Other: true, By: []string{}, Evidence: query.Evidence{Events: 1}, Values: [][]string{{"1"}}},
	}
	agg := &fakeAgg{groups: groups, ok: true}
	got, err := run(t, "* | timechart span=30m dc(user.name) by source_id limit=1", query.Store{Scanner: &memStore{}, Aggregator: agg})
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{"time", "bastion", "khác"}, got.Columns); diff != "" {
		t.Errorf("Columns (-muốn +được):\n%s", diff)
	}
	want := [][]string{{"2026-12-25T09:00:00.000Z", "2", "1"}, {"2026-12-25T09:30:00.000Z", "", ""}}
	if diff := cmp.Diff(want, got.Rows); diff != "" {
		t.Errorf("Rows (-muốn +được):\n%s", diff)
	}
	if agg.got.Span != 30*time.Minute {
		t.Errorf("AggPlan.Span = %v, muốn 30m", agg.got.Span)
	}
}

// Kho chỉ được giao gom khi trước lệnh gom không còn lệnh nào đổi dòng, ngoài bin mà kho nhận trong kế hoạch.
func TestRun_AggregatorStages(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		src   string
		calls int
		bins  int
	}{
		{"* | stats count", 1, 0},
		{"* | bin span=5m time | stats count by time", 1, 1},
		{"* | bin span=100 original_size | table user.name, original_size | rename user.name as u | stats count by u", 1, 1},
		{"* | eval a=1 | stats count by a", 0, 0},
		{"* | where len(user.name)>1 | stats count", 1, 0}, // where là một phần của bộ lọc; kho tự từ chối điều kiện nó không lọc đúng
		{"* | head 5 | stats count", 0, 0},
		{"* | dedup user.name | stats count", 0, 0},
	} {
		agg := &fakeAgg{}
		if _, err := run(t, tc.src, query.Store{Scanner: &memStore{}, Aggregator: agg}); err != nil {
			t.Fatalf("%q: %v", tc.src, err)
		}
		if agg.calls != tc.calls || len(agg.got.Bins) != tc.bins {
			t.Errorf("%q: gọi kho %d lần với %d bin, muốn %d và %d", tc.src, agg.calls, len(agg.got.Bins), tc.calls, tc.bins)
		}
	}
}

// Nhóm kho trả sai hình (thiếu khoá hay thiếu ô giá trị) là lỗi, không phải một bảng thiếu cột.
func TestRun_AggregatorMalformed(t *testing.T) {
	t.Parallel()
	for name, g := range map[string]query.StoreGroup{
		"thiếu khoá": {Values: [][]string{nil}},
		"thiếu ô":    {By: []string{"root"}},
	} {
		store := query.Store{Scanner: &memStore{}, Aggregator: &fakeAgg{groups: []query.StoreGroup{g}, ok: true}}
		if _, err := run(t, "* | stats count by user.name", store); err == nil {
			t.Errorf("%s: Run không lỗi", name)
		}
	}
}
