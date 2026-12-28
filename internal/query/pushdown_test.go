package query_test

import (
	"context"
	"iter"
	"slices"
	"strconv"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/query"
)

// sortingStore là kho xếp được theo khoá: nó đưa rows đúng thứ tự test đã xếp sẵn và tôn trọng Max.
type sortingStore struct{ memStore }

// CanSort cài query.Sorter: nhận mọi khoá trừ raw_data, để có ca kho từ chối.
func (s *sortingStore) CanSort(keys []query.SortKey) bool {
	return !slices.ContainsFunc(keys, func(k query.SortKey) bool { return k.Field == query.FieldRawData })
}

// Scan cài query.Scanner. Plan có Order thì giữ nguyên thứ tự của rows thay vì xếp mới trước.
func (s *sortingStore) Scan(ctx context.Context, p query.ScanPlan) iter.Seq2[query.Row, error] {
	s.keepOrder = p.Order != nil
	return s.memStore.Scan(ctx, p)
}

// numbered là n sự kiện, sự kiện i ở giây i và mang cổng i.
func numbered(n int) []query.Row {
	rows := make([]query.Row, n)
	for i := range rows {
		rows[i] = ev(i+1, i+1, values{query.FieldSrcPort: strconv.Itoa(i + 1)})
	}
	return rows
}

// column lấy cột name của mọi dòng.
func column(t *testing.T, got query.Table, name string) []string {
	t.Helper()
	at := slices.Index(got.Columns, name)
	if at < 0 {
		t.Fatalf("không có cột %s trong %v", name, got.Columns)
	}
	var out []string
	for _, row := range got.Rows {
		out = append(out, row[at])
	}
	return out
}

// Danh sách đọc từng đợt: đợt đầu không đủ vì Go bỏ gần hết thì hỏi lại gấp mười, tới khi kho hết dòng; đủ rồi thì
// không hỏi nữa; chạm ScanRows thì dừng kèm cờ (LLD 08 mục 3.8).
func TestRun_ListBatches_INV08(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, src   string
		scanRows    int
		rows, calls int
		lastMax     int
		flags       []string
	}{
		{"đủ ngay", "*", 0, 100, 1, 211, []string{query.FlagStoredRows}},
		{"where bỏ gần hết", "* | eval a=1 | where src_endpoint.port<4", 0, 3, 2, 2110, nil},
		{"dedup còn ít hơn một trang", "* | dedup source_id", 0, 1, 2, 2110, nil},
		{"head lấy đủ trong đợt đầu", "* | head 5", 0, 5, 1, 105, nil},
		{"chạm trần dòng đọc", "* | eval a=1 | where src_endpoint.port<4", 500, 0, 2, 501, []string{query.FlagScannedRows}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := &memStore{rows: numbered(1000), limit: true}
			l := query.DefaultLimits()
			if tc.scanRows > 0 {
				l.ScanRows = tc.scanRows
			}
			got, err := query.Run(t.Context(), query.Store{Scanner: store}, compile(t, tc.src), hour, query.AllSources(), l)
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Rows) != tc.rows || store.calls != tc.calls || store.got.Max != tc.lastMax || !slices.Equal(got.Flags, tc.flags) {
				t.Errorf("%s: %d dòng, %d lần hỏi, Max cuối %d, cờ %v; muốn %d, %d, %d, %v",
					tc.src, len(got.Rows), store.calls, store.got.Max, got.Flags, tc.rows, tc.calls, tc.lastMax, tc.flags)
			}
		})
	}
}

// sort mà kho xếp hộ chỉ đọc phần đầu bảng; lệnh đứng trước làm đổi "dòng đầu", tail, hay khoá kho không nhận thì đọc
// cả khoảng.
func TestRun_SortPushdown_INV08(t *testing.T) {
	t.Parallel()
	l := query.DefaultLimits()
	for _, tc := range []struct {
		src    string
		pushed bool
		max    int
	}{
		{"* | sort -src_endpoint.port | head 3", true, 103},
		{"* | sort 7 -src_endpoint.port", true, 107},
		{"* | sort -src_endpoint.port", true, 11_100},
		{"* | eval a=1 | where a=1 | sort 7 time", true, 107},
		{"* | sort 7 -src_endpoint.port | table time | head 3", true, 103},
		{"* | sort 7 -src_endpoint.port | tail 2", true, 107},
		{"* | dedup source_id | sort time", false, l.ScanRows + 1},
		{"* | tail 5 | sort time", false, l.ScanRows + 1},
		{"* | sort raw_data", false, l.ScanRows + 1},
		// Sort sau phân thắng bằng thứ tự mặc định; kho xếp hộ sort đầu thì mất thứ tự đó.
		{"* | sort -src_endpoint.port | sort user.name", false, l.ScanRows + 1},
		{"* | sort -src_endpoint.port | head 5 | eval a=1 | sort user.name", false, l.ScanRows + 1},
	} {
		t.Run(tc.src, func(t *testing.T) {
			t.Parallel()
			store := &sortingStore{}
			got, err := query.Run(t.Context(), query.Store{Scanner: store}, compile(t, tc.src), hour, query.AllSources(), l)
			if err != nil {
				t.Fatal(err)
			}
			wantPath := query.PathGo
			if tc.pushed {
				wantPath = query.PathClickHouse
			}
			if (store.got.Order != nil) != tc.pushed || store.got.Max != tc.max || got.Path != wantPath {
				t.Errorf("Order = %v, Max = %d, đường %s; muốn đẩy %v, Max %d, đường %s",
					store.got.Order, store.got.Max, got.Path, tc.pushed, tc.max, wantPath)
			}
		})
	}
}

// Heap chưa đủ số dòng cần thì hỏi thêm: where bỏ cả đợt đầu của bảng đã xếp.
func TestRun_SortPushdownBatches_INV08(t *testing.T) {
	t.Parallel()
	rows := numbered(1000)
	slices.Reverse(rows) // cổng giảm: đúng thứ tự mà kho xếp
	store := &sortingStore{memStore{rows: rows, limit: true}}
	p := compile(t, "* | eval a=1 | where src_endpoint.port<5 | sort -src_endpoint.port | head 2 | table src_endpoint.port")
	got, err := query.Run(t.Context(), query.Store{Scanner: store}, p, hour, query.AllSources(), query.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{"4", "3"}, column(t, got, "src_endpoint.port")); diff != "" {
		t.Errorf("cổng (-muốn +được):\n%s", diff)
	}
	if store.calls != 2 || store.got.Max != 1020 {
		t.Errorf("%d lần hỏi, Max cuối %d; muốn 2 và 1020", store.calls, store.got.Max)
	}
}

// Một sự kiện có hai bản khác nhau thì sort giữ đúng một bản, bản đứng đầu bảng, dù Go hay kho xếp.
func TestRun_SortOneRowPerEvent_INV08(t *testing.T) {
	t.Parallel()
	// Sự kiện 1: bản mới nhất mang cổng 5, bản cũ mang cổng 50.
	rows := []query.Row{
		ev(1, 30, values{query.FieldSrcPort: "5"}),
		ev(2, 20, values{query.FieldSrcPort: "20"}),
		ev(1, 0, values{query.FieldSrcPort: "50"}),
		ev(3, 10, values{query.FieldSrcPort: "1"}),
	}
	for name, src := range map[string]string{
		"giảm":            "* | sort -src_endpoint.port",
		"tăng":            "* | sort src_endpoint.port",
		"trần hai dòng":   "* | sort 2 -src_endpoint.port",
		"bản trùng bị bỏ": "* | sort 2 src_endpoint.port",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			want := map[string][]string{
				"giảm": {"50", "20", "1"}, "tăng": {"1", "5", "20"},
				"trần hai dòng": {"50", "20"}, "bản trùng bị bỏ": {"1", "5"},
			}[name]
			if diff := cmp.Diff(want, column(t, table(t, src+" | table src_endpoint.port", rows), "src_endpoint.port")); diff != "" {
				t.Errorf("%s (-muốn +được):\n%s", src, diff)
			}
		})
	}
}
