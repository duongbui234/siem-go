package query_test

import (
	cmp2 "cmp"
	"context"
	"errors"
	"fmt"
	"iter"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/duongbui234/siem-go/internal/query"
)

// t0 là gốc thời gian của mọi dữ liệu trong test.
var t0 = time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)

// hour là khoảng thời gian chứa mọi sự kiện của test.
var hour = query.TimeRange{From: t0, To: t0.Add(time.Hour)}

// values là các trường của một sự kiện trong test.
type values map[query.Field]string

// ev dựng sự kiện số n, ở giây sec sau t0, nguồn "bastion" nếu set không nói khác.
func ev(n, sec int, set values) query.Row {
	r := query.Row{Time: t0.Add(time.Duration(sec) * time.Second)}
	r.Values[query.FieldEventID] = fmt.Sprintf("%032x", n)
	r.Values[query.FieldSourceID] = "bastion"
	for f, v := range set {
		r.Values[f] = v
	}
	return r
}

// memStore là Scanner trong bộ nhớ. Nó cố ý không lọc gì, kể cả khoảng thời gian: kho được trả thừa,
// nên Run phải tự lọc. Nó ghi lại đã đưa ra mấy dòng và vòng lặp có dọn dẹp hay không.
type memStore struct {
	rows      []query.Row
	fail      error // trả sau failAfter dòng
	failAfter int

	got query.ScanPlan
	// limit: kho dừng ở plan.Max dòng, như kho thật.
	limit bool
	// keepOrder: đưa rows đúng thứ tự đã đặt, cho test giả kho xếp theo plan.Order.
	keepOrder bool
	calls     int
	yielded   int
	closed    bool
}

// Scan trả các dòng mới trước, đúng thứ tự mặc định mà kho thật giữ.
func (m *memStore) Scan(ctx context.Context, p query.ScanPlan) iter.Seq2[query.Row, error] {
	m.got, m.calls = p, m.calls+1
	rows := slices.Clone(m.rows)
	if !m.keepOrder {
		slices.SortStableFunc(rows, func(a, b query.Row) int {
			return cmp2.Or(b.Time.Compare(a.Time), strings.Compare(b.Values[query.FieldEventID], a.Values[query.FieldEventID]))
		})
	}
	if m.limit && p.Max > 0 && len(rows) > p.Max {
		rows = rows[:p.Max]
	}
	return func(yield func(query.Row, error) bool) {
		defer func() { m.closed = true }()
		for i, r := range rows {
			if m.fail != nil && i == m.failAfter {
				break
			}
			if err := ctx.Err(); err != nil {
				yield(query.Row{}, err)
				return
			}
			m.yielded++
			if !yield(r, nil) {
				return
			}
		}
		if m.fail != nil {
			yield(query.Row{}, m.fail)
		}
	}
}

// run biên dịch src và chạy trên store trong khoảng một giờ, dùng trần mặc định đã bị edit sửa.
func run(t *testing.T, src string, store query.Store, edit ...func(*query.Limits)) (query.Table, error) {
	t.Helper()
	l := query.DefaultLimits()
	for _, e := range edit {
		e(&l)
	}
	return query.Run(t.Context(), store, compile(t, src), hour, query.AllSources(), l)
}

// table chạy src trên rows và đòi không lỗi.
func table(t *testing.T, src string, rows []query.Row, edit ...func(*query.Limits)) query.Table {
	t.Helper()
	got, err := run(t, src, query.Store{Scanner: &memStore{rows: rows}}, edit...)
	if err != nil {
		t.Fatalf("Run(%q): %v", src, err)
	}
	return got
}

// logins là năm sự kiện đăng nhập, trong đó sự kiện 1 bị gửi hai lần (at-least-once).
func logins() []query.Row {
	return []query.Row{
		ev(1, 0, values{query.FieldUserName: "root", query.FieldSrcIP: "45.9.1.2", query.FieldSrcPort: "10"}),
		ev(2, 5, values{query.FieldUserName: "root", query.FieldSrcIP: "45.9.1.2", query.FieldSrcPort: "9", query.FieldSourceID: "web-01"}),
		ev(1, 0, values{query.FieldUserName: "root", query.FieldSrcIP: "45.9.1.2", query.FieldSrcPort: "10"}),
		ev(3, 7, values{query.FieldUserName: "Root", query.FieldSrcIP: "45.9.1.2"}),
		ev(4, 9, values{query.FieldUserName: "admin", query.FieldSrcIP: "10.0.0.7"}),
		ev(5, 10, values{query.FieldRawData: "no user here"}),
	}
}

// Đếm event_id khác nhau, nhóm theo giá trị nguyên văn, xếp theo số đếm rồi theo cột by, mỗi nhóm
// kèm bằng chứng (ADR-0024, ADR-0033).
func TestRun_Stats_ADR0024(t *testing.T) {
	t.Parallel()
	at := func(sec int) time.Time { return t0.Add(time.Duration(sec) * time.Second) }
	for _, tc := range []struct {
		name, src string
		columns   []string
		rows      [][]string
		evidence  []query.Evidence
	}{
		{
			name: "theo user", src: "* | stats count() as n by user.name",
			columns: []string{"user.name", "n"},
			rows:    [][]string{{"root", "2"}, {"", "1"}, {"Root", "1"}, {"admin", "1"}},
			evidence: []query.Evidence{
				{Events: 2, Sources: []string{"bastion", "web-01"}, First: at(0), Last: at(5)},
				{Events: 1, Sources: []string{"bastion"}, First: at(10), Last: at(10)},
				{Events: 1, Sources: []string{"bastion"}, First: at(7), Last: at(7)},
				{Events: 1, Sources: []string{"bastion"}, First: at(9), Last: at(9)},
			},
		},
		{
			name: "không by: một dòng", src: "* | stats count",
			columns:  []string{"count"},
			rows:     [][]string{{"5"}},
			evidence: []query.Evidence{{Events: 5, Sources: []string{"bastion", "web-01"}, First: at(0), Last: at(10)}},
		},
		{
			name: "không by, không sự kiện nào: vẫn một dòng 0", src: "user.name=nobody | stats count() as n",
			columns:  []string{"n"},
			rows:     [][]string{{"0"}},
			evidence: []query.Evidence{{}},
		},
		{
			name: "where sau stats", src: "* | stats count() as n by user.name | where n>=2",
			columns:  []string{"user.name", "n"},
			rows:     [][]string{{"root", "2"}},
			evidence: []query.Evidence{{Events: 2, Sources: []string{"bastion", "web-01"}, First: at(0), Last: at(5)}},
		},
		{
			// Sau stats, "=" vẫn gập A–Z: khớp cả hai nhóm "root" và "Root".
			name: "where theo cột by", src: "* | stats count() as n by user.name | where user.name=ROOT",
			columns: []string{"user.name", "n"},
			rows:    [][]string{{"root", "2"}, {"Root", "1"}},
			evidence: []query.Evidence{
				{Events: 2, Sources: []string{"bastion", "web-01"}, First: at(0), Last: at(5)},
				{Events: 1, Sources: []string{"bastion"}, First: at(7), Last: at(7)},
			},
		},
		{
			name: "where loại hết", src: "* | stats count() as n | where n>10",
			columns: []string{"n"},
		},
		{
			// Cột số xếp theo giá trị: 9 đứng trước 10, chuỗi rỗng (thiếu) đứng đầu.
			name: "cổng bằng số đếm xếp theo số", src: "src_endpoint.ip=45.9.1.2 | stats count() as n by src_endpoint.port",
			columns: []string{"src_endpoint.port", "n"},
			rows:    [][]string{{"", "1"}, {"9", "1"}, {"10", "1"}},
			evidence: []query.Evidence{
				{Events: 1, Sources: []string{"bastion"}, First: at(7), Last: at(7)},
				{Events: 1, Sources: []string{"web-01"}, First: at(5), Last: at(5)},
				{Events: 1, Sources: []string{"bastion"}, First: at(0), Last: at(0)},
			},
		},
		{
			name: "địa chỉ xếp theo địa chỉ", src: "user.name!=\"\" | stats count() as n by src_endpoint.ip | where n<2",
			columns:  []string{"src_endpoint.ip", "n"},
			rows:     [][]string{{"10.0.0.7", "1"}},
			evidence: []query.Evidence{{Events: 1, Sources: []string{"bastion"}, First: at(9), Last: at(9)}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := table(t, tc.src, logins())
			want := query.Table{Columns: tc.columns, Rows: tc.rows, Evidence: tc.evidence, Path: "go"}
			if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Run(%q) (-muốn +được):\n%s", tc.src, diff)
			}
		})
	}
}

// Danh sách: cột cố định, mới nhất trước, mỗi event_id một dòng, chỉ sự kiện trong khoảng thời gian.
func TestRun_List(t *testing.T) {
	t.Parallel()
	rows := append(logins(), ev(9, 3600, values{query.FieldUserName: "root"})) // đúng mốc To: ngoài khoảng
	got := table(t, "user.name=root", rows)
	id := func(n int) string { return fmt.Sprintf("%032x", n) }
	want := query.Table{
		Columns: []string{"time", "event_id", "source_id", "class_uid", "user.name", "src_endpoint.ip", "raw_data"},
		Rows: [][]string{
			{"2026-12-25T09:00:07.000Z", id(3), "bastion", "", "Root", "45.9.1.2", ""},
			{"2026-12-25T09:00:05.000Z", id(2), "web-01", "", "root", "45.9.1.2", ""},
			{"2026-12-25T09:00:00.000Z", id(1), "bastion", "", "root", "45.9.1.2", ""},
		},
		Path: "go",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Run (-muốn +được):\n%s", diff)
	}
}

// Run chỉ cho kho biết đúng những gì nó sẽ đọc và cần lọc; kho dựa vào đó để chọn cột và đặt LIMIT.
func TestRun_ScanPlan(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		src    string
		fields []query.Field
		max    int
	}{
		{
			src: "status_id=2 NOT device.hostname=web",
			fields: []query.Field{
				query.FieldClassUID, query.FieldStatusID, query.FieldSrcIP, query.FieldUserName,
				query.FieldDeviceHostname, query.FieldSourceID, query.FieldRawData, query.FieldEventID,
			},
			max: 211,
		},
		{
			src:    "status_id=2 OR status_id=1 | stats count by user.name",
			fields: []query.Field{query.FieldStatusID, query.FieldUserName, query.FieldSourceID, query.FieldEventID},
			max:    1_000_001,
		},
	} {
		store := &memStore{}
		if _, err := run(t, tc.src, query.Store{Scanner: store}); err != nil {
			t.Fatal(err)
		}
		want := query.ScanPlan{Filter: compile(t, tc.src).Filter, Range: hour, Sources: query.AllSources(), Fields: tc.fields, Max: tc.max}
		if diff := cmp.Diff(want, store.got, cmp.AllowUnexported(query.Sources{})); diff != "" {
			t.Errorf("ScanPlan của %q (-muốn +được):\n%s", tc.src, diff)
		}
	}
}

// Chạm trần: stats thiếu dữ liệu thì lỗi, danh sách thiếu thì trả phần đã có kèm cờ, quá nhiều nhóm
// thì giữ một phần kèm cờ, số của mỗi nhóm vẫn đúng (INV-10, ADR-0036).
func TestRun_Limits_INV10(t *testing.T) {
	t.Parallel()
	scan := func(n int) func(*query.Limits) { return func(l *query.Limits) { l.ScanRows = n } }

	t.Run("stats quá trần dòng quét", func(t *testing.T) {
		t.Parallel()
		_, err := run(t, "* | stats count", query.Store{Scanner: &memStore{rows: logins()}}, scan(5))
		var le *query.LimitError
		if !errors.As(err, &le) || le.Limit != query.LimitRows {
			t.Fatalf("Run = %v, muốn *LimitError{rows}", err)
		}
	})
	t.Run("stats đúng trần dòng quét", func(t *testing.T) {
		t.Parallel()
		if got := table(t, "* | stats count", logins(), scan(6)); got.Partial || got.Rows[0][0] != "5" {
			t.Errorf("Run = %+v, muốn 5 sự kiện, đủ", got)
		}
	})
	t.Run("danh sách quá trần dòng quét", func(t *testing.T) {
		t.Parallel()
		got := table(t, "*", logins(), scan(2))
		if !got.Partial || len(got.Rows) != 2 {
			t.Errorf("Run = %d dòng, Partial=%v; muốn 2 dòng, chưa đủ", len(got.Rows), got.Partial)
		}
	})
	t.Run("danh sách quá trần dòng in thì dừng đọc", func(t *testing.T) {
		t.Parallel()
		store := &memStore{rows: logins()}
		got, err := run(t, "*", query.Store{Scanner: store}, func(l *query.Limits) { l.ListRows = 2 })
		if err != nil {
			t.Fatal(err)
		}
		if !got.Partial || len(got.Rows) != 2 || got.Rows[0][1] != fmt.Sprintf("%032x", 5) {
			t.Errorf("Run = %+v, muốn hai sự kiện mới nhất, chưa đủ", got)
		}
		// Vòng range dừng thì iterator phải được báo để trả kết nối; không đọc hết kho.
		if store.yielded != 3 || !store.closed {
			t.Errorf("kho đưa %d dòng, đã dọn = %v; muốn 3 dòng và đã dọn", store.yielded, store.closed)
		}
	})
	t.Run("danh sách vừa đủ trần", func(t *testing.T) {
		t.Parallel()
		if got := table(t, "*", logins(), func(l *query.Limits) { l.ListRows = 5 }); got.Partial || len(got.Rows) != 5 {
			t.Errorf("Run = %d dòng, Partial=%v; muốn 5 dòng, đủ", len(got.Rows), got.Partial)
		}
	})
	for _, tc := range []struct {
		name    string
		largest bool
		want    [][]string
	}{
		{"quá trần số nhóm giữ khoá nhỏ nhất", false, [][]string{{"", "1"}, {"Root", "1"}}},
		{"quá trần số nhóm, luật giữ nhóm lớn nhất", true, [][]string{{"root", "2"}, {"", "1"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := table(t, "* | stats count() as n by user.name", logins(), func(l *query.Limits) { l.Groups, l.LargestGroups = 2, tc.largest })
			if diff := cmp.Diff(tc.want, got.Rows); diff != "" || !got.Partial || len(got.Evidence) != 2 {
				t.Errorf("Run = %+v (-muốn +được):\n%s", got, diff)
			}
		})
	}
}

// Lỗi giữa lúc đọc thì trả lỗi, không trả bảng dở: một luật đếm trên nửa dữ liệu sẽ im lặng bỏ sót.
func TestRun_ScanError_INV08(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")
	for _, src := range []string{"*", "* | stats count"} {
		got, err := run(t, src, query.Store{Scanner: &memStore{rows: logins(), fail: boom, failAfter: 2}})
		if !errors.Is(err, boom) {
			t.Errorf("Run(%q) = %v, muốn lỗi của kho", src, err)
		}
		if diff := cmp.Diff(query.Table{}, got); diff != "" {
			t.Errorf("Run(%q) trả bảng dở:\n%s", src, diff)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := query.Run(ctx, query.Store{Scanner: &memStore{rows: logins()}}, compile(t, "*"), hour, query.AllSources(), query.DefaultLimits())
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Run với ctx đã huỷ = %v, muốn context.Canceled", err)
	}
}

// Người gọi đưa khoảng thời gian rỗng hay trần chưa đặt thì báo ngay, không chạy ra bảng trống
// trông như "không có gì".
func TestRun_BadArguments(t *testing.T) {
	t.Parallel()
	store := query.Store{Scanner: &memStore{}}
	p := compile(t, "*")
	for name, call := range map[string]func() error{
		"khoảng rỗng": func() error {
			_, err := query.Run(t.Context(), store, p, query.TimeRange{From: t0, To: t0}, query.AllSources(), query.DefaultLimits())
			return err
		},
		"trần bằng 0": func() error {
			_, err := query.Run(t.Context(), store, p, hour, query.AllSources(), query.Limits{})
			return err
		},
	} {
		if err := call(); err == nil {
			t.Errorf("%s: Run không lỗi", name)
		}
	}
}

// fakeAgg là Aggregator trả sẵn các nhóm.
type fakeAgg struct {
	groups []query.StoreGroup
	ok     bool
	err    error
	got    query.AggPlan
	calls  int
}

// Aggregate ghi lại kế hoạch được giao và trả kết quả đã đặt.
func (f *fakeAgg) Aggregate(_ context.Context, p query.AggPlan) ([]query.StoreGroup, bool, error) {
	f.got, f.calls = p, f.calls+1
	return slices.Clone(f.groups), f.ok, f.err
}

// storeGroup dựng một nhóm "stats count by …" mà kho trả: khoá by, count sự kiện.
func storeGroup(count uint64, by ...string) query.StoreGroup {
	return query.StoreGroup{By: by, Evidence: query.Evidence{Events: count}, Values: [][]string{nil}}
}

// Kho gom hộ thì Run vẫn tự xếp thứ tự, chạy where và cắt trần, để hai đường ra cùng một bảng.
func TestRun_Aggregator_INV08(t *testing.T) {
	t.Parallel()
	const src = "status_id=2 | stats count() as n by user.name | where n>=2"
	groups := []query.StoreGroup{storeGroup(2, "admin"), storeGroup(1, "guest"), storeGroup(3, "root")}

	t.Run("kho lọc đúng hẳn", func(t *testing.T) {
		t.Parallel()
		scanner, agg := &memStore{}, &fakeAgg{groups: groups, ok: true}
		got, err := run(t, src, query.Store{Scanner: scanner, Aggregator: agg})
		if err != nil {
			t.Fatal(err)
		}
		want := query.Table{
			Columns:  []string{"user.name", "n"},
			Rows:     [][]string{{"root", "3"}, {"admin", "2"}},
			Evidence: []query.Evidence{{Events: 3}, {Events: 2}},
			Path:     "clickhouse",
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("Run (-muốn +được):\n%s", diff)
		}
		wantPlan := query.AggPlan{
			Filter: compile(t, src).Filter, Range: hour, Sources: query.AllSources(), Stats: compile(t, src).Stats,
			Zone: time.UTC, MaxGroups: 100_000, MaxBytes: 16 * 16 << 20,
		}
		sameZone := cmp.Comparer(func(a, b *time.Location) bool { return a.String() == b.String() })
		if diff := cmp.Diff(wantPlan, agg.got, cmp.AllowUnexported(query.Sources{}), sameZone); diff != "" {
			t.Errorf("AggPlan (-muốn +được):\n%s", diff)
		}
		if scanner.calls != 0 {
			t.Errorf("Scan được gọi %d lần dù kho đã gom", scanner.calls)
		}
	})
	t.Run("kho không lọc đúng hẳn được", func(t *testing.T) {
		t.Parallel()
		scanner := &memStore{rows: []query.Row{ev(1, 0, values{query.FieldStatusID: "2", query.FieldUserName: "root"})}}
		got, err := run(t, "status_id=2 | stats count() as n", query.Store{Scanner: scanner, Aggregator: &fakeAgg{}})
		if err != nil {
			t.Fatal(err)
		}
		if got.Path != "go" || got.Rows[0][0] != "1" {
			t.Errorf("Run = %+v, muốn đếm 1 bằng Go", got)
		}
	})
	for _, tc := range []struct {
		name    string
		largest bool
		want    [][]string
	}{
		{"quá trần số nhóm giữ khoá nhỏ", false, [][]string{{"admin", "2"}, {"guest", "1"}}},
		{"quá trần số nhóm, luật giữ nhóm lớn", true, [][]string{{"root", "3"}, {"admin", "2"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			agg := &fakeAgg{groups: groups, ok: true}
			got, err := run(t, "* | stats count() as n by user.name", query.Store{Scanner: &memStore{}, Aggregator: agg},
				func(l *query.Limits) { l.Groups, l.LargestGroups = 2, tc.largest })
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tc.want, got.Rows); diff != "" || !got.Partial {
				t.Errorf("Partial = %v (-muốn +được):\n%s", got.Partial, diff)
			}
			if agg.got.Largest != tc.largest {
				t.Errorf("AggPlan.Largest = %v, muốn %v", agg.got.Largest, tc.largest)
			}
		})
	}
	t.Run("lỗi của kho", func(t *testing.T) {
		t.Parallel()
		boom := &query.LimitError{Limit: query.LimitMemory}
		_, err := run(t, "* | stats count", query.Store{Scanner: &memStore{}, Aggregator: &fakeAgg{err: boom}})
		if !errors.Is(err, boom) {
			t.Errorf("Run = %v, muốn %v", err, boom)
		}
	})
	t.Run("danh sách không gom", func(t *testing.T) {
		t.Parallel()
		agg := &fakeAgg{ok: true}
		if _, err := run(t, "*", query.Store{Scanner: &memStore{}, Aggregator: agg}); err != nil {
			t.Fatal(err)
		}
		if agg.calls != 0 {
			t.Errorf("Aggregate được gọi cho câu danh sách")
		}
	})
}

// Giờ sự kiện trong kho chỉ tới mili giây. Mốc lẻ hơn (ví dụ "15 phút trước bây giờ") phải được làm
// tròn lên trước khi giao cho kho: kho nhận tham số mili giây bằng cách cắt cụt, và cắt cụt mốc To
// là bỏ mất sự kiện mà Go tính là trong khoảng (INV-08).
func TestRun_RangeInMilliseconds_INV08(t *testing.T) {
	t.Parallel()
	store := &memStore{rows: []query.Row{ev(1, 0, nil), ev(2, 1, nil)}}
	r := query.TimeRange{From: t0.Add(time.Nanosecond), To: t0.Add(time.Second + time.Nanosecond)}
	got, err := query.Run(t.Context(), query.Store{Scanner: store}, compile(t, "* | stats count"), r, query.AllSources(), query.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if got.Rows[0][0] != "1" {
		t.Errorf("đếm = %s, muốn 1: chỉ sự kiện ở giây 1", got.Rows[0][0])
	}
	want := query.TimeRange{From: t0.Add(time.Millisecond), To: t0.Add(time.Second + time.Millisecond)}
	if diff := cmp.Diff(want, store.got.Range); diff != "" {
		t.Errorf("Range giao cho kho (-muốn +được):\n%s", diff)
	}
}

// Bản trùng có thể mang giờ khác nhau: lô gửi lại được nhận lúc khác, và dòng không có giờ thì lấy
// giờ nhận. Số đếm vẫn là một, còn giờ đầu, giờ cuối tính trên mọi bản, đúng như min, max của kho.
func TestRun_DuplicateTimes_INV08(t *testing.T) {
	t.Parallel()
	rows := []query.Row{ev(1, 30, nil), ev(1, 10, nil), ev(1, 50, nil)}
	got := table(t, "* | stats count", rows)
	want := query.Evidence{Events: 1, Sources: []string{"bastion"}, First: t0.Add(10 * time.Second), Last: t0.Add(50 * time.Second)}
	if diff := cmp.Diff([]query.Evidence{want}, got.Evidence); diff != "" {
		t.Errorf("bằng chứng (-muốn +được):\n%s", diff)
	}
}

// Run lọc theo tập nguồn được đọc dù kho trả thừa: nguồn ngoài tập không vào danh sách, không vào số đếm, và một bảng
// gom hộ mang nguồn ngoài tập thì bị từ chối thay vì trả ra.
func TestRun_Sources(t *testing.T) {
	t.Parallel()
	rows := []query.Row{
		ev(1, 1, values{query.FieldSourceID: "bastion"}),
		ev(2, 2, values{query.FieldSourceID: "audit"}),
		ev(3, 3, values{query.FieldSourceID: "Bastion"}),
	}
	for name, tc := range map[string]struct {
		src   query.Sources
		count string
	}{
		"zero không đọc gì":    {query.Sources{}, "0"},
		"mọi nguồn":            {query.AllSources(), "3"},
		"trừ audit":            {query.AllSources("audit"), "2"},
		"đúng byte, không gập": {query.OnlySources([]string{"bastion"}), "1"},
		"danh sách rỗng":       {query.OnlySources(nil), "0"},
		"theo tên, bớt một":    {query.OnlySources([]string{"bastion", "audit"}).Without("audit"), "1"},
		"mọi nguồn, bớt một":   {query.AllSources("Bastion").Without("audit"), "1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := query.Run(t.Context(), query.Store{Scanner: &memStore{rows: rows}}, compile(t, "* | stats count"), hour, tc.src, query.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Rows) != 1 || got.Rows[0][0] != tc.count {
				t.Errorf("đếm = %v, muốn %s", got.Rows, tc.count)
			}
		})
	}
	wrong := storeGroup(1)
	wrong.Evidence.Sources = []string{"audit"}
	store := query.Store{Scanner: &memStore{}, Aggregator: &fakeAgg{groups: []query.StoreGroup{wrong}, ok: true}}
	if _, err := query.Run(t.Context(), store, compile(t, "* | stats count"), hour, query.AllSources("audit"), query.DefaultLimits()); err == nil {
		t.Error("kho trả nguồn ngoài tập mà không bị từ chối")
	}
}

// Mỗi trần cắt kết quả có tên riêng, để người đọc biết phải thu hẹp cái gì (INV-10).
func TestRun_Flags_INV10(t *testing.T) {
	t.Parallel()
	rows := []query.Row{
		ev(1, 1, values{query.FieldUserName: "a"}),
		ev(2, 2, values{query.FieldUserName: "b"}),
		ev(3, 3, values{query.FieldUserName: "c"}),
	}
	for name, tc := range map[string]struct {
		src  string
		edit func(*query.Limits)
		want []string
		rows int
	}{
		"đủ":        {"*", func(*query.Limits) {}, nil, 3},
		"trần dòng": {"*", func(l *query.Limits) { l.ListRows = 2 }, []string{query.FlagStoredRows}, 2},
		"trần byte": {"*", func(l *query.Limits) { l.ListBytes = 100 }, []string{query.FlagStoredBytes}, 1},
		"trần quét": {"*", func(l *query.Limits) { l.ScanRows = 2 }, []string{query.FlagScannedRows}, 2},
		"trần nhóm": {"* | stats count by user.name", func(l *query.Limits) { l.Groups = 1 }, []string{query.FlagGroups}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := run(t, tc.src, query.Store{Scanner: &memStore{rows: rows}}, tc.edit)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got.Flags, tc.want) || got.Partial != (len(tc.want) > 0) || len(got.Rows) != tc.rows {
				t.Errorf("cờ %q, partial %v, %d dòng; muốn %q, %d dòng", got.Flags, got.Partial, len(got.Rows), tc.want, tc.rows)
			}
		})
	}
}

// Tín hiệu xét theo nguồn gốc của nó, không chỉ theo nguồn "findings" (ca nano số 16): phải được đọc mọi nguồn gốc, và
// không ghi nguồn gốc thì chỉ người không bị giới hạn xem được.
func TestSources_Findings_Nano16(t *testing.T) {
	t.Parallel()
	const findings = query.FindingsSource
	both := []string{"web", "bastion"}
	for name, tc := range map[string]struct {
		src    query.Sources
		origin []string
		want   bool
	}{
		"mọi nguồn, không nguồn gốc":      {query.AllSources(), nil, true},
		"đủ mọi nguồn gốc":                {query.OnlySources(both), both, true},
		"thiếu một nguồn gốc":             {query.OnlySources([]string{"web"}), both, false},
		"quyền ghi findings":              {query.OnlySources([]string{findings}), []string{"web"}, false},
		"quyền rỗng, không nguồn gốc":     {query.OnlySources(nil), nil, false},
		"giới hạn, không nguồn gốc":       {query.OnlySources(both), nil, false},
		"loại một nguồn, không nguồn gốc": {query.AllSources("audit"), nil, false},
		"loại một nguồn, không đụng":      {query.AllSources("audit"), both, true},
		"loại một nguồn gốc":              {query.AllSources("bastion"), both, false},
		"loại chính findings":             {query.AllSources(findings), []string{"web"}, false},
		"theo tên, bớt findings":          {query.OnlySources(both).Without(findings), both, false},
		"theo tên, bớt nguồn gốc":         {query.OnlySources(both).Without("web"), both, false},
	} {
		if got := tc.src.Allows(findings, tc.origin); got != tc.want {
			t.Errorf("%s: Allows = %v, muốn %v", name, got, tc.want)
		}
	}
}
