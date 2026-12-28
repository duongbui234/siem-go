package query_test

import (
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/query"
)

// traffic là năm sự kiện cho các phép gộp: cổng có và thiếu, địa chỉ lặp, hai nguồn, dòng gốc có số và không có số, và
// sự kiện 1 bị gửi hai lần.
func traffic() []query.Row {
	return []query.Row{
		ev(1, 0, values{query.FieldUserName: "root", query.FieldSrcIP: "45.9.1.2", query.FieldSrcPort: "10", query.FieldRawData: "sent 100"}),
		ev(2, 5, values{query.FieldUserName: "root", query.FieldSrcIP: "45.9.1.2", query.FieldSrcPort: "30", query.FieldRawData: "sent 300", query.FieldSourceID: "web-01"}),
		ev(3, 7, values{query.FieldUserName: "root", query.FieldSrcIP: "10.0.0.7", query.FieldRawData: "sent 5"}),
		ev(4, 9, values{query.FieldUserName: "admin", query.FieldSrcIP: "10.0.0.7", query.FieldSrcPort: "20", query.FieldRawData: "sent x"}),
		ev(5, 12, values{query.FieldUserName: "admin", query.FieldSrcIP: "9.9.9.9", query.FieldSrcPort: "20"}),
		ev(1, 0, values{query.FieldUserName: "root", query.FieldSrcIP: "45.9.1.2", query.FieldSrcPort: "10", query.FieldRawData: "sent 100"}),
	}
}

// Mỗi phép gộp làm đúng trên sự kiện khác nhau: count(f) và dc bỏ giá trị thiếu, sum và avg chỉ tính số, first và last
// theo giờ, phân vị lấy đúng một phần tử đã sắp.
func TestRun_StatsAggregations(t *testing.T) {
	t.Parallel()
	checkCommands(t, traffic(), []commandCase{
		{
			"đếm, đếm khác nhau, tổng, trung bình",
			"* | stats count, count(src_endpoint.port), dc(src_endpoint.ip), sum(src_endpoint.port), avg(src_endpoint.port) by user.name",
			"user.name count count_src_endpoint_port dc_src_endpoint_ip sum_src_endpoint_port avg_src_endpoint_port",
			[]string{"root|3|2|2|40|20", "admin|2|2|2|40|20"},
		},
		{
			"nhỏ nhất, lớn nhất, sớm nhất, muộn nhất",
			"* | stats min(src_endpoint.port) as a, max(src_endpoint.port) as b, first(src_endpoint.ip) as dau, last(src_endpoint.ip) as cuoi",
			"a b dau cuoi",
			[]string{"10|30|45.9.1.2|9.9.9.9"},
		},
		{
			"values xếp theo thứ tự khoá, dòng xếp theo phép đầu lớn trước",
			"* | stats values(user.name) by src_endpoint.ip",
			"src_endpoint.ip values_user_name",
			[]string{"45.9.1.2|root", "10.0.0.7|admin,root", "9.9.9.9|admin"},
		},
		{
			"phân vị lấy phần tử floor(p×n)",
			"* | stats p50(src_endpoint.port), p95(src_endpoint.port), p99(src_endpoint.port)",
			"p50_src_endpoint_port p95_src_endpoint_port p99_src_endpoint_port",
			[]string{"20|30|30"},
		},
		{
			"count(eval) đếm sự kiện đúng điều kiện",
			`* | stats count(eval(user.name="root")) as r, count(eval(isnull(src_endpoint.port))) as thieu`,
			"r thieu",
			[]string{"3|1"},
		},
		{
			"không có số nào thì sum, avg, min, p50 thiếu",
			"* | stats sum(user.name), avg(user.name), p50(user.name), count(dst_endpoint.ip), dc(dst_endpoint.ip), min(dst_endpoint.ip)",
			"sum_user_name avg_user_name p50_user_name count_dst_endpoint_ip dc_dst_endpoint_ip min_dst_endpoint_ip",
			[]string{"|||0|0|"},
		},
		{
			"trên cột rex tạo",
			`* | rex "sent (?P<n>\d+)" | stats sum(n), max(n)`,
			"sum_n max_n",
			[]string{"405|300"},
		},
		{
			"xếp theo phép đầu khi nó không phải count",
			"* | stats max(src_endpoint.port), count by user.name",
			"user.name max_src_endpoint_port count",
			[]string{"root|30|3", "admin|20|2"},
		},
		{
			"lọc và xếp trên cột gộp",
			"* | stats dc(src_endpoint.ip) as ips, count by user.name | where count>=2 | sort count | table user.name, ips",
			"user.name ips",
			[]string{"admin|2", "root|2"},
		},
	})
}

// p50 của 1, 2, 3, 4 là 3, đúng quantileExact của ClickHouse.
func TestRun_StatsPercentileIndex(t *testing.T) {
	t.Parallel()
	var rows []query.Row
	for i, port := range []string{"4", "2", "1", "3"} {
		rows = append(rows, ev(i+1, i, values{query.FieldSrcPort: port}))
	}
	checkCommands(t, rows, []commandCase{
		{"p50 bốn phần tử", "* | stats p50(src_endpoint.port)", "p50_src_endpoint_port", []string{"3"}},
	})
}

// Trường danh sách: sự kiện được tính vào từng phần tử (ADR-0033), mỗi phần tử một lần dù lặp.
func TestRun_StatsByList(t *testing.T) {
	t.Parallel()
	rows := []query.Row{
		ev(1, 0, values{query.FieldUnmapped: `{"tags":["a","b","a"]}`}),
		ev(2, 1, values{query.FieldUnmapped: `{"tags":["a"]}`}),
		ev(3, 2, values{query.FieldUnmapped: `{}`}),
	}
	checkCommands(t, rows, []commandCase{
		{
			"gom theo unmapped", "* | stats count by unmapped.tags", "unmapped.tags count",
			[]string{"a|2", "|1", "b|1"},
		},
		{
			"dc và values trên danh sách", "* | stats dc(unmapped.tags), values(unmapped.tags), count(unmapped.tags)",
			"dc_unmapped_tags values_unmapped_tags count_unmapped_tags",
			[]string{"2|a,b|2"},
		},
	})
	// Số trong danh sách: phần tử trùng vẫn là một số đo riêng. [5,5,20] cộng ra 30, không phải 25.
	checkCommands(t, []query.Row{ev(1, 0, values{query.FieldUnmapped: `{"n":[5,5,20]}`})}, []commandCase{
		{
			"tổng, trung bình, phân vị giữ phần tử trùng",
			"* | stats sum(unmapped.n), avg(unmapped.n), p50(unmapped.n), dc(unmapped.n)",
			"sum_unmapped_n avg_unmapped_n p50_unmapped_n dc_unmapped_n",
			[]string{"30|10|5|2"},
		},
	})
}

// top và rare: count giảm (tăng) rồi giá trị; percent theo số sự kiện có trường đó trong nhóm "by"; sự kiện thiếu
// trường thì không tính.
func TestRun_TopRare(t *testing.T) {
	t.Parallel()
	checkCommands(t, traffic(), []commandCase{
		{"top", "* | top user.name", "user.name count percent", []string{"root|3|60", "admin|2|40"}},
		{"top 1", "* | top 1 user.name", "user.name count percent", []string{"root|3|60"}},
		{"rare", "* | rare 1 user.name", "user.name count percent", []string{"admin|2|40"}},
		{
			"top theo nhóm", "* | top src_endpoint.ip by user.name", "user.name src_endpoint.ip count percent",
			[]string{"admin|9.9.9.9|1|50", "admin|10.0.0.7|1|50", "root|45.9.1.2|2|66.67", "root|10.0.0.7|1|33.33"},
		},
		{
			"N theo từng nhóm", "* | top 1 src_endpoint.ip by user.name", "user.name src_endpoint.ip count percent",
			[]string{"admin|9.9.9.9|1|50", "root|45.9.1.2|2|66.67"},
		},
		{
			"thiếu trường thì không tính", "* | top src_endpoint.port", "src_endpoint.port count percent",
			[]string{"20|2|50", "10|1|25", "30|1|25"},
		},
		{
			"lọc sau top", "* | top user.name | where percent>50 | table user.name", "user.name",
			[]string{"root"},
		},
	})
}

// bin thay giá trị bằng đầu ô: số theo bội của span, giờ theo mốc Unix.
func TestRun_Bin(t *testing.T) {
	t.Parallel()
	checkCommands(t, traffic(), []commandCase{
		{
			"bin số rồi đếm", "* | bin span=15 src_endpoint.port | stats count by src_endpoint.port",
			"src_endpoint.port count",
			[]string{"15|2", "|1", "0|1", "30|1"},
		},
		{
			"bin giờ rồi đếm", "* | bin span=5s time | stats count by time", "time count",
			[]string{"2026-12-25T09:00:05.000Z|3", "2026-12-25T09:00:00.000Z|1", "2026-12-25T09:00:10.000Z|1"},
		},
		{
			"bin trong danh sách giữ chỗ cột", "* | bin span=25 src_endpoint.port | head 2 | table src_endpoint.port, user.name",
			"src_endpoint.port user.name",
			[]string{"0|admin", "0|admin"},
		},
		{
			"bin cột chưa có trong bảng thì thêm cuối", `* | bin span=10 src_endpoint.port | head 1`,
			"time event_id source_id class_uid user.name src_endpoint.ip raw_data src_endpoint.port",
			[]string{"2026-12-25T09:00:12.000Z|" + id(5) + "|bastion||admin|9.9.9.9||20"},
		},
	})
}

// inRange chạy src trên rows trong khoảng [t0, t0+d) với múi giờ zone (rỗng là UTC).
func inRange(t *testing.T, src string, rows []query.Row, from time.Time, d time.Duration, zone string, edit ...func(*query.Limits)) (query.Table, error) {
	t.Helper()
	l := query.DefaultLimits()
	for _, e := range edit {
		e(&l)
	}
	plan := compile(t, src)
	if zone != "" {
		loc, err := time.LoadLocation(zone)
		if err != nil {
			t.Fatal(err)
		}
		plan = plan.At(from, loc)
	}
	return query.Run(t.Context(), query.Store{Scanner: &memStore{rows: rows}}, plan, query.TimeRange{From: from, To: from.Add(d)}, query.AllSources(), l)
}

// timechart: mọi ô của khoảng đều hiện, mỗi giá trị của by một cột theo số sự kiện, ô trống của count là 0.
func TestRun_Timechart(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, src string
		d         time.Duration
		columns   string
		rows      []string
	}{
		{
			"một đường", "* | timechart span=10s count", 30 * time.Second, "time count",
			[]string{"2026-12-25T09:00:00.000Z|4", "2026-12-25T09:00:10.000Z|1", "2026-12-25T09:00:20.000Z|0"},
		},
		{
			"mỗi người một đường", "* | timechart span=10s count by user.name", 30 * time.Second, "time root admin",
			[]string{"2026-12-25T09:00:00.000Z|3|1", "2026-12-25T09:00:10.000Z|0|1", "2026-12-25T09:00:20.000Z|0|0"},
		},
		{
			"phép khác count: ô trống là thiếu", "* | timechart span=10s avg(src_endpoint.port) as p", 20 * time.Second, "time p",
			[]string{"2026-12-25T09:00:00.000Z|20", "2026-12-25T09:00:10.000Z|20"},
		},
		{
			"ngoài limit thì gộp vào khác", "* | timechart span=1h count by src_endpoint.ip limit=1", time.Hour,
			"time 10.0.0.7 khác",
			[]string{"2026-12-25T09:00:00.000Z|2|3"},
		},
		{
			"thiếu trường là một đường", "* | timechart span=1h count by src_endpoint.port", time.Hour,
			"time 20 (trống) 10 30",
			[]string{"2026-12-25T09:00:00.000Z|2|1|1|1"},
		},
		{
			"khác tính cùng phép trên đúng sự kiện của nó", "* | timechart span=1h sum(src_endpoint.port) by user.name limit=1", time.Hour,
			"time root khác",
			[]string{"2026-12-25T09:00:00.000Z|40|40"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := inRange(t, tc.src, traffic(), t0, tc.d, "")
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tc.columns, strings.Join(got.Columns, " ")); diff != "" {
				t.Errorf("%s: cột khác (-muốn +được):\n%s", tc.src, diff)
			}
			if diff := cmp.Diff(tc.rows, joined(got.Rows)); diff != "" {
				t.Errorf("%s: dòng khác (-muốn +được):\n%s", tc.src, diff)
			}
		})
	}
}

// span tự chọn là bậc nhỏ nhất cho không quá 100 ô.
func TestRun_TimechartAutoSpan(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		d      time.Duration
		rows   int
		second string
	}{
		{100 * time.Second, 100, "2026-12-25T09:00:01.000Z"},
		{101 * time.Second, 11, "2026-12-25T09:00:10.000Z"},
		{24 * time.Hour, 96, "2026-12-25T09:15:00.000Z"},
		{365 * 24 * time.Hour, 53, "2026-12-28T00:00:00.000Z"},
	} {
		t.Run(tc.d.String(), func(t *testing.T) {
			t.Parallel()
			got, err := inRange(t, "* | timechart count", nil, t0, tc.d, "")
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Rows) != tc.rows || got.Rows[1][0] != tc.second {
				t.Errorf("%d ô, ô thứ hai %s; muốn %d, %s", len(got.Rows), got.Rows[1][0], tc.rows, tc.second)
			}
		})
	}
}

// span từ một ngày cắt theo nửa đêm của múi giờ bản cài: ngày đổi giờ dài 23 hay 25 giờ, tuần bắt đầu thứ Hai
// (ADR-0048).
func TestRun_TimechartDays_ADR0048(t *testing.T) {
	t.Parallel()
	const zone = "America/New_York" // 8/3/2026 nhảy lên một giờ, 1/11/2026 lùi một giờ
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	row := func(n int, when string) query.Row {
		r := ev(n, 0, nil)
		r.Time = at(when)
		return r
	}
	for _, tc := range []struct {
		name, src, from string
		d               time.Duration
		times           []string
		rows            []string
	}{
		{
			"ngày 23 giờ", "* | timechart span=1d count", "2026-03-08T05:00:00Z", 47 * time.Hour,
			// 8/3 bắt đầu 05:00 UTC và dài 23 giờ, nên 03:59 UTC ngày 9 còn thuộc ngày 8, 04:00 đã sang ngày 9.
			[]string{"2026-03-09T03:59:59Z", "2026-03-09T04:00:00Z"},
			[]string{"2026-03-08T05:00:00.000Z|1", "2026-03-09T04:00:00.000Z|1"},
		},
		{
			"ngày 25 giờ", "* | timechart span=1d count", "2026-11-01T04:00:00Z", 49 * time.Hour,
			[]string{"2026-11-02T04:59:59Z", "2026-11-02T05:00:00Z"},
			[]string{"2026-11-01T04:00:00.000Z|1", "2026-11-02T05:00:00.000Z|1"},
		},
		{
			"tuần bắt đầu thứ Hai", "* | timechart span=7d count", "2026-12-23T00:00:00Z", 7 * 24 * time.Hour,
			[]string{"2026-12-28T04:59:59Z", "2026-12-28T05:00:00Z"},
			[]string{"2026-12-21T05:00:00.000Z|1", "2026-12-28T05:00:00.000Z|1"},
		},
		{
			"bin 1d cũng theo lịch", "* | bin span=1d time | stats count by time | sort time", "2026-03-08T05:00:00Z", 47 * time.Hour,
			[]string{"2026-03-09T03:59:59Z", "2026-03-09T04:00:00Z"},
			[]string{"2026-03-08T05:00:00.000Z|1", "2026-03-09T04:00:00.000Z|1"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var rows []query.Row
			for i, when := range tc.times {
				rows = append(rows, row(i+1, when))
			}
			got, err := inRange(t, tc.src, rows, at(tc.from), tc.d, zone)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tc.rows, joined(got.Rows)); diff != "" {
				t.Errorf("%s: dòng khác (-muốn +được):\n%s", tc.src, diff)
			}
		})
	}
}

// Giữ 12 đường nhiều sự kiện nhất; cộng mọi cột của một dòng ra đúng số khi không chia (tiêu chí của ticket 21).
func TestRun_TimechartOthers(t *testing.T) {
	t.Parallel()
	var rows []query.Row
	n := 0
	for user := range 20 {
		for range user + 1 { // người thứ i có i+1 sự kiện
			n++
			rows = append(rows, ev(n, n%40, values{query.FieldUserName: fmt.Sprintf("u%02d", user)}))
		}
	}
	whole, err := inRange(t, "* | timechart span=10s count", rows, t0, 40*time.Second, "")
	if err != nil {
		t.Fatal(err)
	}
	split, err := inRange(t, "* | timechart span=10s count by user.name", rows, t0, 40*time.Second, "")
	if err != nil {
		t.Fatal(err)
	}
	want := "time u19 u18 u17 u16 u15 u14 u13 u12 u11 u10 u09 u08 khác"
	if diff := cmp.Diff(want, strings.Join(split.Columns, " ")); diff != "" {
		t.Fatalf("cột (-muốn +được):\n%s", diff)
	}
	for i, row := range split.Rows {
		sum := 0
		for _, cell := range row[1:] {
			v, err := strconv.Atoi(cell)
			if err != nil {
				t.Fatal(err)
			}
			sum += v
		}
		if got := strconv.Itoa(sum); got != whole.Rows[i][1] {
			t.Errorf("ô %s: tổng các đường %s, không chia %s", row[0], got, whole.Rows[i][1])
		}
	}
	// Trường danh sách: sự kiện mang hai giá trị đều ngoài bảng vẫn chỉ được tính một lần vào "khác".
	tags := []query.Row{
		ev(1, 0, values{query.FieldUnmapped: `{"tags":["a"]}`}),
		ev(2, 1, values{query.FieldUnmapped: `{"tags":["a"]}`}),
		ev(3, 2, values{query.FieldUnmapped: `{"tags":["b","c"]}`}),
	}
	listed, err := inRange(t, "* | timechart span=10s count by unmapped.tags limit=1", tags, t0, 10*time.Second, "")
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff("time a khác", strings.Join(listed.Columns, " ")); diff != "" {
		t.Fatalf("cột (-muốn +được):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"2", "1"}, listed.Rows[0][1:]); diff != "" {
		t.Errorf("sự kiện hai giá trị trong khác (-muốn +được):\n%s", diff)
	}
}

// Tên cột đường lấy từ dữ liệu: byte lạ, NUL và tên trùng không làm hỏng bảng.
func TestRun_TimechartColumnNames(t *testing.T) {
	t.Parallel()
	var rows []query.Row
	for i, v := range []string{"time", "a\x00b", "khác", "c\xff", "time", "khác", "khác"} {
		rows = append(rows, ev(i+1, i, values{query.FieldUserName: v}))
	}
	for _, v := range []string{"u1", "u2", "u3", "u4", "u5", "u6", "u7", "u8", "u9", "v1", "v2", "v3"} {
		rows = append(rows, ev(len(rows)+1, 1, values{query.FieldUserName: v}), ev(len(rows)+2, 1, values{query.FieldUserName: v}))
	}
	got, err := inRange(t, "* | timechart span=1h count by user.name limit=15", rows, t0, time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	// Đường "khác" của dữ liệu đứng đầu (3 sự kiện); cột gộp trùng tên nó nên thành "khác (2)".
	want := []string{"time", "khác", "time (2)", "u1", "u2", "u3", "u4", "u5", "u6", "u7", "u8", "u9", "v1", "v2", "v3", "a�b", "khác (2)"}
	if diff := cmp.Diff(want, got.Columns); diff != "" {
		t.Errorf("cột (-muốn +được):\n%s", diff)
	}
}

// chart là bảng chéo: dòng theo số sự kiện của over, cột theo số sự kiện của by.
func TestRun_Chart(t *testing.T) {
	t.Parallel()
	checkCommands(t, traffic(), []commandCase{
		{"một cột", "* | chart count over user.name", "user.name count", []string{"root|3", "admin|2"}},
		{
			"bảng chéo", "* | chart count over user.name by src_endpoint.ip", "user.name 10.0.0.7 45.9.1.2 9.9.9.9",
			[]string{"root|1|2|0", "admin|1|0|1"},
		},
		{
			"phép khác count: ô trống là thiếu", "* | chart max(src_endpoint.port) over user.name by source_id",
			"user.name bastion web-01",
			[]string{"root|10|30", "admin|20|"},
		},
		{
			"lọc theo cột over", "* | chart count over user.name by source_id | where user.name=admin",
			"user.name bastion web-01",
			[]string{"admin|2|0"},
		},
	})
}

// Quá trần nhóm: giữ các nhóm có khoá nhỏ nhất với số đúng tuyệt đối, dù dòng tới theo thứ tự nào (ADR-0036).
func TestRun_GroupCapKeepsSmallestKeys_INV10(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(21, 10)) //nolint:gosec // G404: dữ liệu test, hạt cố định để chạy lại ra cùng ca
	for range 200 {
		var rows []query.Row
		want := map[string]int{}
		for n := range 40 {
			name := fmt.Sprintf("u%02d", rng.IntN(12))
			rows = append(rows, ev(n+1, n, values{query.FieldUserName: name}))
			want[name]++
		}
		rng.Shuffle(len(rows), func(i, j int) { rows[i], rows[j] = rows[j], rows[i] })
		got := table(t, "* | stats count by user.name", rows, func(l *query.Limits) { l.Groups = 3 })
		names := slices.Sorted(maps.Keys(want))
		if len(names) <= 3 {
			continue
		}
		kept := map[string]string{}
		for _, row := range got.Rows {
			kept[row[0]] = row[1]
		}
		expected := map[string]string{}
		for _, name := range names[:3] {
			expected[name] = strconv.Itoa(want[name])
		}
		if diff := cmp.Diff(expected, kept); diff != "" || !got.Partial {
			t.Fatalf("Partial=%v (-muốn +được):\n%s", got.Partial, diff)
		}
	}
}

// Sau một kết quả bị cắt, xếp hạng, gom và pivot là lỗi; where, table đi tiếp và mang cờ.
func TestRun_TruncatedThenRanked_INV10(t *testing.T) {
	t.Parallel()
	two := func(l *query.Limits) { l.Groups = 2 }
	for _, src := range []string{
		"* | stats count by user.name, src_endpoint.ip | sort -count",
		"* | stats count by user.name, src_endpoint.ip | head 1",
		"* | stats count by user.name, src_endpoint.ip | tail 1",
		"* | top src_endpoint.ip",
		"* | rare src_endpoint.ip",
		"* | chart count over src_endpoint.ip by user.name",
		"* | timechart span=10s count by user.name",
	} {
		t.Run(src, func(t *testing.T) {
			t.Parallel()
			_, err := inRange(t, src, traffic(), t0, time.Minute, "", two)
			var le *query.LimitError
			if !errors.As(err, &le) || le.Limit != query.LimitGroups {
				t.Errorf("Run = %v, muốn *LimitError{groups}", err)
			}
		})
	}
	t.Run("where và table đi tiếp", func(t *testing.T) {
		t.Parallel()
		got := table(t, "* | stats count by user.name, src_endpoint.ip | where count>0 | table user.name", traffic(), two)
		if !slices.Equal(got.Flags, []string{query.FlagGroups}) || len(got.Rows) != 2 {
			t.Errorf("Run = %+v, muốn 2 dòng, cờ groups", got)
		}
	})
}

// values giữ 100 giá trị nhỏ nhất; hơn thì có cờ, và xếp hạng tiếp là lỗi.
func TestRun_ValuesCap_INV10(t *testing.T) {
	t.Parallel()
	var rows []query.Row
	for i := range 101 {
		rows = append(rows, ev(i+1, i%60, values{query.FieldUserName: fmt.Sprintf("u%03d", 100-i)}))
	}
	got := table(t, "* | stats values(user.name)", rows)
	list := strings.Split(got.Rows[0][0], ",")
	if len(list) != 100 || list[0] != "u000" || list[99] != "u099" || !slices.Equal(got.Flags, []string{query.FlagValues}) {
		t.Errorf("%d giá trị, đầu %s, cuối %s, cờ %v; muốn 100, u000, u099, values", len(list), list[0], list[len(list)-1], got.Flags)
	}
	_, err := run(t, "* | stats values(user.name) | sort values_user_name", query.Store{Scanner: &memStore{rows: rows}})
	var le *query.LimitError
	if !errors.As(err, &le) || le.Limit != query.LimitGroups {
		t.Errorf("Run = %v, muốn *LimitError{groups}", err)
	}
}

// Trạng thái gom quá 16 lần trần byte, hay quá 10.000 ô thời gian, là lỗi có tên trần, không ra số.
func TestRun_GatherLimits_INV10(t *testing.T) {
	t.Parallel()
	var rows []query.Row
	for i := range 100 {
		rows = append(rows, ev(i+1, i%60, values{query.FieldSrcPort: strconv.Itoa(i + 1), query.FieldUserName: strings.Repeat("x", 100) + strconv.Itoa(i)}))
	}
	small := func(l *query.Limits) { l.ListBytes = 512 }
	for _, src := range []string{
		"* | stats count by user.name",
		"* | stats values(user.name)",
		"* | stats p95(src_endpoint.port), p50(src_endpoint.port), p99(src_endpoint.port), p99(src_endpoint.port) as a, p95(src_endpoint.port) as b, p50(src_endpoint.port) as c, p50(src_endpoint.port) as d, p50(src_endpoint.port) as e, p50(src_endpoint.port) as f, p50(src_endpoint.port) as g, p50(src_endpoint.port) as h",
		"* | stats dc(user.name), dc(src_endpoint.port)",
	} {
		t.Run(src, func(t *testing.T) {
			t.Parallel()
			_, err := run(t, src, query.Store{Scanner: &memStore{rows: rows}}, small)
			var le *query.LimitError
			if !errors.As(err, &le) || le.Limit != query.LimitMemory {
				t.Errorf("Run = %v, muốn *LimitError{memory}", err)
			}
		})
	}
	t.Run("quá 10.000 ô", func(t *testing.T) {
		t.Parallel()
		_, err := inRange(t, "* | timechart span=1s count", nil, t0, 3*time.Hour, "")
		var le *query.LimitError
		if !errors.As(err, &le) || le.Limit != query.LimitBuckets {
			t.Errorf("Run = %v, muốn *LimitError{buckets}", err)
		}
	})
}

// Lỗi biên dịch của lệnh gom và bin.
func TestCompile_GatherErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, src string
		pos       int
		msg, hint string
	}{
		{"phép thiếu trường", "* | stats sum", 13, "expected ( after sum", "sum(field)"},
		{"count(eval) không phải điều kiện", "* | stats count(eval(user.name))", 21, "takes a condition", ""},
		{"count(eval) thiếu ngoặc", "* | stats count(eval(status_id=2)", 33, "expected ) after count", ""},
		{"hai cột trùng tên", "* | stats count, count", 17, "clashes", "as"},
		{"dc trùng tên đặt", "* | stats dc(user.name) as x, sum(status_id) as x", 48, "clashes", ""},
		{"trường sau by trùng percent", "* | rex \"(?P<percent>x)\" | top percent", 31, "clashes", ""},
		{"top không trường", "* | top", 7, "expected a field after top", ""},
		{"top 0", "* | top 0 user.name", 8, "between 1 and 10000", ""},
		{"stats theo time", "* | stats count by time", 19, "bin or timechart", ""},
		{"bin thiếu span", "* | bin time", 8, "bin needs span=", "span=5m"},
		{"bin chữ", "* | bin span=5 user.name", 15, "time and number fields", ""},
		{"bin số với span giờ", "* | bin span=5m src_endpoint.port", 13, "positive number", ""},
		{"bin giờ hai lần", "* | bin span=5m time | bin span=1h time", 35, "already binned", ""},
		{"span 2 ngày", "* | timechart span=2d count", 19, "1d or 7d", ""},
		{"span 0", "* | timechart span=0s count", 19, "30s, 5m", ""},
		{"span chữ", "* | timechart span=abc count", 19, "30s, 5m", ""},
		{"limit quá lớn", "* | timechart count by user.name limit=49", 39, "between 1 and 48", ""},
		{"chart thiếu over", "* | chart count by user.name", 16, "expected over", ""},
		{"chart by trùng over", "* | chart count over user.name by user.name", 34, "listed twice", ""},
		{"table sau đường", "* | timechart count by user.name | table time", 35, "cannot follow timechart with series columns", "without by"},
		{"eval sau đường", "* | chart count over user.name by source_id | eval a=1", 46, "cannot follow chart with series columns", ""},
		{"gọi tên đường", "* | timechart count by user.name | where root>1", 41, "not a known column after timechart", "series columns"},
		{"sau top không còn trường", "* | top user.name | where raw_data=x", 26, "not available after top", "user.name, count, percent"},
		{"values trên time", "* | stats values(nope)", 17, "unknown field", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			se := syntaxError(t, tc.src)
			if se.Pos != tc.pos || !strings.Contains(se.Msg, tc.msg) || !strings.Contains(se.Hint, tc.hint) {
				t.Errorf("%s: Pos=%d Msg=%q Hint=%q; muốn Pos=%d, Msg chứa %q, Hint chứa %q",
					tc.src, se.Pos, se.Msg, se.Hint, tc.pos, tc.msg, tc.hint)
			}
		})
	}
}

// Cột do câu tạo có cả số lẫn chữ vẫn xếp theo một thứ tự: số trước, rồi chữ theo byte.
func TestRun_MixedKeysOrder(t *testing.T) {
	t.Parallel()
	var rows []query.Row
	for i, v := range []string{"9", "5x", "10", ""} {
		rows = append(rows, ev(i+1, i, values{query.FieldUserName: v}))
	}
	checkCommands(t, rows, []commandCase{
		{"số trước chữ", `* | eval k=user.name | stats count by k`, "k count", []string{"|1", "9|1", "10|1", "5x|1"}},
	})
}
