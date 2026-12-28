package query_test

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/query"
)

// mixed là bốn sự kiện đủ loại giá trị cho các lệnh trên từng dòng: có trường thiếu, chữ hoa chữ thường, IPv6, hai
// nguồn, và sự kiện 1 bị gửi hai lần.
func mixed() []query.Row {
	return []query.Row{
		ev(1, 0, values{query.FieldUserName: "root", query.FieldSrcIP: "45.9.1.2", query.FieldSrcPort: "10", query.FieldRawData: "Failed password for root port 4022"}),
		ev(2, 5, values{query.FieldUserName: "admin", query.FieldSrcIP: "10.0.0.7", query.FieldSrcPort: "9", query.FieldRawData: "Accepted Port 22", query.FieldSourceID: "web-01"}),
		ev(3, 7, values{query.FieldUserName: "Root", query.FieldSrcIP: "::1", query.FieldRawData: "no number here"}),
		ev(4, 9, values{query.FieldSrcIP: "9.9.9.9", query.FieldRawData: "closed port 22", query.FieldUnmapped: `{"tag":"b"}`}),
		ev(1, 0, values{query.FieldUserName: "root", query.FieldSrcIP: "45.9.1.2", query.FieldSrcPort: "10", query.FieldRawData: "Failed password for root port 4022"}),
	}
}

// commandCase là một câu, các cột nó trả và các dòng, mỗi dòng viết các ô nối bằng "|".
type commandCase struct {
	name, src string
	columns   string
	rows      []string
}

// joined viết mỗi dòng của bảng thành một chuỗi, để bảng ca đọc được trên một hàng.
func joined(rows [][]string) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = strings.Join(r, "|")
	}
	return out
}

// checkCommands chạy mỗi câu trên rows và so cột, dòng.
func checkCommands(t *testing.T, rows []query.Row, cases []commandCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := table(t, tc.src, rows)
			if diff := cmp.Diff(tc.columns, strings.Join(got.Columns, " ")); diff != "" {
				t.Errorf("%s: cột khác (-muốn +được):\n%s", tc.src, diff)
			}
			if diff := cmp.Diff(tc.rows, joined(got.Rows)); diff != "" {
				t.Errorf("%s: dòng khác (-muốn +được):\n%s", tc.src, diff)
			}
			if got.Partial {
				t.Errorf("%s: có cờ %v, muốn đủ", tc.src, got.Flags)
			}
		})
	}
}

// Mỗi lệnh chọn cột cho một ca đường thường; lệnh sau thấy tên mới và giá trị cũ.
func TestRun_Columns(t *testing.T) {
	t.Parallel()
	checkCommands(t, mixed(), []commandCase{
		{
			"table giữ đúng thứ tự viết", "* | table src_endpoint.port, user.name", "src_endpoint.port user.name",
			[]string{"|", "|Root", "9|admin", "10|root"},
		},
		{
			"table lấy cột ngoài mặc định", "* | table unmapped.tag, dst_endpoint.ip, source_id", "unmapped.tag dst_endpoint.ip source_id",
			[]string{"b||bastion", "||bastion", "||web-01", "||bastion"},
		},
		{"fields giữ", "* | fields user.name", "user.name", []string{"", "Root", "admin", "root"}},
		{
			"fields bỏ", "* | fields - time, event_id, class_uid, src_endpoint.ip, raw_data", "source_id user.name",
			[]string{"bastion|", "bastion|Root", "web-01|admin", "bastion|root"},
		},
		{
			"fields bỏ viết liền", "* | fields -time, -event_id, -class_uid, -src_endpoint.ip, -raw_data", "source_id user.name",
			[]string{"bastion|", "bastion|Root", "web-01|admin", "bastion|root"},
		},
		{
			"rename giữ chỗ", "* | fields user.name, source_id | rename user.name as ai", "ai source_id",
			[]string{"|bastion", "Root|bastion", "admin|web-01", "root|bastion"},
		},
		{
			"rename cột ngoài bảng thì thêm cuối", "* | fields - time, event_id, class_uid, user.name, src_endpoint.ip, raw_data | rename dst_endpoint.ip as dich",
			"source_id dich",
			[]string{"bastion|", "bastion|", "web-01|", "bastion|"},
		},
		{"lọc theo tên mới", `* | rename user.name as ai | where ai=admin | table ai, source_id`, "ai source_id", []string{"admin|web-01"}},
		{"rex không phân biệt hoa thường", `* | rex "port (?P<cong>\d+)" | table cong`, "cong", []string{"22", "", "22", "4022"}},
		{
			"rex trên trường khác, nhiều nhóm", `* | rex field=user.name "^(?P<dau>.)(?P<duoi>.*)$" | table dau, duoi`, "dau duoi",
			[]string{"|", "R|oot", "a|dmin", "r|oot"},
		},
		{"cột bỏ rồi tạo lại", `* | eval a=1 | fields - a | eval a=2 | table a`, "a", []string{"2", "2", "2", "2"}},
		{"cột đổi tên rồi tạo lại", `* | eval a=1 | rename a as b | eval a=2 | table a, b`, "a b", []string{"2|1", "2|1", "2|1", "2|1"}},
		{
			"rex không khớp xoá giá trị cũ của ô", `* | eval a="cu" | fields - a | rex "port (?P<a>\d+)" | table a`, "a",
			[]string{"22", "", "22", "4022"},
		},
	})
}

// Sắp xếp: thiếu cuối cả hai chiều, số trước chữ, IP theo 16 byte, hết khoá thì theo thứ tự mặc định.
func TestRun_Sort(t *testing.T) {
	t.Parallel()
	checkCommands(t, mixed(), []commandCase{
		{
			"IP theo byte", "* | sort src_endpoint.ip | table src_endpoint.ip", "src_endpoint.ip",
			[]string{"::1", "9.9.9.9", "10.0.0.7", "45.9.1.2"},
		},
		{"số giảm, thiếu cuối", "* | sort -src_endpoint.port | table src_endpoint.port", "src_endpoint.port", []string{"10", "9", "", ""}},
		{"số tăng, thiếu cuối", "* | sort +src_endpoint.port | table src_endpoint.port", "src_endpoint.port", []string{"9", "10", "", ""}},
		{"chữ: hạ A–Z rồi theo byte", "* | sort user.name | table user.name", "user.name", []string{"admin", "Root", "root", ""}},
		{"chữ giảm", "* | sort - user.name | table user.name", "user.name", []string{"root", "Root", "admin", ""}},
		{
			"hai khoá", `* | eval c=if(isnull(src_endpoint.port), "khong", "co") | sort c, -source_id | table c, source_id`, "c source_id",
			[]string{"co|web-01", "co|bastion", "khong|bastion", "khong|bastion"},
		},
		{
			"bằng nhau thì mới trước", `* | eval k=1 | sort k | table event_id`, "event_id",
			[]string{id(4), id(3), id(2), id(1)},
		},
		{
			"sau một sort khác vẫn phân thắng bằng thứ tự mặc định", `* | sort user.name | eval k=1 | sort -k | table event_id`, "event_id",
			[]string{id(4), id(3), id(2), id(1)},
		},
		{"sort N", "* | sort 2 user.name | table user.name", "user.name", []string{"admin", "Root"}},
		{"theo giờ tăng", "* | sort time | table event_id", "event_id", []string{id(1), id(2), id(3), id(4)}},
		{
			"cột đổi tên vẫn sắp như trường gốc", "* | rename src_endpoint.ip as ip | sort ip | table ip", "ip",
			[]string{"::1", "9.9.9.9", "10.0.0.7", "45.9.1.2"},
		},
	})
}

// id viết event_id của sự kiện số n như ev đặt.
func id(n int) string { return fmt.Sprintf("%032x", n) }

// Số, chữ và thiếu trong cùng một cột: số trước chữ ở cả hai chiều, mỗi nhóm đảo theo chiều.
func TestRun_SortMixedValues(t *testing.T) {
	t.Parallel()
	var rows []query.Row
	for i, v := range []string{"b", "10", "2", "", "A"} {
		rows = append(rows, ev(i+1, i, values{query.FieldUserName: v}))
	}
	checkCommands(t, rows, []commandCase{
		{"tăng", "* | sort user.name | table user.name", "user.name", []string{"2", "10", "A", "b", ""}},
		{"giảm", "* | sort -user.name | table user.name", "user.name", []string{"10", "2", "b", "A", ""}},
	})
}

// head, tail, dedup làm trên thứ tự đang có.
func TestRun_HeadTailDedup(t *testing.T) {
	t.Parallel()
	checkCommands(t, mixed(), []commandCase{
		{"head", "* | head 2 | table event_id", "event_id", []string{id(4), id(3)}},
		{"tail", "* | tail 2 | table event_id", "event_id", []string{id(2), id(1)}},
		{"head mặc định 10", "* | head | table event_id", "event_id", []string{id(4), id(3), id(2), id(1)}},
		{"tail sau sort", "* | sort user.name | tail 2 | table user.name", "user.name", []string{"root", ""}},
		{
			"dedup giữ dòng đầu", "* | dedup source_id | table source_id, event_id", "source_id event_id",
			[]string{"bastion|" + id(4), "web-01|" + id(2)},
		},
		{
			"thiếu là một giá trị", "* | dedup src_endpoint.port | table src_endpoint.port, event_id", "src_endpoint.port event_id",
			[]string{"|" + id(4), "9|" + id(2), "10|" + id(1)},
		},
		{
			"dedup hai trường", `* | rex "port (?P<cong>\d+)" | dedup cong, source_id | table cong, source_id`, "cong source_id",
			[]string{"22|bastion", "|bastion", "22|web-01", "4022|bastion"},
		},
		{
			"dedup sau sort giữ theo thứ tự mới", "* | sort time | dedup source_id | table source_id, event_id", "source_id event_id",
			[]string{"bastion|" + id(1), "web-01|" + id(2)},
		},
		{
			"câu kiểm nhanh của ticket", `* | rex field=raw_data "port (?P<cong>\d+)" | dedup cong | sort -time | head 5 | table source_id, cong`,
			"source_id cong",
			[]string{"bastion|22", "bastion|", "bastion|4022"},
		},
	})
}

// Lệnh trước stats thì stats chỉ đếm dòng còn lại, mỗi sự kiện một lần dù kho đưa hai bản.
func TestRun_CommandsThenStats_INV08(t *testing.T) {
	t.Parallel()
	checkCommands(t, mixed(), []commandCase{
		{"head rồi đếm", "* | head 2 | stats count() as n", "n", []string{"2"}},
		{"tail rồi đếm", "* | tail 2 | stats count() as n by source_id", "source_id n", []string{"bastion|1", "web-01|1"}},
		{"bản trùng chỉ một lần", "* | head 100 | stats count() as n", "n", []string{"4"}},
		{
			"dedup rồi đếm", `* | rex "port (?P<cong>\d+)" | dedup cong | stats count() as n by cong`, "cong n",
			[]string{"|1", "22|1", "4022|1"},
		},
		{"rename rồi gom", "* | rename user.name as ai | stats count() by ai | where ai=admin", "ai count", []string{"admin|1"}},
		{"table rồi gom", "* | table source_id | stats count() as n by source_id", "source_id n", []string{"bastion|3", "web-01|1"}},
	})
}

// Lệnh sau stats làm trên bảng của stats; bằng chứng đi theo đúng dòng của nó.
func TestRun_CommandsAfterStats(t *testing.T) {
	t.Parallel()
	checkCommands(t, mixed(), []commandCase{
		{
			"sort rồi head", "* | stats count() by user.name | sort user.name | head 2", "user.name count",
			[]string{"admin|1", "Root|1"},
		},
		{
			"rename và table", "* | stats count() as n by source_id | rename n as so_lan | table so_lan, source_id", "so_lan source_id",
			[]string{"3|bastion", "1|web-01"},
		},
		{"tail", "* | stats count() as n by source_id | tail 1", "source_id n", []string{"web-01|1"}},
		{"dedup", "* | stats count() by user.name | dedup count", "user.name count", []string{"|1"}},
		{
			"rex trên cột", `* | stats count() by source_id | rex field=source_id "-(?P<so>\d+)" | table source_id, so`, "source_id so",
			[]string{"bastion|", "web-01|01"},
		},
	})

	got := table(t, "* | stats count() as n by source_id | sort n", mixed())
	if len(got.Rows) != 2 || got.Rows[0][0] != "web-01" || len(got.Evidence) != 2 ||
		!slices.Equal(got.Evidence[0].Sources, []string{"web-01"}) || got.Evidence[1].Events != 3 {
		t.Errorf("sau sort: dòng %v, bằng chứng %+v: phải đi cùng nhau", got.Rows, got.Evidence)
	}
}

// ports dựng n sự kiện với cổng 1..n, sự kiện mang cổng lớn nhất là cũ nhất nên nằm ở cuối lượt đọc.
func ports(n int) []query.Row {
	rows := make([]query.Row, n)
	for i := range rows {
		rows[i] = ev(i+1, 0, values{query.FieldSrcPort: strconv.Itoa(n - i)})
		rows[i].Time = t0.Add(0)
	}
	return rows
}

// sort không nêu N giữ 10.000 dòng đầu bảng và gắn cờ; thứ sau nó mà đếm thì lỗi, không ra số thiếu.
func TestRun_SortCap_INV10(t *testing.T) {
	t.Parallel()
	rows := ports(10_001)
	wide := func(l *query.Limits) { l.ListRows = 20_000 }
	got := table(t, "* | sort -src_endpoint.port | table src_endpoint.port", rows, wide)
	if len(got.Rows) != 10_000 || got.Rows[0][0] != "10001" || got.Rows[9_999][0] != "2" || !slices.Equal(got.Flags, []string{query.FlagSort}) {
		t.Errorf("%d dòng, đầu %v, cuối %v, cờ %v; muốn 10000 dòng từ 10001 xuống 2, cờ sort", len(got.Rows), got.Rows[0], got.Rows[len(got.Rows)-1], got.Flags)
	}
	// Nêu N thì người viết muốn đúng N dòng: không có cờ.
	got = table(t, "* | sort 3 -src_endpoint.port | table src_endpoint.port", rows, wide)
	if diff := cmp.Diff([]string{"10001", "10000", "9999"}, joined(got.Rows)); diff != "" || got.Partial {
		t.Errorf("sort 3: cờ %v (-muốn +được):\n%s", got.Flags, diff)
	}
	// head lấy ít hơn số sort giữ thì kết quả đúng tuyệt đối: không cờ, và đếm được.
	got = table(t, "* | sort src_endpoint.port | head 2 | table src_endpoint.port", rows, wide)
	if diff := cmp.Diff([]string{"1", "2"}, joined(got.Rows)); diff != "" || got.Partial {
		t.Errorf("sort rồi head: cờ %v (-muốn +được):\n%s", got.Flags, diff)
	}
	got = table(t, "* | sort src_endpoint.port | head 10000 | stats count() as n", rows)
	if diff := cmp.Diff([]string{"10000"}, joined(got.Rows)); diff != "" || got.Partial {
		t.Errorf("đếm sau head: cờ %v (-muốn +được):\n%s", got.Flags, diff)
	}
	_, err := run(t, "* | sort src_endpoint.port | stats count()", query.Store{Scanner: &memStore{rows: rows}})
	var limit *query.LimitError
	if !errors.As(err, &limit) || limit.Limit != query.LimitRows {
		t.Errorf("stats sau sort bị cắt: %v, muốn lỗi trần dòng", err)
	}
}

// Lệnh giữ dòng cũng bị chặn theo byte: giữ ít dòng hơn, vẫn đúng đầu bảng (hay đúng đuôi), và gắn cờ.
func TestRun_BufferBytes_INV10(t *testing.T) {
	t.Parallel()
	var rows []query.Row
	for i := range 20 {
		rows = append(rows, ev(i+1, i, values{query.FieldSrcPort: strconv.Itoa(i + 1), query.FieldRawData: strings.Repeat("x", 1000)}))
	}
	small := func(l *query.Limits) { l.ListBytes = 1000 } // lệnh giữ dòng được 4 × 1000 byte: chừng ba dòng
	for _, tc := range []struct{ src, first string }{
		{"* | sort -src_endpoint.port | table src_endpoint.port", "20"},
		{"* | sort src_endpoint.port | table src_endpoint.port", "1"},
		{"* | tail 10 | table src_endpoint.port", ""},
	} {
		got := table(t, tc.src, rows, small)
		if len(got.Rows) == 0 || len(got.Rows) >= 10 || !slices.Contains(got.Flags, query.FlagStoredBytes) {
			t.Errorf("%s: %d dòng, cờ %v; muốn ít dòng hơn và cờ stored-bytes", tc.src, len(got.Rows), got.Flags)
			continue
		}
		if tc.first != "" && got.Rows[0][0] != tc.first {
			t.Errorf("%s: dòng đầu %q, muốn %q", tc.src, got.Rows[0][0], tc.first)
		}
		if tc.first == "" && got.Rows[len(got.Rows)-1][0] != "1" {
			t.Errorf("%s: dòng cuối %q, muốn đuôi là dòng cũ nhất", tc.src, got.Rows[len(got.Rows)-1][0])
		}
	}
}

// head dừng việc đọc kho khi đã đủ, không đọc hết khoảng.
func TestRun_HeadStopsReading(t *testing.T) {
	t.Parallel()
	store := &memStore{rows: ports(500)}
	got, err := run(t, "* | head 3", query.Store{Scanner: store})
	if err != nil || len(got.Rows) != 3 || got.Partial {
		t.Fatalf("head 3: %d dòng, cờ %v, %v", len(got.Rows), got.Flags, err)
	}
	if store.yielded > 4 || !store.closed {
		t.Errorf("kho đưa %d dòng, đóng %v; muốn dừng ngay khi đủ", store.yielded, store.closed)
	}
}

// Kho phải được hỏi đúng những cột mà lệnh đọc, kể cả khi cột đó không có trong bảng kết quả.
func TestRun_FieldsOfCommands(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		src  string
		want []query.Field
	}{
		{"* | table dst_endpoint.port", []query.Field{query.FieldDstPort, query.FieldSourceID, query.FieldEventID}},
		{"* | sort dst_endpoint.ip | table user.name", []query.Field{query.FieldDstIP, query.FieldUserName, query.FieldSourceID, query.FieldEventID}},
		{"* | dedup process.name | table user.name", []query.Field{query.FieldUserName, query.FieldProcessName, query.FieldSourceID, query.FieldEventID}},
		{`* | rex field=process.cmd_line "(?P<a>x)" | table a`, []query.Field{query.FieldProcessCmdLine, query.FieldSourceID, query.FieldEventID}},
		{"* | table unmapped.k", []query.Field{query.FieldSourceID, query.FieldEventID, query.FieldUnmapped}},
	} {
		store := &memStore{}
		if _, err := run(t, tc.src, query.Store{Scanner: store}); err != nil {
			t.Fatalf("%s: %v", tc.src, err)
		}
		slices.Sort(tc.want)
		if diff := cmp.Diff(tc.want, store.got.Fields); diff != "" {
			t.Errorf("%s: cột hỏi kho khác (-muốn +được):\n%s", tc.src, diff)
		}
	}
}

// Câu sai bị từ chối lúc biên dịch, kèm vị trí và cách viết đúng.
func TestCompile_CommandErrors(t *testing.T) {
	t.Parallel()
	long := "*" + strings.Repeat(" | head", 26)
	for _, tc := range []struct{ name, src, msg string }{
		{"table thiếu trường", "* | table", "expected a field after table"},
		{"table thiếu phẩy", "* | table user.name source_id", "expected | or end of query"},
		{"trường lạ", "* | table user.nam", `unknown field "user.nam"`},
		{"trùng trong table", "* | table user.name, user.name", "user.name is listed twice"},
		{"đã bị table bỏ", "* | table user.name | where source_id=a", "source_id is not available after table"},
		{"đã bị table bỏ, trong biểu thức", "* | table user.name | eval a=time", "time is not available after table"},
		{"đã bị fields bỏ", "* | fields - user.name | sort user.name", "user.name was removed by fields"},
		{"đã bị rename đổi", "* | rename user.name as u | stats count() by user.name", "user.name was removed by rename"},
		{"bỏ hết cột", "* | fields user.name | fields - user.name", "fields would leave no column"},
		{"rename thiếu as", "* | rename user.name u", "expected as"},
		{"rename sang trường sự kiện", "* | rename user.name as source_id", "source_id is an event field"},
		{"rename sang cột đang có", "* | eval a=1 | rename user.name as a", "a is already a column"},
		{"rename tên xấu", "* | rename user.name as U", "not a valid column name"},
		{"rex không có nhóm", `* | rex "port \d+"`, "rex needs a named group"},
		{"rex nhóm trùng cột", `* | rex "(?P<a>x)" | rex "(?P<a>y)"`, "a is already a column"},
		{"rex nhóm trùng trường", `* | rex "(?P<parser>x)"`, "parser is an event field"},
		{"rex mẫu không ngoặc", `* | rex port`, "quote the regular expression"},
		{"rex mẫu hỏng", `* | rex "(?P<a>"`, "invalid regular expression"},
		{"rex mẫu quá lớn", `* | rex "(?P<a>(abcdefghij){300})"`, "too large"},
		{"sort thiếu trường", "* | sort", "expected a field after sort"},
		{"sort 0", "* | sort 0 user.name", "from 1 to 10000"},
		{"sort quá trần", "* | sort 10001 user.name", "from 1 to 10000"},
		{"sort quá nhiều khoá", "* | sort user.name, source_id, class_uid, parser, raw_data", "more than 4 sort keys"},
		{"head quá trần", "* | head 10001", "from 1 to 10000"},
		{"head không phải số", "* | head user.name", "head takes a number"},
		{"head số âm", "* | head -5", "head takes a number"},
		{"dedup thiếu trường", "* | dedup", "expected a field after dedup"},
		{"lệnh của Splunk", `* | regex user.name="x"`, `unknown command "regex"`},
		{"lệnh giai đoạn sau", "* | eventstats count()", `unknown command "eventstats"`},
		{"gom theo giờ", "* | stats count() by time", "group by time"},
		{"gom theo giờ đã đổi tên", "* | rename time as t | stats count() by t", "group by time"},
		{"lọc theo giờ", "* | where time=x", "time is not a filter field"},
		{"quá 25 lệnh", long, "more than 25 commands"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := query.Compile(tc.src)
			var se *query.SyntaxError
			if !errors.As(err, &se) || !strings.Contains(se.Msg, tc.msg) {
				t.Errorf("Compile(%q) = %v, muốn lỗi có %q", tc.src, err, tc.msg)
			}
		})
	}
}

// Lệnh của công cụ khác bị từ chối kèm cách viết ở đây.
func TestCompile_CommandHints(t *testing.T) {
	t.Parallel()
	for src, hint := range map[string]string{
		`* | regex raw_data="x"`: "where field =~",
		"* | search root":        "before the first |",
		"* | uniq":               "dedup",
		"* | limit 5":            "head",
		"* | eventstats count()": "phase 6",
		"* | lookup x":           "phase 3B",
		"* | frobnicate":         "the commands are",
	} {
		_, err := query.Compile(src)
		var se *query.SyntaxError
		if !errors.As(err, &se) || !strings.Contains(se.Hint, hint) {
			t.Errorf("Compile(%q) = %v, muốn gợi ý có %q", src, err, hint)
		}
	}
}

// Kho chỉ được cắt ở số dòng của kết quả khi không lệnh nào còn bỏ dòng hay cần xem cả tập; cắt sớm hơn là trả thiếu.
func TestRun_ScanMax_INV08(t *testing.T) {
	t.Parallel()
	l := query.DefaultLimits()
	for _, tc := range []struct {
		src  string
		want int
	}{
		// Đợt đầu là số cần cộng 10% và 100. Lệnh bỏ dòng cũng đọc từng đợt, thiếu thì hỏi thêm.
		{"*", 211},
		{`* | eval a=1 | rex "(?P<b>x)" | rename a as c | head 5 | table c, b`, 105},
		{"* | dedup user.name", 211},
		{"* | eval a=1 | where a=1", 211},
		// tail, và sort mà kho không xếp hộ, phải thấy cả khoảng.
		{"* | sort time", l.ScanRows + 1},
		{"* | tail", l.ScanRows + 1},
	} {
		store := &memStore{}
		if _, err := run(t, tc.src, query.Store{Scanner: store}); err != nil {
			t.Fatalf("%s: %v", tc.src, err)
		}
		if store.got.Max != tc.want {
			t.Errorf("%s: kho được cắt ở %d dòng, muốn %d", tc.src, store.got.Max, tc.want)
		}
	}
}

// dedup so từng giá trị, không so chuỗi ghép: ("a","bc") khác ("ab","c").
func TestRun_DedupKeepsValueBoundaries(t *testing.T) {
	t.Parallel()
	rows := []query.Row{
		ev(1, 0, values{query.FieldUserName: "a", query.FieldProcessName: "bc"}),
		ev(2, 1, values{query.FieldUserName: "ab", query.FieldProcessName: "c"}),
	}
	got := table(t, "* | dedup user.name, process.name | table user.name", rows)
	if diff := cmp.Diff([]string{"ab", "a"}, joined(got.Rows)); diff != "" {
		t.Errorf("(-muốn +được):\n%s", diff)
	}
}
