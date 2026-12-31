package storage

import (
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/query"
)

// mustCompile biên dịch một câu của test.
func mustCompile(t *testing.T, src string) *query.Plan {
	t.Helper()
	p, err := query.Compile(src)
	if err != nil {
		t.Fatalf("Compile(%q): %v", src, err)
	}
	return p
}

// Bảng ở LLD 08 mục 3.8: mỗi nút cho SQL gì và đúng tới đâu. Sai ở đây là trả thiếu (một NOT quanh nút không đúng
// hẳn) hay LIMIT của câu gom cắt trước khi Go lọc (INV-08).
func TestCondition_INV08(t *testing.T) {
	t.Parallel()
	const token = "hasToken(lower(raw_data), lower({p0:String}))"
	for _, tc := range []struct {
		src, sql string
		level    precision
	}{
		{"*", "", exact},
		{"user.name=Root", "lower(user_name) = lower({p0:String})", exact},
		{`user.name=""`, "lower(user_name) = lower({p0:String})", exact},
		{"user.name!=root", "NOT (lower(user_name) = lower({p0:String}))", exact},
		// Hằng là số: "007" phải khớp "7", mà so chữ thì không.
		{"user.name=7", "", wider},
		{"user.name!=7", "", wider},
		{"user.name>7", "", wider},
		{"class_uid=3002", "class_uid = {p0:Float64}", exact},
		{"class_uid!=3002", "NOT (class_uid = {p0:Float64})", exact},
		{"severity_id>=4", "severity_id >= {p0:Float64}", exact},
		// type_uid là UInt64: số quá 15 chữ số không phải "số" với query, nên không được hơn hằng nào.
		{"type_uid>300200", "(type_uid < 1000000000000000 AND type_uid > {p0:Float64})", exact},
		{"type_uid<=300200", "type_uid <= {p0:Float64}", exact},
		// Cổng và original_size: 0 là thiếu, không được khớp phép so số nào.
		{"src_endpoint.port<1024", "(src_port != 0 AND src_port < {p0:Float64})", exact},
		{"dst_endpoint.port=22", "(dst_port != 0 AND dst_port = {p0:Float64})", exact},
		{"original_size>100", "(original_size != 0 AND original_size > {p0:Float64})", exact},
		{`src_endpoint.port=""`, "src_port = 0", exact},
		{`original_size!=""`, "NOT (original_size = 0)", exact},
		{"src_endpoint.ip=45.9.1.2", "src_ip = toIPv6({p0:String})", exact},
		{`dst_endpoint.ip=""`, "dst_ip = toIPv6('::')", exact},
		{"event_id=000000000000000000000000000000ab", "event_id = unhex({p0:String})", exact},
		{"NOT status_id=2", "NOT (status_id = {p0:Float64})", exact},
		// Phủ định của "thừa" là "thiếu": NOT quanh nút gần đúng không đẩy gì.
		{"NOT user.name=7", "", wider},
		{"NOT (status_id=2 user.name=7)", "", wider},
		{"class_uid=1 status_id=2", "(class_uid = {p0:Float64} AND status_id = {p1:Float64})", exact},
		{"class_uid=1 user.name=7", "(class_uid = {p0:Float64})", wider},
		{"user.name=7 user.name=8", "", wider},
		{"class_uid=1 OR status_id=2", "(class_uid = {p0:Float64} OR status_id = {p1:Float64})", exact},
		// OR chỉ đẩy khi mọi nhánh đẩy được: bỏ một nhánh là trả thiếu.
		{"class_uid=1 OR user.name=7", "", wider},
		{"status_id=1 (class_uid=1 OR user.name=7)", "(status_id = {p0:Float64})", wider},
		// Nhánh đẩy được một phần vẫn là tập thừa, nên OR của nó vẫn đẩy được.
		{"(class_uid=1 user.name=7) OR status_id=2", "((class_uid = {p0:Float64}) OR status_id = {p1:Float64})", wider},
		// Trường động và hàm trong where chưa được đẩy: AND chỉ bỏ nhánh đó, OR và NOT bỏ cả.
		{"unmapped.a=1", "", wider},
		{"NOT unmapped.a=1", "", wider},
		{"class_uid=1 | where len(user.name)>3", "(class_uid = {p0:Float64})", wider},
		// Phép so của LLD 08 mục 3.5.
		{"user.name=*", "user_name != ''", exact},
		{"src_endpoint.port=*", "src_port != 0", exact},
		{"status_id=*", "1", exact},
		{"NOT src_endpoint.ip=*", "NOT (src_ip != toIPv6('::'))", exact},
		{"user.name IN (a, b)", "(lower(user_name) = lower({p0:String}) OR lower(user_name) = lower({p1:String}))", exact},
		{"user.name IN (a, 7)", "", wider},
		{"src_endpoint.ip=10.0.0.0/8", "(src_ip BETWEEN toIPv6({p0:String}) AND toIPv6({p1:String}) AND src_ip != toIPv6('::'))", exact},
		{"dst_endpoint.ip=2001:db8::/32", "(dst_ip BETWEEN toIPv6({p0:String}) AND toIPv6({p1:String}) AND dst_ip != toIPv6('::')" +
			" AND NOT (dst_ip BETWEEN toIPv6('::ffff:0.0.0.0') AND toIPv6('::ffff:255.255.255.255')))", exact},
		{"user.name CONTAINS ad", "(user_name != '' AND position(lower(user_name), lower({p0:String})) > 0)", exact},
		{"user.name STARTSWITH ad", "(user_name != '' AND startsWith(lower(user_name), lower({p0:String})))", exact},
		{"user.name ENDSWITH ad", "(user_name != '' AND endsWith(lower(user_name), lower({p0:String})))", exact},
		{"src_endpoint.ip CONTAINS 10", "", wider},
		{"user.name=web*", "(user_name != '' AND (lower(user_name) LIKE lower({p0:String}) OR NOT isValidUTF8(user_name)))", exactUTF8},
		{"NOT user.name=web*", "", wider},
		{`user.name=~"^ad"`, "(user_name != '' AND (match(lower(user_name), {p0:String}) OR NOT isValidUTF8(user_name)))", exactUTF8},
		{`user.name!~"^ad"`, "(user_name = '' OR NOT match(lower(user_name), {p0:String}) OR NOT isValidUTF8(user_name))", exactUTF8},
		{`NOT user.name!~"ad"`, "", wider},
		{`user.name=~"a\Bb"`, "", wider},
		{"root", token, exact},
		{"NOT root", "NOT (" + token + ")", exact},
		{`"failed password"`, "(" + token + " AND hasToken(lower(raw_data), lower({p1:String})) AND position(lower(raw_data), lower({p2:String})) > 0)", wider},
		{`NOT "failed password"`, "", wider},
		{"class_uid=1 ioc=1.2.3.4", "(class_uid = {p0:Float64} AND (src_ip = toIPv6({p1:String}) OR dst_ip = toIPv6({p2:String})))", exact},
		{"ioc=evilexample", "(lower(dns_query) = lower({p0:String}) OR hasToken(lower(raw_data), lower({p1:String})))", exact},
		{"class_uid=1 OR user.name CONTAINS x", "(class_uid = {p0:Float64} OR (user_name != '' AND position(lower(user_name), lower({p1:String})) > 0))", exact},
	} {
		var tr translator
		sql, level := tr.condition(mustCompile(t, tc.src).Filter)
		if sql != tc.sql || level != tc.level {
			t.Errorf("condition(%q) = %q, %v; muốn %q, %v", tc.src, sql, level, tc.sql, tc.level)
		}
	}
}

// Ký tự đại diện của câu thành của LIKE, còn "%", "_", "\" người viết gõ vẫn là chữ thường. Thoát thiếu "\" là SQL lọc
// hẹp hơn câu; thiếu "%" hay "_" chỉ làm nó rộng hơn nên bài so hai đường không thấy, phải đóng đinh ở đây.
func TestLikeEscape_INV08(t *testing.T) {
	t.Parallel()
	if got, want := likeEscape.Replace(`a_b%c\d*e?`), `a\_b\%c\\d%e_`; got != want {
		t.Errorf("likeEscape = %q, muốn %q", got, want)
	}
}

// Mỗi khoá kho nhận xếp cho đúng biểu thức ORDER BY; khoá không nhận thì query phải tự xếp.
func TestOrderBy_INV08(t *testing.T) {
	t.Parallel()
	number := "(match(user_name, '^-?[0-9]+([.][0-9]+)?$') AND length(replaceRegexpAll(user_name, '[^0-9]', '')) <= 15)"
	for _, tc := range []struct {
		field query.Field
		desc  bool
		want  string
	}{
		{query.FieldTime, false, "toStartOfHour(time) ASC, time ASC"},
		{query.FieldSrcPort, true, "src_port = 0, src_port DESC"},
		{query.FieldStatusID, false, "status_id ASC"},
		{query.FieldSrcIP, true, "src_ip = toIPv6('::'), src_ip DESC"},
		{query.FieldEventID, false, "event_id ASC"},
		{query.FieldUserName, true, "user_name = '', NOT " + number + ", toDecimal128OrZero(if(" + number + ", user_name, ''), 15) DESC" +
			", if(" + number + ", '', lower(user_name)) DESC, if(" + number + ", '', user_name) DESC"},
		{query.FieldTypeUID, false, ""},
		{query.FieldCount, false, ""},
		{query.FieldExtra, false, ""},
	} {
		got, ok := orderBy(query.SortKey{Field: tc.field, Desc: tc.desc})
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("orderBy(%v, %v) = %q, %v; muốn %q", tc.field, tc.desc, got, ok, tc.want)
		}
	}
}

// Mỗi trường của ngôn ngữ truy vấn phải có cột: thiếu một dòng là câu trên trường đó chạy vào SQL
// hỏng, chỉ thấy lúc người dùng gõ.
func TestColumns_EveryField(t *testing.T) {
	t.Parallel()
	for _, f := range append(query.Fields(), query.FieldUnmapped) {
		if columns[f] == "" {
			t.Errorf("trường %s không có cột", f)
		}
	}
}

// Câu quét luôn xếp mới trước và LIMIT theo Max, cả khi lọc gần đúng: người gọi hỏi lại hay báo lỗi khi thiếu. Kho
// không bỏ trùng (INV-08).
func TestScanSQL_OrderAndLimit_INV08(t *testing.T) {
	t.Parallel()
	from := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	plan := func(src string, order ...query.SortKey) query.ScanPlan {
		return query.ScanPlan{
			Filter: mustCompile(t, src).Filter, Range: query.TimeRange{From: from, To: from.Add(time.Hour)}, Sources: query.AllSources(),
			Fields: []query.Field{query.FieldSrcPort, query.FieldSrcIP, query.FieldUserName, query.FieldEventID}, Order: order, Max: 101,
		}
	}
	sql, _ := scanSQL(plan("status_id=2"))
	want := "SELECT time, toUInt64(src_port), src_ip, user_name, lower(hex(event_id)) FROM events" +
		" WHERE time >= {from:DateTime64(3, 'UTC')} AND toStartOfHour(time) >= toStartOfHour({from:DateTime64(3, 'UTC')})" +
		" AND time < {to:DateTime64(3, 'UTC')} AND toStartOfHour(time) <= toStartOfHour({to:DateTime64(3, 'UTC')})" +
		" AND status_id = {p0:Float64}" +
		" ORDER BY toStartOfHour(time) DESC, time DESC, event_id DESC, ingest_time DESC LIMIT {max:UInt64}" + listSettings
	if diff := cmp.Diff(want, sql); diff != "" {
		t.Errorf("SQL (-muốn +được):\n%s", diff)
	}
	sql, _ = scanSQL(plan("user.name=7", query.SortKey{Field: query.FieldSrcPort, Desc: true}))
	if !strings.HasSuffix(sql, " ORDER BY src_port = 0, src_port DESC, time DESC, event_id DESC, ingest_time DESC LIMIT {max:UInt64}"+listSettings) {
		t.Errorf("danh sách xếp theo cổng, lọc gần đúng: %s", sql)
	}
}

// Điều kiện nguồn đứng trong SQL của cả câu quét lẫn câu gom; tên nguồn đi bằng tham số, không ghép vào câu. Giá trị
// zero không đọc gì.
func TestSourcesCondition(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		sources query.Sources
		want    string
		never   string // chữ không được có trong câu; rỗng là không xét
	}{
		"mọi nguồn":      {sources: query.AllSources()},
		"trừ audit":      {sources: query.AllSources("audit"), want: "source_id NOT IN {p0:Array(String)}"},
		"chỉ bastion":    {sources: query.OnlySources([]string{"bastion"}), want: "source_id IN {p0:Array(String)}"},
		"zero, không gì": {sources: query.Sources{}, want: "source_id IN {p0:Array(String)}"},
		"chỉ bastion, bỏ tín hiệu": {
			sources: query.OnlySources([]string{"bastion"}).Without(query.FindingsSource),
			want:    "(source_id IN {p0:Array(String)} AND source_id != 'findings')",
			never:   "hasAll(",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			scan, _ := scanSQL(query.ScanPlan{Sources: tc.sources, Fields: []query.Field{query.FieldSourceID}})
			plan := aggPlan(t, "* | stats count")
			plan.Sources = tc.sources
			agg, ok := newAggQuery(plan, nil, false)
			if !ok {
				t.Fatal("câu gom không lọc bị từ chối")
			}
			for _, sql := range []string{scan, agg.sql} {
				if got := strings.Contains(sql, "source_id NOT IN ") || strings.Contains(sql, "source_id IN "); got != (tc.want != "") {
					t.Errorf("điều kiện nguồn trong SQL = %v: %s", got, sql)
				}
				if tc.never != "" && strings.Contains(sql, tc.never) {
					t.Errorf("SQL còn %q: %s", tc.never, sql)
				}
				if tc.want != "" && !strings.Contains(sql, tc.want) {
					t.Errorf("SQL thiếu %q: %s", tc.want, sql)
				}
			}
		})
	}
}

// aggPlan dựng kế hoạch gom của câu src trên một giờ, mọi nguồn, trần 10 nhóm.
func aggPlan(t *testing.T, src string) query.AggPlan {
	t.Helper()
	p := mustCompile(t, src)
	from := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	out := query.AggPlan{
		Filter: p.Filter, Range: query.TimeRange{From: from, To: from.Add(time.Hour)}, Sources: query.AllSources(),
		Stats: p.Stats, Zone: time.UTC, Span: p.Stats.Span, MaxGroups: 10,
	}
	for _, stage := range p.Pre {
		if bin, ok := stage.(*query.Bin); ok {
			out.Bins = append(out.Bins, bin)
		}
	}
	return out
}

// TestEvents_Background: kho cho việc nền quét bằng một luồng với trần thời gian dài hơn, ở cả máy chủ lẫn phía gọi;
// kho gốc không đổi.
func TestEvents_Background(t *testing.T) {
	t.Parallel()
	from := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	plan := query.ScanPlan{
		Range: query.TimeRange{From: from, To: from.Add(time.Hour)}, Sources: query.AllSources(),
		Fields: []query.Field{query.FieldEventID},
	}
	base := NewEvents(nil)
	background := base.Background()
	if sql, _ := background.scanStatement(plan); !strings.HasSuffix(sql, ", max_threads = 1, max_execution_time = 60") {
		t.Errorf("câu nền: %s", sql)
	}
	if sql, _ := base.scanStatement(plan); strings.Contains(sql, "max_threads") || strings.Contains(sql, "max_execution_time") {
		t.Errorf("câu thường bị đổi: %s", sql)
	}
	if background.timeout <= backgroundSeconds*time.Second || base.timeout != clientTimeout {
		t.Errorf("hạn phía gọi: nền %s, thường %s", background.timeout, base.timeout)
	}
}

// Thứ tự trước LIMIT quyết định nhóm nào được giữ khi quá trần: theo khoá cho câu tìm, theo số đếm cho luật.
func TestAggregateSQL_Order(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		largest bool
		order   string
	}{
		"khoá nhỏ trước": {false, " ORDER BY k0, k1 LIMIT "},
		"nhóm lớn trước": {true, " ORDER BY n DESC, k0, k1 LIMIT "},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			plan := aggPlan(t, "* | stats count by user.name, src_endpoint.ip")
			plan.Largest = tc.largest
			q, ok := newAggQuery(plan, nil, false)
			if !ok || !strings.Contains(q.sql, tc.order) {
				t.Errorf("SQL thiếu %q: %+v", tc.order, q)
			}
		})
	}
}

// Câu gom nào đẩy được xuống kho và câu nào để Go. Đây là danh sách đóng đinh: thêm một phép vào kho mà quên ca so hai
// đường, hay vô tình thôi đẩy một phép, đều lộ ở đây.
func TestAggregateSQL_Pushed_INV08(t *testing.T) {
	t.Parallel()
	for src, pushed := range map[string]bool{
		"* | stats count": true,
		"* | stats count(user.name), dc(src_endpoint.ip) by class_uid":                true,
		"* | stats count(eval(status_id=2 AND NOT user.name=\"root\"))":               true,
		"* | stats sum(original_size), avg(dst_endpoint.port), p95(original_size)":    true,
		"* | stats min(time), max(src_endpoint.ip), first(user.name), last(event_id)": true,
		"* | top 3 user.name by device.hostname":                                      true,
		"* | rare src_endpoint.port":                                                  true,
		"* | timechart span=1d count by user.name":                                    true,
		"* | chart p50(original_size) over user.name by class_uid":                    true,
		"* | bin span=100 original_size | stats count by original_size":               true,
		"* | bin span=5m time | stats count by time":                                  true,
		"user.name=ad* | stats count":                                                 true,

		"* | stats values(user.name)":                                   false,
		"* | stats sum(user.name)":                                      false,
		"* | stats max(type_uid)":                                       false,
		"* | stats count(eval(len(user.name)>3))":                       false,
		"* | stats count(eval(user.name=\"7\"))":                        false,
		"* | stats count by unmapped.a":                                 false,
		"* | bin span=0.5 original_size | stats count by original_size": false,
		"* | bin span=10 original_size | bin span=100 original_size | stats count by original_size": false,
		"user.name=7 | stats count": false,
	} {
		t.Run(src, func(t *testing.T) {
			t.Parallel()
			if _, ok := newAggQuery(aggPlan(t, src), nil, false); ok != pushed {
				t.Errorf("đẩy xuống kho = %v, muốn %v", ok, pushed)
			}
		})
	}
}
