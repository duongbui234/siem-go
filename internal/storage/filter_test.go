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

// Bảng ở LLD 04 mục 3.2: mỗi nút cho SQL gì, đúng hẳn hay gần đúng. Sai ở đây là trả thiếu (một
// NOT quanh nút gần đúng) hay LIMIT cắt trước khi Go lọc (INV-08).
func TestCondition_INV08(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		src, sql string
		exact    bool
	}{
		{"*", "", true},
		{"user.name=Root", "lower(user_name) = lower({p0:String})", true},
		{`user.name=""`, "lower(user_name) = lower({p0:String})", true},
		{"user.name!=root", "NOT (lower(user_name) = lower({p0:String}))", true},
		// Hằng là số: "007" phải khớp "7", mà so chữ thì không.
		{"user.name=7", "", false},
		{"user.name!=7", "", false},
		{"user.name>7", "", false},
		{"class_uid=3002", "class_uid = {p0:Float64}", true},
		{"class_uid!=3002", "NOT (class_uid = {p0:Float64})", true},
		{"severity_id>=4", "severity_id >= {p0:Float64}", true},
		// type_uid là UInt64: số quá 15 chữ số không phải "số" với query, nên không được hơn hằng nào.
		{"type_uid>300200", "(type_uid < 1000000000000000 AND type_uid > {p0:Float64})", true},
		{"type_uid<=300200", "type_uid <= {p0:Float64}", true},
		// Cổng và original_size: 0 là thiếu, không được khớp phép so số nào.
		{"src_endpoint.port<1024", "(src_port != 0 AND src_port < {p0:Float64})", true},
		{"dst_endpoint.port=22", "(dst_port != 0 AND dst_port = {p0:Float64})", true},
		{"original_size>100", "(original_size != 0 AND original_size > {p0:Float64})", true},
		{`src_endpoint.port=""`, "src_port = 0", true},
		{`original_size!=""`, "NOT (original_size = 0)", true},
		{"src_endpoint.ip=45.9.1.2", "src_ip = toIPv6({p0:String})", true},
		{`dst_endpoint.ip=""`, "dst_ip = toIPv6('::')", true},
		{"event_id=000000000000000000000000000000ab", "event_id = unhex({p0:String})", true},
		{"NOT status_id=2", "NOT (status_id = {p0:Float64})", true},
		// Phủ định của "thừa" là "thiếu": NOT quanh nút gần đúng không đẩy gì.
		{"NOT user.name=7", "", false},
		{"NOT (status_id=2 user.name=7)", "", false},
		{"class_uid=1 status_id=2", "(class_uid = {p0:Float64} AND status_id = {p1:Float64})", true},
		{"class_uid=1 user.name=7", "(class_uid = {p0:Float64})", false},
		{"user.name=7 user.name=8", "", false},
		{"class_uid=1 OR status_id=2", "(class_uid = {p0:Float64} OR status_id = {p1:Float64})", true},
		// OR chỉ đẩy khi mọi nhánh đẩy được: bỏ một nhánh là trả thiếu.
		{"class_uid=1 OR user.name=7", "", false},
		{"status_id=1 (class_uid=1 OR user.name=7)", "(status_id = {p0:Float64})", false},
		// Nhánh đẩy được một phần vẫn là tập thừa, nên OR của nó vẫn đẩy được.
		{"(class_uid=1 user.name=7) OR status_id=2", "((class_uid = {p0:Float64}) OR status_id = {p1:Float64})", false},
		// Phép so của ticket 18 và trường động chưa được đẩy: AND chỉ bỏ nhánh đó, OR và NOT bỏ cả.
		{`root`, "", false},
		{"src_endpoint.ip=10.0.0.0/8", "", false},
		{"unmapped.a=1", "", false},
		{"NOT unmapped.a=1", "", false},
		{"user.name=*", "", false},
		{"NOT user.name=web*", "", false},
		{"class_uid=1 ioc=1.2.3.4", "(class_uid = {p0:Float64})", false},
		{"class_uid=1 OR user.name CONTAINS x", "", false},
	} {
		var tr translator
		sql, exact := tr.condition(mustCompile(t, tc.src).Filter)
		if sql != tc.sql || exact != tc.exact {
			t.Errorf("condition(%q) = %q, %v; muốn %q, %v", tc.src, sql, exact, tc.sql, tc.exact)
		}
	}
}

// Mỗi trường của ngôn ngữ truy vấn phải có cột: thiếu một dòng là câu trên trường đó chạy vào SQL
// hỏng, chỉ thấy lúc người dùng gõ.
func TestColumns_EveryField(t *testing.T) {
	t.Parallel()
	for _, f := range append(query.Fields(), query.FieldDNSQuery, query.FieldUnmapped) {
		if columns[f] == "" {
			t.Errorf("trường %s không có cột", f)
		}
	}
}

// LIMIT chỉ khi bộ lọc đúng hẳn; không thì cắt trước khi Go lọc là trả thiếu (INV-08).
func TestScanSQL_LimitOnlyWhenExact_INV08(t *testing.T) {
	t.Parallel()
	from := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	plan := func(src string, newest bool) query.ScanPlan {
		return query.ScanPlan{
			Filter: mustCompile(t, src).Filter, Range: query.TimeRange{From: from, To: from.Add(time.Hour)}, Sources: query.AllSources(),
			Fields: []query.Field{query.FieldSrcPort, query.FieldSrcIP, query.FieldUserName, query.FieldEventID}, NewestFirst: newest, Max: 101,
		}
	}
	sql, _ := scanSQL(plan("status_id=2", true))
	want := "SELECT time, toUInt64(src_port), src_ip, user_name, lower(hex(event_id)) FROM events" +
		" WHERE time >= {from:DateTime64(3, 'UTC')} AND toStartOfHour(time) >= toStartOfHour({from:DateTime64(3, 'UTC')})" +
		" AND time < {to:DateTime64(3, 'UTC')} AND toStartOfHour(time) <= toStartOfHour({to:DateTime64(3, 'UTC')})" +
		" AND status_id = {p0:Float64}" +
		" ORDER BY time DESC, event_id DESC LIMIT 1 BY event_id LIMIT {max:UInt64} SETTINGS max_result_rows = 0"
	if diff := cmp.Diff(want, sql); diff != "" {
		t.Errorf("SQL (-muốn +được):\n%s", diff)
	}
	// Danh sách với lọc gần đúng: bỏ trùng trong kho sẽ giữ một bản TRƯỚC khi Go lọc, và bản bị bỏ
	// có thể là bản duy nhất khớp (hai lần nhận có thể phân tích khác nhau). Go tự bỏ trùng.
	sql, _ = scanSQL(plan("user.name=7", true))
	if strings.Contains(sql, "LIMIT") || !strings.HasSuffix(sql, " ORDER BY time DESC, event_id DESC SETTINGS max_result_rows = 0") {
		t.Errorf("danh sách với lọc gần đúng: xếp thứ tự, không bỏ trùng, không cắt: %s", sql)
	}
	sql, _ = scanSQL(plan("user.name=7", false))
	if strings.Contains(sql, "LIMIT") || strings.Contains(sql, "ORDER BY") {
		t.Errorf("câu gom với lọc gần đúng: đọc mọi dòng, mọi bản: %s", sql)
	}
}

// Điều kiện nguồn đứng trong SQL của cả câu quét lẫn câu gom; tên nguồn đi bằng tham số, không ghép vào câu. Giá trị
// zero không đọc gì.
func TestSourcesCondition(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		sources query.Sources
		want    string
	}{
		"mọi nguồn":      {query.AllSources(), ""},
		"trừ audit":      {query.AllSources("audit"), "source_id NOT IN {p0:Array(String)}"},
		"chỉ bastion":    {query.OnlySources([]string{"bastion"}), "source_id IN {p0:Array(String)}"},
		"zero, không gì": {query.Sources{}, "source_id IN {p0:Array(String)}"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			scan, _ := scanSQL(query.ScanPlan{Sources: tc.sources, Fields: []query.Field{query.FieldSourceID}})
			agg, _, ok := aggregateSQL(query.AggPlan{Sources: tc.sources, MaxGroups: 10})
			if !ok {
				t.Fatal("câu gom không lọc bị từ chối")
			}
			for _, sql := range []string{scan, agg} {
				if got := strings.Contains(sql, "source_id NOT IN ") || strings.Contains(sql, "source_id IN "); got != (tc.want != "") {
					t.Errorf("điều kiện nguồn trong SQL = %v: %s", got, sql)
				}
				if tc.want != "" && !strings.Contains(sql, tc.want) {
					t.Errorf("SQL thiếu %q: %s", tc.want, sql)
				}
			}
		})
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
			sql, _, ok := aggregateSQL(query.AggPlan{Sources: query.AllSources(), By: []query.Field{query.FieldUserName, query.FieldSrcIP}, MaxGroups: 10, Largest: tc.largest})
			if !ok || !strings.Contains(sql, tc.order) {
				t.Errorf("SQL thiếu %q: %s", tc.order, sql)
			}
		})
	}
}
