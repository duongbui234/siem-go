package query_test

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/query"
)

// fakeTable là một bảng tra trong bộ nhớ cho test: cột đầu là khoá, khoá dạng CIDR khớp địa chỉ nằm trong nó (dải hẹp
// nhất), khoá khác khớp không phân biệt hoa thường. Chuẩn hoá thật là việc của internal/lookup.
type fakeTable struct {
	version int64
	columns []string
	rows    [][]string
	// form, dictionary là thứ kho đọc; test nào không đẩy xuống kho thì để trống.
	form       query.KeyForm
	dictionary string
}

// Form thực hiện query.LookupTable.
func (t fakeTable) Form() query.KeyForm { return t.form }

// Dictionary thực hiện query.LookupTable.
func (t fakeTable) Dictionary() string { return t.dictionary }

// Version thực hiện query.LookupTable.
func (t fakeTable) Version() int64 { return t.version }

// Columns thực hiện query.LookupTable.
func (t fakeTable) Columns() []string { return slices.Clone(t.columns) }

// Len thực hiện query.LookupTable.
func (t fakeTable) Len() int { return len(t.rows) }

// Row thực hiện query.LookupTable.
func (t fakeTable) Row(i int) []string { return slices.Clone(t.rows[i]) }

// Find thực hiện query.LookupTable.
func (t fakeTable) Find(value string) ([]string, bool) {
	addr, err := netip.ParseAddr(value)
	best, found := -1, -1
	for i, r := range t.rows {
		if prefix, perr := netip.ParsePrefix(r[0]); perr == nil && err == nil {
			if prefix.Contains(addr) && prefix.Bits() > best {
				best, found = prefix.Bits(), i
			}
			continue
		}
		if value != "" && strings.EqualFold(r[0], value) {
			return t.Row(i), true
		}
	}
	if found < 0 {
		return nil, false
	}
	return t.Row(found), true
}

// fakeTables là các bảng tra của một test, theo tên.
type fakeTables map[string]fakeTable

// Table thực hiện query.Tables.
func (m fakeTables) Table(name string) (query.LookupTable, bool) {
	t, ok := m[name]
	return t, ok
}

// tables là hai bảng dùng chung: ip_xau theo dải (có một ô rỗng và một dải hẹp nằm trong dải rộng), nguoi theo tên.
func tables() fakeTables {
	return fakeTables{
		"ip_xau": {version: 8, columns: []string{"ip", "nguon", "diem"}, rows: [][]string{
			{"45.0.0.0/8", "rong", "1"},
			{"45.9.1.0/24", "hep", "9"},
			{"10.1.1.1/32", "", "5"},
		}},
		"nguoi": {version: 2, columns: []string{"tai_khoan", "nhom"}, rows: [][]string{{"root", "quan_tri"}, {"admin", "quan_tri"}}},
	}
}

// attacks là bốn sự kiện: một trong dải hẹp, một chỉ trong dải rộng, một ở dải có ô rỗng, một ngoài mọi dải.
func attacks() []query.Row {
	return []query.Row{
		ev(1, 1, values{query.FieldSrcIP: "45.9.1.2", query.FieldUserName: "Root", query.FieldUnmapped: `{"peers":["8.8.8.8","45.9.1.7"]}`}),
		ev(2, 2, values{query.FieldSrcIP: "45.200.0.1", query.FieldUserName: "guest"}),
		ev(3, 3, values{query.FieldSrcIP: "10.1.1.1", query.FieldUserName: "admin"}),
		ev(4, 4, values{query.FieldSrcIP: "9.9.9.9"}),
	}
}

// bound biên dịch src và gắn nó vào tables(); lỗi nào cũng làm test hỏng.
func bound(t *testing.T, src string) *query.Plan {
	t.Helper()
	p, err := compile(t, src).Bind(tables())
	if err != nil {
		t.Fatalf("Bind(%q): %v", src, err)
	}
	return p
}

// boundTable chạy câu src đã gắn trên attacks() và đòi không lỗi.
func boundTable(t *testing.T, src string) query.Table {
	t.Helper()
	got, err := query.Run(t.Context(), query.Store{Scanner: &memStore{rows: attacks()}}, bound(t, src), hour, query.AllSources(),
		query.DefaultLimits())
	if err != nil {
		t.Fatalf("Run(%q): %v", src, err)
	}
	return got
}

// Lệnh lookup thêm cột của dòng khớp; không khớp và ô rỗng đều là thiếu; lệnh sau dùng cột đó như mọi cột (ticket 30).
func TestRun_Lookup(t *testing.T) {
	t.Parallel()
	const all = "time event_id source_id class_uid user.name src_endpoint.ip raw_data"
	for _, tc := range []commandCase{
		{
			"điều kiện trên cột bảng, cột chưa gọi đứng cuối", "* | lookup ip_xau src_endpoint.ip as x | where x.nguon=* | fields - time, event_id, source_id, class_uid, raw_data",
			"user.name src_endpoint.ip x.nguon x.ip x.diem",
			[]string{"guest|45.200.0.1|rong|45.0.0.0/8|1", "Root|45.9.1.2|hep|45.9.1.0/24|9"},
		},
		{
			"không khớp và ô rỗng là thiếu", `* | lookup ip_xau src_endpoint.ip as x | where x.nguon="" | table src_endpoint.ip, x.ip, x.diem`,
			"src_endpoint.ip x.ip x.diem",
			[]string{"9.9.9.9||", "10.1.1.1|10.1.1.1/32|5"},
		},
		{
			"bỏ một cột của bảng thì cột còn lại vẫn in", "src_endpoint.ip=9.9.9.9 | lookup ip_xau src_endpoint.ip as x | fields - x.ip, x.nguon",
			all + " x.diem",
			[]string{"2026-12-25T09:00:04.000Z|00000000000000000000000000000004|bastion|||9.9.9.9||"},
		},
		{
			"tra theo tên người, không phân biệt hoa thường", "* | lookup nguoi user.name as ng | where ng.nhom=quan_tri | table user.name, ng.tai_khoan",
			"user.name ng.tai_khoan",
			[]string{"admin|admin", "Root|root"},
		},
		{
			"trường danh sách lấy phần tử đầu tiên khớp", "unmapped.peers=* | lookup ip_xau unmapped.peers as p | table p.nguon",
			"p.nguon",
			[]string{"hep"},
		},
		{
			"đổi tên và eval trên cột bảng", `* | lookup ip_xau src_endpoint.ip as x | rename x.nguon as n | eval d=x.diem+1 | where n=* | sort -d | table n, d`,
			"n d",
			[]string{"hep|10", "rong|2"},
		},
		{
			"gom theo cột của bảng", "* | lookup ip_xau src_endpoint.ip as x | stats count by x.nguon",
			"x.nguon count",
			[]string{"|2", "hep|1", "rong|1"},
		},
		{
			"tra sau stats", `* | stats count by src_endpoint.ip | lookup ip_xau src_endpoint.ip as x | where x.ip=* | sort -x.diem | table src_endpoint.ip, x.diem, count`,
			"src_endpoint.ip x.diem count",
			[]string{"45.9.1.2|9|1", "10.1.1.1|5|1", "45.200.0.1|1|1"},
		},
		{
			"tra sau stats in mọi cột", `* | stats count by user.name | where user.name=root | lookup nguoi user.name as ng`,
			"user.name count ng.tai_khoan ng.nhom",
			[]string{"Root|1|root|quan_tri"},
		},
		{
			"hai lần tra", "* | lookup ip_xau src_endpoint.ip as x | lookup nguoi user.name as ng | where x.nguon=hep ng.nhom=* | table x.diem, ng.nhom",
			"x.diem ng.nhom",
			[]string{"9|quan_tri"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := boundTable(t, tc.src)
			if diff := cmp.Diff(tc.columns, strings.Join(got.Columns, " ")); diff != "" {
				t.Errorf("%s: cột khác (-muốn +được):\n%s", tc.src, diff)
			}
			if diff := cmp.Diff(tc.rows, joined(got.Rows)); diff != "" {
				t.Errorf("%s: dòng khác (-muốn +được):\n%s", tc.src, diff)
			}
		})
	}
}

// inputlookup đọc chính bảng: đúng thứ tự dòng của bảng, cột của bảng đứng theo thứ tự bảng, không đụng tới kho.
func TestRun_InputLookup(t *testing.T) {
	t.Parallel()
	for _, tc := range []commandCase{
		{"cả bảng", "| inputlookup ip_xau", "ip nguon diem", []string{"45.0.0.0/8|rong|1", "45.9.1.0/24|hep|9", "10.1.1.1/32||5"}},
		{"lọc", "| inputlookup ip_xau | where diem>4 nguon=*", "ip nguon diem", []string{"45.9.1.0/24|hep|9"}},
		{"cột gọi trước không đổi thứ tự cột", "| inputlookup ip_xau | where diem=1 nguon=rong", "ip nguon diem", []string{"45.0.0.0/8|rong|1"}},
		{"bỏ cột", "| inputlookup ip_xau | fields - diem, ip", "nguon", []string{"rong", "hep", ""}},
		{"đổi tên giữ chỗ", "| inputlookup ip_xau | rename nguon as n | head 1", "ip n diem", []string{"45.0.0.0/8|rong|1"}},
		{"eval ghi đè và thêm cột", "| inputlookup ip_xau | eval diem=diem*2, x=1 | head 1", "ip nguon diem x", []string{"45.0.0.0/8|rong|2|1"}},
		{"xếp", "| inputlookup ip_xau | sort -diem | table diem", "diem", []string{"9", "5", "1"}},
		{"gom", "| inputlookup nguoi | stats count by nhom", "nhom count", []string{"quan_tri|2"}},
		{"đếm", "| inputlookup ip_xau | stats count", "count", []string{"3"}},
		{"rex trên một cột", `| inputlookup ip_xau | rex field=ip "/(?P<dai>\d+)" | table dai`, "dai", []string{"8", "24", "32"}},
		{"tra từ bảng này sang bảng kia", "| inputlookup nguoi | lookup nguoi tai_khoan as n | head 1 | table tai_khoan, n.nhom", "tai_khoan n.nhom", []string{"root|quan_tri"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := &memStore{rows: attacks()}
			got, err := query.Run(t.Context(), query.Store{Scanner: store}, bound(t, tc.src), hour, query.OnlySources(nil),
				query.DefaultLimits())
			if err != nil {
				t.Fatalf("Run(%q): %v", tc.src, err)
			}
			if diff := cmp.Diff(tc.columns, strings.Join(got.Columns, " ")); diff != "" {
				t.Errorf("%s: cột khác (-muốn +được):\n%s", tc.src, diff)
			}
			if diff := cmp.Diff(tc.rows, joined(got.Rows)); diff != "" {
				t.Errorf("%s: dòng khác (-muốn +được):\n%s", tc.src, diff)
			}
			if store.calls != 0 {
				t.Errorf("%s: kho bị đọc %d lần, muốn 0", tc.src, store.calls)
			}
		})
	}
}

// Bảng dài hơn một đợt đọc: danh sách vẫn đúng đầu bảng và báo còn nữa, gom đếm đủ.
func TestRun_InputLookupLong(t *testing.T) {
	t.Parallel()
	rows := make([][]string, 500)
	for i := range rows {
		rows[i] = []string{"k" + strconv.Itoa(i)}
	}
	long := fakeTables{"dai": {version: 1, columns: []string{"khoa"}, rows: rows}}
	for _, tc := range []struct {
		src  string
		rows int
		cut  bool
		last string
	}{
		{"| inputlookup dai", 100, true, "k99"},
		{"| inputlookup dai | stats count", 1, false, "500"},
		{"| inputlookup dai | tail 2", 2, false, "k499"},
	} {
		p, err := compile(t, tc.src).Bind(long)
		if err != nil {
			t.Fatal(err)
		}
		got, err := query.Run(t.Context(), query.Store{}, p, hour, query.AllSources(), query.DefaultLimits())
		if err != nil {
			t.Fatalf("Run(%q): %v", tc.src, err)
		}
		if len(got.Rows) != tc.rows || got.Partial != tc.cut || got.Rows[len(got.Rows)-1][0] != tc.last {
			t.Errorf("Run(%q) = %d dòng, cắt %v, dòng cuối %v; muốn %d, %v, %s", tc.src, len(got.Rows), got.Partial,
				got.Rows[len(got.Rows)-1], tc.rows, tc.cut, tc.last)
		}
	}
}

// Câu sai bị từ chối lúc biên dịch, ở đúng chỗ và với câu nói dùng được.
func TestCompile_LookupErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ src, want string }{
		{"* | lookup", "expected a table name"},
		{"* | lookup IpXau src_endpoint.ip as x", "not a lookup table name"},
		{"* | lookup t nope as x", `unknown field "nope"`},
		{"* | lookup t time as x", "cannot match on time"},
		{"* | lookup t src_endpoint.ip x", "expected as"},
		{"* | lookup t src_endpoint.ip as user", "start of event field names"},
		{"* | lookup t src_endpoint.ip as unmapped", "start of event field names"},
		{"* | lookup t src_endpoint.ip as raw_data", "is an event field"},
		{"* | lookup t src_endpoint.ip as by", "not a valid column name"},
		{"* | lookup t src_endpoint.ip as X", "not a valid column name"},
		{"* | eval x=1 | lookup t src_endpoint.ip as x", "already used"},
		{"* | lookup t src_endpoint.ip as x | lookup t user.name as x", "already used"},
		{"* | lookup t user.name as a | lookup t user.name as b | lookup t user.name as c | lookup t user.name as d | lookup t user.name as e", "at most 4"},
		{"* | lookup t user.name as x | where x.Bad=1", "not a column of lookup table t"},
		{"* | lookup t user.name as x | where x.nguon", "is a column, not a condition"},
		{"* | lookup t user.name as x | where y.nguon=1", "unknown field"},
		{"* | lookup t user.name as x | table user.name | where x.a=1", `unknown field "x.a"`},
		{"* | lookup t user.name as x | stats count by user.name | where x.a=1", `unknown field "x.a"`},
		{"* | lookup t user.name as x | fields - x.a | where x.a=1", "was removed by fields"},
		{"* | timechart count by user.name | lookup t time as x", "cannot follow timechart"},
		{"* | inputlookup t", "must be the first command"},
		{"| where a=1", ""},
		{"earliest=-1h | inputlookup t", "earliest and latest do not apply"},
		{"| inputlookup t extra", "expected | or end of query"},
		{"| inputlookup t | where boc", "no raw text"},
		{"| inputlookup t | where ioc=1.2.3.4", "ioc is not available"},
		{"| inputlookup t | where src_endpoint.ip=1.2.3.4", "not a column of lookup table t"},
		{"| inputlookup t | timechart count", "needs event time"},
		{`| inputlookup t | rex "(?P<a>.)"`, "no raw text"},
		{"| inputlookup t | table a | where b=1", "unknown field"},
		{"* | inputlookup", "must be the first command"},
	} {
		_, err := query.Compile(tc.src)
		if err == nil || (tc.want != "" && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("Compile(%q) = %v, muốn lỗi chứa %q", tc.src, err, tc.want)
		}
	}
}

// Bind từ chối bảng không có và cột không có, và ghi lại số bản đã gắn; câu gốc giữ nguyên để gắn lại được.
func TestPlan_Bind(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ src, want string }{
		{"* | lookup khong_co user.name as x", `unknown lookup table "khong_co"`},
		{"| inputlookup khong_co", `unknown lookup table "khong_co"`},
		{"* | lookup nguoi user.name as x | where x.cap=1", `lookup table "nguoi" has no column "cap" (its columns are tai_khoan, nhom)`},
		{"| inputlookup nguoi | where cap=1", `has no column "cap"`},
	} {
		_, err := compile(t, tc.src).Bind(tables())
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Bind(%q) = %v, muốn lỗi chứa %q", tc.src, err, tc.want)
		}
	}
	src := "* | lookup nguoi user.name as ng | lookup ip_xau src_endpoint.ip as x | lookup nguoi user.name as ng2"
	p := compile(t, src)
	if got := p.TableNames(); !slices.Equal(got, []string{"ip_xau", "nguoi"}) {
		t.Errorf("TableNames = %v", got)
	}
	if got := p.TableUses(); got != nil {
		t.Errorf("TableUses trước Bind = %v, muốn nil", got)
	}
	first, err := p.Bind(tables())
	if err != nil {
		t.Fatal(err)
	}
	want := []query.TableUse{{Table: "ip_xau", Version: 8}, {Table: "nguoi", Version: 2}}
	if diff := cmp.Diff(want, first.TableUses()); diff != "" {
		t.Errorf("TableUses (-muốn +được):\n%s", diff)
	}
	newer := tables()
	newer["nguoi"] = fakeTable{version: 3, columns: []string{"tai_khoan", "nhom", "cap"}}
	second, err := p.Bind(newer)
	if err != nil {
		t.Fatal(err)
	}
	if got := second.TableUses(); got[1].Version != 3 || len(second.Extra) != len(first.Extra)+2 {
		t.Errorf("gắn lại: %v, %d ô so với %d", got, len(second.Extra), len(first.Extra))
	}
	if diff := cmp.Diff(want, first.TableUses()); diff != "" {
		t.Errorf("gắn lại đổi bản đã gắn trước (-muốn +được):\n%s", diff)
	}
	if p.String() != first.String() {
		t.Errorf("câu đã gắn in khác câu gốc: %q và %q", first.String(), p.String())
	}
}

// Câu chưa gắn không chạy và không khớp dòng nào: một điều kiện "không có trong bảng" mà chạy thiếu bảng sẽ đúng với
// mọi sự kiện.
func TestPlan_Unbound(t *testing.T) {
	t.Parallel()
	p := compile(t, `* | lookup nguoi user.name as ng | where ng.nhom=""`)
	if _, err := query.Run(t.Context(), query.Store{Scanner: &memStore{rows: attacks()}}, p, hour, query.AllSources(),
		query.DefaultLimits()); err == nil || !strings.Contains(err.Error(), "not bound") {
		t.Errorf("Run = %v", err)
	}
	row := attacks()[1]
	if p.MatchRow(&row) {
		t.Error("MatchRow trên câu chưa gắn khớp")
	}
	if _, err := p.MatchEvent(map[string]string{"user.name": "guest"}); err == nil {
		t.Error("MatchEvent trên câu chưa gắn không báo lỗi")
	}
	if _, err := query.Matches(t.Context(), &memStore{rows: attacks()}, p, hour, query.AllSources(), nil, 10, func(*query.Row) {}); err == nil {
		t.Error("Matches trên câu chưa gắn không báo lỗi")
	}
}

// Luật tức thời dùng lookup được: MatchRow trên câu đã gắn, và một dòng dùng lại cho nhiều câu không lẫn cột.
func TestMatchRow_Lookup(t *testing.T) {
	t.Parallel()
	bad := bound(t, "* | lookup ip_xau src_endpoint.ip as x | where x.nguon=*")
	admin := bound(t, `* | lookup nguoi user.name as ng | where ng.nhom=""`)
	for _, p := range []*query.Plan{bad, admin} {
		if !p.PerRow() {
			t.Errorf("PerRow(%q) = false", p)
		}
	}
	if compile(t, "| inputlookup nguoi").PerRow() {
		t.Error("inputlookup chạy được trên từng sự kiện")
	}
	var got []string
	for _, row := range attacks() {
		var line []string
		if bad.MatchRow(&row) {
			line = append(line, "xau")
		}
		if admin.MatchRow(&row) {
			line = append(line, "khong_quan_tri")
		}
		got = append(got, strings.Join(line, " "))
	}
	if diff := cmp.Diff([]string{"xau", "xau khong_quan_tri", "", "khong_quan_tri"}, got); diff != "" {
		t.Errorf("khớp khác (-muốn +được):\n%s", diff)
	}
}

// Số ô động có trần: cột chỉ để in bị bỏ bớt, có câu nhắc, câu vẫn chạy.
func TestPlan_BindTooManyColumns(t *testing.T) {
	t.Parallel()
	columns := []string{"khoa"}
	for i := range 19 {
		columns = append(columns, "c"+strconv.Itoa(i))
	}
	wide := fakeTables{"rong": {version: 1, columns: columns}}
	var src strings.Builder
	src.WriteString("*")
	for i := range 4 {
		src.WriteString(" | lookup rong user.name as a" + strconv.Itoa(i))
	}
	src.WriteString(" | eval e0=1")
	for i := 1; i < 45; i++ {
		src.WriteString(", e" + strconv.Itoa(i) + "=1")
	}
	src.WriteString(" | where unmapped.u0=1")
	for i := 1; i < 100; i++ {
		src.WriteString(" OR unmapped.u" + strconv.Itoa(i) + "=1")
	}
	p, err := compile(t, src.String()).Bind(wide)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Extra) != 192 || !slices.ContainsFunc(p.Warnings, func(w string) bool { return strings.Contains(w, "not shown") }) {
		t.Errorf("câu dùng %d ô với các câu nhắc %q, muốn đúng 192 ô và một câu nhắc", len(p.Extra), p.Warnings)
	}
	if _, err := query.Run(t.Context(), query.Store{Scanner: &memStore{rows: attacks()}}, p, hour, query.AllSources(),
		query.DefaultLimits()); err != nil {
		t.Fatal(err)
	}
}

// FuzzBindRun_Lookup: câu nào biên dịch được thì gắn và chạy không panic, dù câu gọi cột theo thứ tự nào và lệnh nào bỏ
// chúng: số ô của cột bảng tra được cấp ở hai nơi (biên dịch và Bind) và phải khớp nhau.
func FuzzBindRun_Lookup(f *testing.F) {
	for _, seed := range []string{
		"* | lookup ip_xau src_endpoint.ip as x",
		"* | lookup ip_xau src_endpoint.ip as x | where x.nguon=hep | stats count by x.diem | lookup nguoi x.diem as y | where y.nhom!=*",
		"* | lookup nguoi user.name as n | fields - n.nhom | eval a=n.tai_khoan | rename n.tai_khoan as t | sort t | table t, a",
		"| inputlookup ip_xau", "| inputlookup ip_xau | fields - ip | rename diem as d | eval ip=d | stats count by ip",
		"| inputlookup nguoi | lookup ip_xau tai_khoan as x | dedup x.ip | tail 2", "| inputlookup nguoi | eval nhom=1 | head",
		"| inputlookup nguoi | rename tai_khoan as nhom", "| inputlookup nguoi | top 3 nhom", "* | stats count by user.name | lookup nguoi user.name as n",
		"* | lookup ip_xau unmapped.peers as p | bin span=10 p.diem", "* | lookup ip_xau src_endpoint.ip as x | chart count over x.nguon by user.name",
		"| inputlookup t", "* | lookup nguoi user.name as n | where n.cap=1",
	} {
		f.Add(seed)
	}
	rows := attacks()
	f.Fuzz(func(t *testing.T, src string) {
		p, err := query.Compile(src)
		if err != nil {
			return
		}
		printed := p.String()
		again, err := query.Compile(printed)
		if err != nil {
			t.Fatalf("Compile(%q) in ra %q, mà câu in ra bị từ chối: %v", src, printed, err)
		}
		bound, err := again.Bind(tables())
		if err != nil {
			return
		}
		limits := query.DefaultLimits()
		if _, err := query.Run(t.Context(), query.Store{Scanner: &memStore{rows: rows}}, bound, hour, query.AllSources(), limits); err != nil {
			return
		}
		if bound.PerRow() {
			for _, row := range rows {
				bound.MatchRow(&row)
			}
		}
	})
}
