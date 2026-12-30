//go:build integration

package storage_test

import (
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gocmp "github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Bài so hai đường cho mọi phép so của LLD 08 mục 3.5, cho sort kho xếp hộ, và cho stats có lọc bằng các phép đó. Đáp án
// chuẩn là query.Run trên kho trong bộ nhớ (đưa mọi dòng, không xếp hộ); đường kia đọc ClickHouse, nơi điều kiện được
// đẩy, LIMIT cắt, ORDER BY xếp và GROUP BY gom. SQL lọc hẹp hơn câu, hay xếp khác Go, là hai bảng khác nhau.

// filterWords là các mảnh ghép thành log gốc và mẫu tìm: từ thường, hoa thường, ngoài ASCII, ký tự đại diện của LIKE,
// địa chỉ, tên miền, byte hỏng, NUL, xuống dòng.
var filterWords = []string{
	"failed", "Failed", "password", "for", "root", "ROOT", "admin", "Đặng", "đặng", "ng", "from", "10.0.0.7", "evil.example",
	"a_b", "50%", `x\y`, "bad\xff", "\xe2\x82", "nul\x00byte", "tab\there", "line\nbreak", "t\na", "007", "7", "-1.5", "1234567890123456",
}

// filterSeparators ngăn các mảnh: dấu tách từ, chuỗi rỗng (dính liền), và một chữ không phải dấu tách.
var filterSeparators = []string{" ", " ", "-", ".", "", ": ", "\n", "=", "ă"}

// phrase ghép ngẫu nhiên tối đa n mảnh.
func phrase(r *rand.Rand, n int) string {
	var b strings.Builder
	for i := range 1 + r.IntN(n) {
		if i > 0 {
			b.WriteString(pick(r, filterSeparators))
		}
		b.WriteString(pick(r, filterWords))
	}
	return b.String()
}

var (
	filterDNS      = []string{"", "evil.example", "Evil.Example", "good.test", "evil.example.org", "đặng.test"}
	filterUnmapped = []string{
		"", "{}", `{"tags":["web","prod"]}`, `{"tags":[]}`, `{"tags":"prod","ok":false}`, `{"ok":true,"sig":"1010"}`,
		`{"sig":1010,"a.b":"x"}`, "{broken", `{"tags":["Đặng",7]}`,
	}
	// filterUsers là tên có hình dạng mà ký tự đại diện, regex và thứ tự xếp hay lệch.
	filterUsers = []string{"web*", "a%b", "srv_1", "srv-2", "0", "0.0", "10", "9", "-0", "1234567890123456", "Zed", "zed", "éclair", "e\nf", "t\na"}
)

// genFilterEvents là genEvents thêm log gốc ghép từ, dns_query, unmapped và nhiều dạng tên hơn. Các bản của một sự kiện
// mang cùng những thứ này, như một lần gửi lại thật.
func genFilterEvents(r *rand.Rand, n int) []query.Row {
	rows := genEvents(r, n)
	type extra struct{ raw, dns, unmapped, user string }
	byID := map[string]extra{}
	for i := range rows {
		id := rows[i].Values[query.FieldEventID]
		x, ok := byID[id]
		if !ok {
			x = extra{phrase(r, 6), pick(r, filterDNS), pick(r, filterUnmapped), rows[i].Values[query.FieldUserName]}
			if r.IntN(3) == 0 {
				x.user = pick(r, filterUsers)
			}
			if r.IntN(6) == 0 {
				x.raw = ""
			}
			byID[id] = x
		}
		rows[i].Values[query.FieldRawData], rows[i].Values[query.FieldDNSQuery] = x.raw, x.dns
		rows[i].Values[query.FieldUnmapped], rows[i].Values[query.FieldUserName] = x.unmapped, x.user
	}
	return rows
}

// pattern sinh một mẫu regex từ những thứ RE2 của Go và của ClickHouse có thể hiểu khác nhau.
func (g generator) pattern(depth int) string {
	atoms := []string{
		"r", "o", "t", "a", "7", "Đ", "ặ", " ", `\.`, ".", `\d`, `\D`, `\s`, `\S`, `\w`, `\W`, "[a-z]", "[^a]", "[A-Z0-9]", "[^\\s]",
		"root", "Failed", `\b`, `\B`, "^", "$", `\x00`, "😀", "%", "_", `\\`, "t.a",
	}
	if depth == 0 {
		return pick(g.Rand, atoms)
	}
	a, b := g.pattern(depth-1), g.pattern(depth-1)
	switch g.IntN(6) {
	case 0:
		return "(?:" + a + "|" + b + ")"
	case 1:
		return "(?:" + a + ")" + pick(g.Rand, []string{"*", "+", "?", "{1,3}", "*?", "+?"})
	case 2:
		return "(" + a + ")" + b
	}
	return a + b
}

// wildcard sinh một chữ trần có "*" hay "?".
func (g generator) wildcard() string {
	var b strings.Builder
	for range 1 + g.IntN(4) {
		b.WriteString(pick(g.Rand, []string{"r", "oo", "t", "a", "d", "7", "Đ", "ặ", "%", "_", "-", ".", "srv", "web"}))
		if g.IntN(2) == 0 {
			b.WriteString(pick(g.Rand, []string{"*", "?"}))
		}
	}
	return b.String() + pick(g.Rand, []string{"*", "?"})
}

// valueOf là một hằng cho trường f, đôi khi chỉ là một đoạn của giá trị.
func (g generator) valueOf(f query.Field) string {
	if f == query.FieldRawData {
		return phrase(g.Rand, 2)
	}
	if f == query.FieldUserName {
		return pick(g.Rand, slices.Concat(pools[f], filterUsers))
	}
	return pick(g.Rand, pools[f])
}

// comparison sinh một phép so của LLD 08. Có thể ra câu mà Compile từ chối (mẫu hỏng, hằng rỗng); người gọi bỏ qua.
func (g generator) comparison() string {
	stringFields := []query.Field{
		query.FieldUserName, query.FieldUserName, query.FieldRawData, query.FieldDeviceHostname, query.FieldProcessName,
		query.FieldProcessCmdLine, query.FieldSourceID, query.FieldParser, query.FieldParseError, query.FieldHTTPURL,
		query.FieldDNSQuery,
	}
	f := pick(g.Rand, stringFields)
	switch g.IntN(12) {
	case 0:
		return pick(g.Rand, query.Fields()).String() + pick(g.Rand, []string{"=*", "!=*"})
	case 1:
		if g.IntN(2) == 0 {
			f = pick(g.Rand, []query.Field{query.FieldSrcIP, query.FieldDstIP, query.FieldStatusID, query.FieldSrcPort, query.FieldTypeUID, query.FieldEventID})
		}
		values := make([]string, 1+g.IntN(3))
		for i := range values {
			if f == query.FieldEventID { // event_id không có trong pools
				values[i] = quote(pick(g.Rand, g.ids))
				continue
			}
			values[i] = quote(g.valueOf(f))
		}
		return f.String() + " IN (" + strings.Join(values, ", ") + ")"
	case 2:
		ip := pick(g.Rand, []query.Field{query.FieldSrcIP, query.FieldDstIP})
		return ip.String() + pick(g.Rand, []string{"=", "!="}) + pick(g.Rand, []string{
			"10.0.0.0/8", "45.9.1.2/32", "0.0.0.0/0", "255.255.255.0/24", "::/0", "::/1", "2001:db8::/32", "fe80::/10", "::ffff:10.0.0.0/104", "::1/128",
		})
	case 3:
		return f.String() + pick(g.Rand, []string{"=", "=", "!="}) + g.wildcard()
	case 4, 5:
		return f.String() + pick(g.Rand, []string{"=~", "=~", "!~"}) + quote(g.pattern(2))
	case 6:
		return f.String() + " " + pick(g.Rand, []string{"CONTAINS", "STARTSWITH", "ENDSWITH"}) + " " + quote(g.valueOf(f))
	case 7:
		return quote(phrase(g.Rand, 3))
	case 8:
		return "ioc=" + quote(pick(g.Rand, slices.Concat(filterDNS, filterWords, []string{"45.9.1.2", "::1", "::ffff:10.0.0.7"})))
	case 9:
		return pick(g.Rand, []string{
			"unmapped.tags=prod", "unmapped.tags!=prod", "unmapped.ok=false", "unmapped.sig=1010", "unmapped.tags=*", "unmapped.a.b=x",
		})
	}
	return g.condition(query.Fields())
}

// filterTree nối các phép so bằng AND, OR, NOT.
func (g generator) filterTree(depth int) string {
	if depth == 0 || g.IntN(2) == 0 {
		return g.comparison()
	}
	a, b := g.filterTree(depth-1), g.filterTree(depth-1)
	switch g.IntN(4) {
	case 0:
		return "NOT (" + a + ")"
	case 1:
		return "(" + a + ") OR (" + b + ")"
	}
	return "(" + a + ") AND (" + b + ")"
}

// query sinh một câu: lọc rồi để nguyên, đếm theo tối đa hai cột (kho gom khi điều kiện đúng hẳn), hay sort trên một tới
// hai cột kèm head, tail, dedup và bảng in đúng các cột đã xếp để thứ tự sai thì thấy.
func (g generator) filterQuery() string {
	src := g.filterTree(2)
	switch g.IntN(4) {
	case 0:
		return src
	case 1:
		by := []query.Field{query.FieldUserName, query.FieldSrcIP, query.FieldSourceID, query.FieldSrcPort, query.FieldStatusID}
		var keys []string
		for _, i := range g.Perm(len(by))[:g.IntN(3)] {
			keys = append(keys, by[i].String())
		}
		if len(keys) == 0 {
			return src + " | stats count"
		}
		return src + " | stats count by " + strings.Join(keys, ", ")
	}
	sortable := []query.Field{
		query.FieldTime, query.FieldUserName, query.FieldDeviceHostname, query.FieldRawData, query.FieldSourceID, query.FieldSrcIP,
		query.FieldDstIP, query.FieldSrcPort, query.FieldStatusID, query.FieldClassUID, query.FieldOriginalSize, query.FieldEventID,
		query.FieldTypeUID, query.FieldProcessName, query.FieldHTTPURL, query.FieldHTTPStatus,
	}
	var keys, columns []string
	for _, i := range g.Perm(len(sortable))[:1+g.IntN(2)] {
		keys = append(keys, pick(g.Rand, []string{"", "-"})+sortable[i].String())
		if f := sortable[i]; f != query.FieldTime && f != query.FieldEventID {
			columns = append(columns, f.String())
		}
	}
	src += " | sort "
	if g.IntN(2) == 0 {
		src += pick(g.Rand, []string{"1 ", "3 ", "20 "})
	}
	src += strings.Join(keys, ", ")
	src += pick(g.Rand, []string{"", "", " | head 5", " | tail 3", " | dedup source_id"})
	return src + " | table " + strings.Join(append([]string{"time", "event_id"}, columns...), ", ")
}

// Mọi phép so, sort kho xếp hộ và stats kho gom ra đúng bảng mà bộ tính Go ra trên dữ liệu đã sinh (INV-08).
func TestTwoPaths_Filter_INV08(t *testing.T) {
	t.Parallel()
	seed := envUint(t, "SIEM_TWOPATHS_SEED", rand.Uint64()) //nolint:gosec // G404: dữ liệu test, cần chạy lại được
	queries := envUint(t, "SIEM_TWOPATHS_QUERIES", 4_000)
	t.Logf("chạy lại đúng lượt này: SIEM_TWOPATHS_SEED=%d SIEM_TWOPATHS_QUERIES=%d", seed, queries)

	rows := genFilterEvents(rand.New(rand.NewPCG(seed, 0)), 500) //nolint:gosec // G404: như trên
	db := chtest.Database(t)
	insertRows(t, db, rows)
	events := reader(t, chtest.Config(db, "siem_reader"))
	ids := make([]string, len(rows))
	for i := range rows {
		ids[i] = rows[i].Values[query.FieldEventID]
	}

	var (
		failed, compiled, nonEmpty, sorted, gathered atomic.Uint64
		wg                                           sync.WaitGroup
		next                                         = make(chan uint64)
	)
	check := func(i uint64) {
		g := generator{Rand: rand.New(rand.NewPCG(seed, i+1)), ids: ids} //nolint:gosec // G404: như trên
		src, tr := g.filterQuery(), g.timeRange()
		limits := query.DefaultLimits()
		limits.ListRows = pick(g.Rand, []int{1, 7, 1000})
		p, err := query.Compile(src)
		if err != nil {
			return // bộ sinh ghép được cả mẫu hỏng và hằng mà Compile từ chối
		}
		compiled.Add(1)
		want, err := query.Run(t.Context(), query.Store{Scanner: memory(rows)}, p, tr, query.AllSources(), limits)
		if err != nil {
			failed.Add(1)
			t.Errorf("câu %d, đáp án chuẩn: %q: %v", i, src, err)
			return
		}
		got, err := query.Run(t.Context(), query.Store{Scanner: events, Aggregator: events}, p, tr, query.AllSources(), limits)
		if err != nil {
			failed.Add(1)
			t.Errorf("câu %d, kho: %q: %v", i, src, err)
			return
		}
		if len(want.Rows) > 0 {
			nonEmpty.Add(1)
		}
		if got.Path == query.PathClickHouse {
			if p.Stats == nil {
				sorted.Add(1)
			} else {
				gathered.Add(1)
			}
		}
		got.Path = want.Path
		if diff := gocmp.Diff(want, got); diff != "" {
			failed.Add(1)
			t.Errorf("câu %d khác đáp án chuẩn (SIEM_TWOPATHS_SEED=%d)\ncâu: %q\nkhoảng: %s .. %s, ListRows %d\n(-chuẩn +được):\n%s",
				i, seed, src, tr.From, tr.To, limits.ListRows, diff)
		}
	}
	for range 8 {
		wg.Go(func() {
			for i := range next {
				if failed.Load() < 5 {
					check(i)
				}
			}
		})
	}
	for i := range queries {
		next <- i
	}
	close(next)
	wg.Wait()
	t.Logf("biên dịch được %d/%d câu, %d câu có dòng, %d câu kho xếp hộ, %d câu kho gom", compiled.Load(), queries, nonEmpty.Load(), sorted.Load(), gathered.Load())
	// Một bộ sinh hỏng (mọi câu lỗi biên dịch, không câu nào ra dòng) sẽ làm bài so xanh mà không so gì.
	if failed.Load() == 0 && (compiled.Load() < queries/2 || nonEmpty.Load() < queries/10 || sorted.Load() < queries/10 || gathered.Load() < queries/50) {
		t.Errorf("bộ sinh không đủ: %d biên dịch, %d có dòng, %d xếp hộ, %d gom", compiled.Load(), nonEmpty.Load(), sorted.Load(), gathered.Load())
	}
}

// Những bẫy đã biết của LLD 08 mục 3.8, đóng đinh bằng dữ liệu cố định: bộ sinh ngẫu nhiên hiếm khi ghép trúng đúng
// cặp giá trị và mẫu làm hai bộ máy đọc khác nhau (ví dụ "." trên một giá trị có xuống dòng dưới "!~").
func TestTwoPaths_FilterEdges_INV08(t *testing.T) {
	t.Parallel()
	names := []string{
		"t\na", "\n", "a_b", "axb", "a%b", "aXXb", `x\y`, "xy", "bad\xff", "badx", "line\nbreak", "007", "7", "10", "9",
		"Zed", "zed", "éclair", "Éclair", "web1", "",
	}
	all := genEvents(rand.New(rand.NewPCG(1, 1)), 100) //nolint:gosec // G404: dữ liệu test cố định
	var rows []query.Row
	seen := map[string]bool{}
	for _, row := range all { // mỗi sự kiện một bản, mỗi bản một tên
		if id := row.Values[query.FieldEventID]; !seen[id] && len(rows) < len(names) {
			seen[id] = true
			row.Values[query.FieldUserName], row.Values[query.FieldRawData] = names[len(rows)], names[len(rows)]
			rows = append(rows, row)
		}
	}
	db := chtest.Database(t)
	insertRows(t, db, rows)
	events := reader(t, chtest.Config(db, "siem_reader"))
	tr := query.TimeRange{From: base, To: base.Add(2 * time.Hour)}

	for _, src := range []string{
		`user.name!~"."`, `user.name!~"t.a"`, `user.name=~"t.a|web"`, `user.name!~"e.b"`, `user.name!~"bad."`, `user.name=~"bad."`,
		`user.name=~"a\Bx"`, `user.name!~"a\Bx"`, `user.name=a?b`, `user.name=a_b*`, `user.name=bad?`,
		`user.name!=a?b`, `user.name=*clair`, `user.name=ZE*`, `user.name CONTAINS "\\"`, `raw_data!~"."`,
		`* | sort user.name | table user.name`, `* | sort -user.name | table user.name`, `* | sort 3 user.name | table user.name`,
	} {
		t.Run(src, func(t *testing.T) {
			p, err := query.Compile(src)
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			want, err := query.Run(t.Context(), query.Store{Scanner: memory(rows)}, p, tr, query.AllSources(), query.DefaultLimits())
			if err != nil || len(want.Rows) == 0 {
				t.Fatalf("đáp án chuẩn: %d dòng, %v", len(want.Rows), err)
			}
			got, err := query.Run(t.Context(), query.Store{Scanner: events}, p, tr, query.AllSources(), query.DefaultLimits())
			if err != nil {
				t.Fatalf("kho: %v", err)
			}
			got.Path = want.Path
			if diff := gocmp.Diff(want, got); diff != "" {
				t.Errorf("khác đáp án chuẩn (-chuẩn +được):\n%s", diff)
			}
		})
	}
}
