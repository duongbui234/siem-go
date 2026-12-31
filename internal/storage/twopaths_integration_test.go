//go:build integration

package storage_test

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"iter"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gocmp "github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Bài so hai đường (LLD 04 mục 9, bài thoát số 5 của giai đoạn 1). Dữ liệu và câu sinh ngẫu nhiên từ
// một hạt giống. Đáp án chuẩn là query.Run trên một kho trong bộ nhớ: kho đó đưa lên MỌI dòng, nên
// chỉ có bộ tính Go quyết định. Hai thứ phải ra đúng đáp án đó: Go lọc lại trên câu quét của
// ClickHouse (bắt SQL lọc hẹp hơn câu, hay đọc sai giá trị), và ClickHouse tự gom (bắt SQL gom khác
// nghĩa).
//
// Biến môi trường: SIEM_TWOPATHS_SEED chạy lại một lượt hỏng; SIEM_TWOPATHS_QUERIES đổi số câu.

// pools là giá trị mà sự kiện có thể mang ở mỗi trường, viết đúng dạng của query.Row. Ít giá trị cho
// mỗi trường để câu ngẫu nhiên hay khớp; chọn để chạm mọi chỗ hai đường dễ lệch: thiếu, hoa thường,
// ngoài ASCII, "007", ký tự mà tham số ClickHouse phải thoát, số quá 15 chữ số.
var pools = func() map[query.Field][]string {
	text := []string{
		"", "root", "Root", "ROOT", "admin", "007", "7", "7.0", "-1", "12", "Đặng", "đặng", "o'brien",
		`a\b`, `a\\b`, "tab\there", "line\nbreak", "cr\rhere", "nul\x00byte", "bad\xff", "%_", "{p0:String}", `\N`, "' OR 1=1 --",
	}
	ips := []string{"", "45.9.1.2", "10.0.0.7", "2001:db8::1", "::1", "255.255.255.255", "0.0.0.0", "fe80::1"}
	ports := []string{"", "22", "80", "1024", "65535"}
	countries := []string{"", "VN", "US", "SE"}
	cities := []string{"", "Hanoi", "hanoi", "Đà Nẵng", "Linköping", "007"}
	asns := []string{"", "7", "209", "45899", "4294967295"}
	return map[query.Field][]string{
		query.FieldClassUID:       {"0", "1007", "3002"},
		query.FieldCategoryUID:    {"0", "1", "3"},
		query.FieldActivityID:     {"0", "1", "2", "7"},
		query.FieldTypeUID:        {"0", "100701", "300201", "300202", "1000000000000000", "18446744073709551615"},
		query.FieldSeverityID:     {"0", "1", "4", "6"},
		query.FieldStatusID:       {"0", "1", "2", "99"},
		query.FieldTruncated:      {"0", "1"},
		query.FieldTimeSuspect:    {"0", "1"},
		query.FieldOriginalSize:   {"", "1", "100", "65536", "4294967295"},
		query.FieldSrcPort:        ports,
		query.FieldDstPort:        ports,
		query.FieldSrcIP:          ips,
		query.FieldDstIP:          ips,
		query.FieldUserName:       text,
		query.FieldDeviceHostname: {"", "web-01", "WEB-01", "db-01", "Đặng", "10"},
		query.FieldProcessName:    {"", "sshd", "SSHD", "123", "0123"},
		query.FieldProcessCmdLine: {"", "bash -c 'id'", `C:\Windows\cmd.exe`, "a\tb"},
		query.FieldSourceID:       {"bastion", "web-01", "Bastion"},
		query.FieldParser:         {"", "sshd", "json"},
		query.FieldParseError:     {"", "bad_json", "7"},
		query.FieldRawData:        text,
		// Hai trường của access log: đường dẫn do người ngoài gửi nên lấy cả ký tự phải thoát, mã trả lời là cột UInt16.
		query.FieldHTTPURL:    {"", "/", "/admin", "/ADMIN", "/?q=%27+OR+1=1", `/a\b`, "/đặng", "/{p0:String}"},
		query.FieldHTTPStatus: {"", "200", "404", "500", "65535"},
		query.FieldDNSQuery:   {"", "evil.example", "Evil.Example", "good.test", "đặng.test", `a_b%\c`},
		query.FieldFileSHA256: {"", strings.Repeat("ab", 32), strings.Repeat("9f", 32), strings.Repeat("AB", 32)},
		query.FieldSrcCountry: countries,
		query.FieldSrcCity:    cities,
		query.FieldSrcASN:     asns,
		query.FieldSrcASName:  text,
		query.FieldDstCountry: countries,
		query.FieldDstCity:    cities,
		query.FieldDstASN:     asns,
		query.FieldDstASName:  text,
	}
}()

// pick lấy một phần tử ngẫu nhiên.
func pick[T any](r *rand.Rand, from []T) T { return from[r.IntN(len(from))] }

// genEvents sinh n sự kiện trong window, khoảng một phần năm có thêm một bản trùng event_id. Nửa số
// bản trùng là chép y nguyên; nửa kia mang giờ khác và có khi được phân tích khác (parser đổi giữa
// hai lần nhận). Kết quả xếp đúng như câu danh sách: mới trước, cùng giờ thì event_id lớn trước.
func genEvents(r *rand.Rand, n int) []query.Row {
	// Vài giờ dùng chung, để nhiều sự kiện trùng giờ và thứ tự phải phân định bằng event_id.
	shared := []time.Duration{0, time.Millisecond, 17 * time.Second, 30 * time.Minute, time.Hour - time.Millisecond}
	at := func() time.Time {
		if r.IntN(3) == 0 {
			return base.Add(pick(r, shared))
		}
		return base.Add(time.Duration(r.IntN(3_600_000)) * time.Millisecond)
	}
	var rows []query.Row
	for range n {
		row := query.Row{Time: at()}
		for _, f := range query.Fields() {
			if f != query.FieldEventID {
				row.Values[f] = pick(r, pools[f])
			}
		}
		var id [16]byte
		binary.BigEndian.PutUint64(id[:8], r.Uint64())
		binary.BigEndian.PutUint64(id[8:], r.Uint64())
		row.Values[query.FieldEventID] = hex.EncodeToString(id[:])
		rows = append(rows, row)
		if r.IntN(5) != 0 {
			continue
		}
		dup := row
		if r.IntN(2) == 0 {
			if dup.Time = at(); !dup.Time.Equal(row.Time) && r.IntN(2) == 0 {
				dup.Values[query.FieldParser] = pick(r, pools[query.FieldParser])
				dup.Values[query.FieldParseError] = pick(r, pools[query.FieldParseError])
			}
		}
		rows = append(rows, dup)
	}
	slices.SortStableFunc(rows, func(a, b query.Row) int {
		return cmp.Or(b.Time.Compare(a.Time), strings.Compare(b.Values[query.FieldEventID], a.Values[query.FieldEventID]))
	})
	return rows
}

// insertRows ghi rows vào bảng events của db bằng tài khoản ghi, đổi ngược dạng query.Row về kiểu cột:
// số thiếu thành 0, địa chỉ thiếu thành "::".
func insertRows(t *testing.T, db string, rows []query.Row) {
	t.Helper()
	insertReceived(t, db, rows, func(int) time.Duration { return 0 })
}

// insertReceived là insertRows với received_at cách time một quãng delay(i). Quãng 0 nghĩa là log không ghi giờ; đường
// đếm nhanh phân biệt hai loại, còn đường tìm thì không, nên các bài khác để 0. received_at thuộc khoá sắp xếp nên phải
// đặt lúc chèn, không sửa sau được.
func insertReceived(t *testing.T, db string, rows []query.Row, delay func(i int) time.Duration) {
	t.Helper()
	ins, err := chquery.OpenInserter(chtest.Config(db, "siem_writer"))
	if err != nil {
		t.Fatalf("OpenInserter: %v", err)
	}
	defer func() { _ = ins.Close() }()

	strs := func(f query.Field) []string {
		out := make([]string, len(rows))
		for i := range rows {
			out[i] = rows[i].Values[f]
		}
		return out
	}
	number := func(s string, bits int) uint64 {
		if s == "" {
			return 0
		}
		n, err := strconv.ParseUint(s, 10, bits)
		if err != nil {
			t.Fatalf("giá trị số trong pools: %v", err)
		}
		return n
	}
	var (
		ids            = make([]string, len(rows))
		times, expires = make([]time.Time, len(rows)), make([]time.Time, len(rows))
		received       = make([]time.Time, len(rows))
		u8             = map[query.Field][]uint8{}
		u16            = map[query.Field][]uint16{}
		u32            = map[query.Field][]uint32{}
		typeUID        = make([]uint64, len(rows))
		srcIP, dstIP   = strs(query.FieldSrcIP), strs(query.FieldDstIP)
		u8Fields       = []query.Field{query.FieldSeverityID, query.FieldStatusID, query.FieldTruncated, query.FieldTimeSuspect}
		u16Fields      = []query.Field{query.FieldCategoryUID, query.FieldActivityID, query.FieldSrcPort, query.FieldDstPort, query.FieldHTTPStatus}
		u32Fields      = []query.Field{query.FieldClassUID, query.FieldOriginalSize, query.FieldSrcASN, query.FieldDstASN}
		columnNames    = map[query.Field]string{query.FieldSeverityID: "severity_id", query.FieldStatusID: "status_id", query.FieldTruncated: "truncated", query.FieldTimeSuspect: "time_suspect", query.FieldCategoryUID: "category_uid", query.FieldActivityID: "activity_id", query.FieldSrcPort: "src_port", query.FieldDstPort: "dst_port", query.FieldClassUID: "class_uid", query.FieldOriginalSize: "original_size", query.FieldHTTPStatus: "http_status", query.FieldSrcASN: "src_asn", query.FieldDstASN: "dst_asn"}
	)
	for i := range rows {
		b, err := hex.DecodeString(rows[i].Values[query.FieldEventID])
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = string(b)
		times[i], expires[i] = rows[i].Time, base.Add(72*time.Hour)
		received[i] = times[i].Add(delay(i))
		typeUID[i] = number(rows[i].Values[query.FieldTypeUID], 64)
		for _, f := range u8Fields {
			u8[f] = append(u8[f], uint8(number(rows[i].Values[f], 8))) //nolint:gosec // G115: ParseUint đã chặn
		}
		for _, f := range u16Fields {
			u16[f] = append(u16[f], uint16(number(rows[i].Values[f], 16))) //nolint:gosec // G115: như trên
		}
		for _, f := range u32Fields {
			u32[f] = append(u32[f], uint32(number(rows[i].Values[f], 32))) //nolint:gosec // G115: như trên
		}
		if srcIP[i] == "" {
			srcIP[i] = "::"
		}
		if dstIP[i] == "" {
			dstIP[i] = "::"
		}
	}
	columns := []chquery.Column{
		{Name: "event_id", Values: ids},
		{Name: "time", Values: times},
		{Name: "received_at", Values: received},
		{Name: "expires_at", Values: expires},
		{Name: "type_uid", Values: typeUID},
		{Name: "src_ip", Values: srcIP},
		{Name: "dst_ip", Values: dstIP},
		{Name: "user_name", Values: strs(query.FieldUserName)},
		{Name: "device_hostname", Values: strs(query.FieldDeviceHostname)},
		{Name: "process_name", Values: strs(query.FieldProcessName)},
		{Name: "process_cmd_line", Values: strs(query.FieldProcessCmdLine)},
		{Name: "http_url", Values: strs(query.FieldHTTPURL)},
		{Name: "source_id", Values: strs(query.FieldSourceID)},
		{Name: "parser", Values: strs(query.FieldParser)},
		{Name: "parse_error", Values: strs(query.FieldParseError)},
		{Name: "raw_data", Values: strs(query.FieldRawData)},
		{Name: "dns_query", Values: strs(query.FieldDNSQuery)},
		{Name: "file_sha256", Values: strs(query.FieldFileSHA256)},
		{Name: "unmapped_json", Values: strs(query.FieldUnmapped)},
		{Name: "src_country", Values: strs(query.FieldSrcCountry)},
		{Name: "src_city", Values: strs(query.FieldSrcCity)},
		{Name: "src_as_org", Values: strs(query.FieldSrcASName)},
		{Name: "dst_country", Values: strs(query.FieldDstCountry)},
		{Name: "dst_city", Values: strs(query.FieldDstCity)},
		{Name: "dst_as_org", Values: strs(query.FieldDstASName)},
	}
	for f, v := range u8 {
		columns = append(columns, chquery.Column{Name: columnNames[f], Values: v})
	}
	for f, v := range u16 {
		columns = append(columns, chquery.Column{Name: columnNames[f], Values: v})
	}
	for f, v := range u32 {
		columns = append(columns, chquery.Column{Name: columnNames[f], Values: v})
	}
	if err := ins.Insert(t.Context(), "events", "two-paths", columns); err != nil {
		t.Fatalf("Insert: %v", err)
	}
}

// memory là kho chuẩn của bài: đưa lên mọi dòng, không lọc gì. query.Run tự lọc khoảng thời gian và
// điều kiện, nên kết quả chỉ phụ thuộc vào bộ tính Go và dữ liệu đã sinh.
type memory []query.Row

// Scan cài query.Scanner.
func (m memory) Scan(context.Context, query.ScanPlan) iter.Seq2[query.Row, error] {
	return func(yield func(query.Row, error) bool) {
		for _, r := range m {
			if !yield(r, nil) {
				return
			}
		}
	}
}

// generator sinh câu truy vấn hợp lệ. ids là các event_id có trong dữ liệu.
type generator struct {
	*rand.Rand
	ids []string
}

// quote viết v thành một chuỗi trong ngoặc của câu truy vấn.
func quote(v string) string { return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"` }

// condition sinh một phép so trên một trường lấy từ fields, với hằng mà Compile nhận cho kiểu đó.
func (g generator) condition(fields []query.Field) string {
	f := pick(g.Rand, fields)
	v := ""
	if f == query.FieldEventID {
		v = pick(g.Rand, g.ids)
	} else {
		v = pick(g.Rand, pools[f])
	}
	op := pick(g.Rand, []string{"=", "=", "!="})
	ordered := []string{">", ">=", "<", "<="}
	switch f.Kind() {
	case query.KindNumber:
		if g.IntN(2) == 0 {
			op = pick(g.Rand, ordered)
		}
		// Hằng quá 15 chữ số bị Compile từ chối; chừa chỗ cho "00" bên dưới.
		if len(v) > 13 {
			v = "9999999999999"
		}
		switch g.IntN(8) {
		case 0:
			v = "00" + v // "007" bằng "7"
		case 1:
			v = pick(g.Rand, []string{"-1", "7.5", "0", "300200", "22.0"})
		}
		if v == "" || v == "00" {
			if f.ZeroIsMissing() && !strings.HasPrefix(op, ">") && !strings.HasPrefix(op, "<") {
				v = ""
			} else {
				v = "5"
			}
		}
	case query.KindIP:
		// Cách viết khác của cùng địa chỉ: vỏ IPv6 của IPv4, hex hoa.
		if a, err := netip.ParseAddr(v); err == nil && g.IntN(3) == 0 {
			if a.Is4() {
				v = "::ffff:" + v
			} else {
				v = strings.ToUpper(v)
			}
		}
	case query.KindEventID:
		if g.IntN(3) == 0 {
			v = strings.ToUpper(v)
		}
	case query.KindString:
		switch {
		case g.IntN(8) == 0:
			op, v = pick(g.Rand, ordered), pick(g.Rand, []string{"-1", "5", "7", "10"})
		case g.IntN(4) == 0:
			v = strings.ToUpper(v) // gồm cả chữ ngoài ASCII, mà câu KHÔNG được coi là bằng nhau
		}
	}
	return f.String() + op + quote(v)
}

// filter sinh một cây điều kiện sâu tối đa depth. Nhóm nào cũng có ngoặc, nên không có câu mơ hồ.
func (g generator) filter(fields []query.Field, depth int) string {
	if depth == 0 || g.IntN(2) == 0 {
		return g.condition(fields)
	}
	a, b := g.filter(fields, depth-1), g.filter(fields, depth-1)
	switch g.IntN(5) {
	case 0:
		return "NOT " + a
	case 1:
		return "(" + a + " " + b + ")"
	case 2:
		return "(" + a + " AND " + b + ")"
	case 3:
		// OR dính chặt hơn AND ngầm định: "a b OR c" là a AND (b OR c).
		return "(" + a + " " + b + " OR " + g.condition(fields) + ")"
	}
	return "(" + a + " OR " + b + ")"
}

// query sinh một câu: nửa là danh sách, nửa có stats, có khi kèm by và where.
func (g generator) query() string {
	all := query.Fields()
	var parts []string
	for range g.IntN(3) {
		parts = append(parts, g.filter(all, 2))
	}
	src := cmp.Or(strings.Join(parts, " "), "*")
	if g.IntN(2) == 0 {
		return src
	}
	src += " | stats count()"
	as := "count"
	if g.IntN(2) == 0 {
		as = "lan"
		src += " as lan"
	}
	var by []query.Field
	for _, i := range g.Perm(len(all))[:g.IntN(4)] {
		by = append(by, all[i])
	}
	if len(by) > 0 {
		names := make([]string, len(by))
		for i, f := range by {
			names[i] = f.String()
		}
		src += " by " + strings.Join(names, ", ")
	}
	switch g.IntN(6) {
	case 0:
		src += " | where " + as + pick(g.Rand, []string{">", ">=", "<", "=", "!="}) + strconv.Itoa(g.IntN(5))
	case 1:
		if len(by) > 0 {
			src += " | where " + g.filter(by, 1)
		}
	}
	return src
}

// timeRange sinh khoảng thời gian: nửa là cả window, nửa là một khoảng con có mốc lẻ dưới mili giây.
func (g generator) timeRange() query.TimeRange {
	if g.IntN(2) == 0 {
		return window
	}
	from := base.Add(time.Duration(g.Int64N(int64(time.Hour))))
	switch g.IntN(4) {
	case 0:
		from = from.Truncate(time.Millisecond) // đúng vào mốc của một sự kiện có thể có
	case 1:
		from = base.Add(17 * time.Second) // giờ dùng chung: tính From, không tính To
	}
	return query.TimeRange{From: from, To: from.Add(time.Duration(1 + g.Int64N(int64(time.Hour))))}
}

// envUint đọc một số từ biến môi trường, hay trả def khi không đặt.
func envUint(t *testing.T, name string, def uint64) uint64 {
	t.Helper()
	s := os.Getenv(name)
	if s == "" {
		return def
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		t.Fatalf("%s=%q: %v", name, s, err)
	}
	return n
}

// 10.000 câu ngẫu nhiên: đường Go trên ClickHouse và đường ClickHouse tự gom đều ra đúng bảng mà bộ
// tính Go ra trên dữ liệu đã sinh (INV-08).
func TestTwoPaths_INV08(t *testing.T) {
	t.Parallel()
	seed := envUint(t, "SIEM_TWOPATHS_SEED", rand.Uint64()) //nolint:gosec // G404: dữ liệu test, cần chạy lại được
	queries := envUint(t, "SIEM_TWOPATHS_QUERIES", 10_000)
	t.Logf("chạy lại đúng lượt này: SIEM_TWOPATHS_SEED=%d SIEM_TWOPATHS_QUERIES=%d", seed, queries)

	rows := genEvents(rand.New(rand.NewPCG(seed, 0)), 600) //nolint:gosec // G404: như trên
	db := chtest.Database(t)
	insertRows(t, db, rows)
	events := reader(t, chtest.Config(db, "siem_reader"))
	ids := make([]string, len(rows))
	for i := range rows {
		ids[i] = rows[i].Values[query.FieldEventID]
	}

	var (
		failed, nonEmpty, pushedDown, inGo atomic.Int64
		wg                                 sync.WaitGroup
		next                               = make(chan uint64)
	)
	// check chạy câu số i. Mỗi câu có bộ sinh riêng theo (seed, i), nên thứ tự các goroutine chạy
	// không đổi nội dung câu.
	check := func(i uint64) {
		g := generator{Rand: rand.New(rand.NewPCG(seed, i+1)), ids: ids} //nolint:gosec // G404: như trên
		src, tr := g.query(), g.timeRange()
		limits := query.DefaultLimits()
		limits.ListRows = pick(g.Rand, []int{1, 3, 100})
		p, err := query.Compile(src)
		if err != nil {
			failed.Add(1)
			t.Errorf("câu %d không biên dịch được, lỗi của bộ sinh: %q: %v", i, src, err)
			return
		}
		want, err := query.Run(t.Context(), query.Store{Scanner: memory(rows)}, p, tr, query.AllSources(), limits)
		if err != nil {
			failed.Add(1)
			t.Errorf("câu %d, đáp án chuẩn: %q: %v", i, src, err)
			return
		}
		if len(want.Rows) > 0 && (p.Stats == nil || len(want.Evidence) == 0 || want.Evidence[0].Events > 0) {
			nonEmpty.Add(1)
		}
		stores := map[string]query.Store{"Go lọc trên câu quét": {Scanner: events}}
		if p.Stats != nil {
			stores["ClickHouse gom"] = query.Store{Scanner: events, Aggregator: events}
		}
		for name, s := range stores {
			got, err := query.Run(t.Context(), s, p, tr, query.AllSources(), limits)
			if err != nil {
				failed.Add(1)
				t.Errorf("câu %d, %s: %q: %v", i, name, src, err)
				continue
			}
			if s.Aggregator != nil {
				if got.Path == query.PathClickHouse {
					pushedDown.Add(1)
				} else {
					inGo.Add(1)
				}
			}
			got.Path = want.Path
			if diff := gocmp.Diff(want, got); diff != "" {
				failed.Add(1)
				t.Errorf("câu %d, %s khác đáp án chuẩn (SIEM_TWOPATHS_SEED=%d)\ncâu: %q\nkhoảng: %s .. %s, ListRows %d\n(-chuẩn +được):\n%s",
					i, name, seed, src, tr.From.Format(time.RFC3339Nano), tr.To.Format(time.RFC3339Nano), limits.ListRows, diff)
			}
		}
	}
	start := time.Now()
	for range 8 {
		wg.Go(func() {
			for i := range next {
				// Vài câu hỏng là đủ để sửa; in cả nghìn bảng khác nhau chỉ che câu đầu.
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

	t.Logf("%d câu trong %s: %d câu có kết quả, %d câu stats ClickHouse gom, %d câu stats rơi về Go",
		queries, time.Since(start).Round(time.Millisecond), nonEmpty.Load(), pushedDown.Load(), inGo.Load())
	// Bộ sinh mà chỉ ra câu rỗng, hay không câu nào được đẩy xuống, thì bài xanh mà không kiểm gì.
	if failed.Load() == 0 && queries >= 1000 {
		q := int64(queries) //nolint:gosec // G115: số câu nhỏ
		if nonEmpty.Load() < q/3 || pushedDown.Load() < q/20 || inGo.Load() < q/20 {
			t.Errorf("bộ sinh suy biến: xem dòng log ở trên")
		}
	}
}
