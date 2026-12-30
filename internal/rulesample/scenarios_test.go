package rulesample_test

import (
	"context"
	"encoding/binary"
	"fmt"
	"iter"
	"maps"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
	"text/tabwriter"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/loggen"
	"github.com/duongbui234/siem-go/internal/match"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/rulesample"
)

// Tệp này đo luật đi kèm trên chín kịch bản tấn công của loggen và trên nhiễu nền của nó (mục 3B.9 của kế hoạch 3B), rồi
// in ba số cho từng luật: bắt đúng, bỏ sót, kêu nhầm, kèm cỡ mẫu. `make rules-check` in bảng này.
//
// Nó chạy trong bộ nhớ, không cần máy chủ: parser đi kèm thật, bộ khớp tức thời thật (match.Set), câu của luật theo lịch
// chạy bằng query.Run trên từng cửa sổ. "Cảnh báo" ở đây là một cặp (luật, thực thể) trong một đợt; việc gộp nhiều cửa sổ
// thành một cảnh báo là của PostgreSQL, được thử bằng TestScenarios_OneAlertRightIP_NFR13 (scenarios_integration_test.go).
//
// ĐÂY LÀ SỐ TRÊN LOG GIẢ. Kịch bản và nhiễu nền do chính người viết luật viết ra, nên bắt đủ ở đây chỉ nói rằng parser,
// câu luật và đáp án còn khớp nhau; nó không nói gì về tỉ lệ báo sai trên mạng thật.

// smokeRule là luật của "siemctl smoke", không nằm trong bảng ba số.
const smokeRule = "thu-duong-di"

// scenarioSeeds là số đợt của mỗi kịch bản, mỗi đợt một hạt giống.
const scenarioSeeds = 20

// Nhiễu nền: số bản ghi và khoảng giờ chúng trải ra.
const (
	noiseRecords = 20_000
	noiseSpan    = 4 * time.Hour
)

// scenarioStart là giờ bắt đầu của mọi đợt. Cố định, và nằm trên mốc 10 phút, để cùng hạt giống luôn rơi vào cùng cửa sổ.
var scenarioStart = time.Date(2026, time.December, 30, 9, 0, 0, 0, time.UTC)

// badIPTables là bảng ip_xau của lượt đo: đúng một địa chỉ, địa chỉ của kịch bản bad-ip.
const badIPTables = "dia_chi,nguon,ngay_them\n" + loggen.BadIP + ",vi_du,2026-12-30\n"

// replay là bộ luật đi kèm đã dựng sẵn để chạy trên một lô dòng: luật tức thời trong một match.Set như matcher, luật theo
// lịch chia hai loại theo cách chúng ra cảnh báo.
type replay struct {
	realtime *match.Set
	byID     map[string]detect.Rule
	// perEvent là luật theo lịch không có stats: mỗi sự kiện khớp là một lần khớp. counted là luật có stats: câu gom trên
	// từng cửa sổ.
	perEvent, counted []detect.Rule
}

// replayTables cài query.Tables trên các bảng của lượt đo.
type replayTables map[string]query.LookupTable

// Table thực hiện query.Tables.
func (m replayTables) Table(name string) (query.LookupTable, bool) {
	t, ok := m[name]
	return t, ok
}

// newReplay gắn bảng tra cho những luật cần và xếp luật theo loại. Luật tra một bảng khác ip_xau làm bài hỏng, để luật
// mới không lặng lẽ nằm ngoài phép đo.
func newReplay(t *testing.T, rules []detect.Rule) replay {
	t.Helper()
	bad, err := rulesample.ReadTable("ip_xau", "", badIPTables)
	if err != nil {
		t.Fatal(err)
	}
	tables := replayTables{"ip_xau": bad}
	out := replay{byID: map[string]detect.Rule{}}
	var instant []match.Rule
	for _, r := range rules {
		if len(r.Plan.TableNames()) > 0 {
			if r.Plan, err = r.Plan.Bind(tables); err != nil {
				t.Fatalf("%s: %v", r.ID, err)
			}
		}
		out.byID[r.ID] = r
		if r.Realtime {
			instant = append(instant, match.Rule{ID: r.ID, Version: uint32(r.Version), Plan: r.Plan}) //nolint:gosec // G115: số bản dương
			continue
		}
		if r.Plan.Stats == nil {
			out.perEvent = append(out.perEvent, r)
		} else {
			out.counted = append(out.counted, r)
		}
	}
	out.realtime = match.NewSet(instant)
	return out
}

// alertKey ghép mã luật và thực thể thành một khoá so được.
func alertKey(rule string, entity []string) string { return rule + " " + strings.Join(entity, " | ") }

// keyRule trả mã luật của một alertKey.
func keyRule(key string) string {
	rule, _, _ := strings.Cut(key, " ")
	return rule
}

// sliceScanner cài query.Scanner trên một đoạn dòng đã xếp theo giờ, đưa mới trước như kho thật.
type sliceScanner []query.Row

// Scan trả mọi dòng của đoạn; query.Run tự lọc theo giờ và điều kiện.
func (s sliceScanner) Scan(context.Context, query.ScanPlan) iter.Seq2[query.Row, error] {
	return func(yield func(query.Row, error) bool) {
		for _, row := range slices.Backward(s) {
			if !yield(row, nil) {
				return
			}
		}
	}
}

// entityOf trả thực thể của một lần khớp từng sự kiện, bỏ source_id.
func entityOf(r detect.Rule, row *query.Row) []string {
	var entity []string
	for _, field := range r.EntityFields() {
		if field != query.FieldSourceID {
			entity = append(entity, row.Values[field])
		}
	}
	return entity
}

// alerts chạy mọi luật trên rows (đã xếp theo giờ) và trả tập cặp (luật, thực thể) mà chúng sẽ cảnh báo nếu ở chế độ cảnh
// báo. Thực thể bỏ source_id, như đáp án của loggen.
func (p replay) alerts(t *testing.T, rows []query.Row) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for i := range rows {
		row := rows[i]
		class, _ := strconv.ParseUint(row.Value("class_uid"), 10, 32)
		for _, m := range p.realtime.Match(uint32(class), &row, nil) { //nolint:gosec // G115: ParseUint đã giới hạn 32 bit
			out[alertKey(m.ID, entityOf(p.byID[m.ID], &row))] = true
		}
		for _, r := range p.perEvent {
			if r.Plan.MatchRow(&row) {
				out[alertKey(r.ID, entityOf(r, &row))] = true
			}
		}
	}
	for _, r := range p.counted {
		step := r.Step
		if step <= 0 || step > r.Window { // như detect: không khai bước thì các cửa sổ không gối nhau
			step = r.Window
		}
		// Mọi cửa sổ có ít nhất một dòng, mỗi cửa sổ một lần.
		starts := map[time.Time]bool{}
		for _, row := range rows {
			for s := row.Time.Truncate(step); s.After(row.Time.Add(-r.Window)); s = s.Add(-step) {
				starts[s] = true
			}
		}
		limits := query.DefaultLimits()
		limits.LargestGroups = true
		for start := range starts {
			end := start.Add(r.Window)
			from, _ := slices.BinarySearchFunc(rows, start, func(row query.Row, at time.Time) int { return row.Time.Compare(at) })
			to, _ := slices.BinarySearchFunc(rows, end, func(row query.Row, at time.Time) int { return row.Time.Compare(at) })
			table, err := query.Run(t.Context(), query.Store{Scanner: sliceScanner(rows[from:to])}, r.Plan,
				query.TimeRange{From: start, To: end}, query.AllSources(), limits)
			if err != nil {
				t.Fatalf("%s: cửa sổ %v: %v", r.ID, start, err)
			}
			for _, result := range table.Rows {
				var entity []string
				for i, field := range r.Plan.Stats.By {
					if field != query.FieldSourceID {
						entity = append(entity, result[i])
					}
				}
				out[alertKey(r.ID, entity)] = true
			}
		}
	}
	return out
}

// parseEvents đưa các bản ghi qua đúng parser đi kèm của từng loại và trả sự kiện đã chuẩn hoá; bài trong bộ nhớ và bài
// integration cùng dùng. Bản ghi loại chưa có parser bị bỏ, đúng như sản phẩm không hiểu chúng. Một
// dòng loggen mà parser không đọc được làm bài hỏng, để loggen và parser không lặng lẽ lệch nhau. now là giờ nhận. next
// là số dùng để đặt event_id: câu đếm bỏ trùng theo mã sự kiện, nên mỗi dòng phải có mã riêng. Parser đi theo thứ tự
// tên, để cùng dữ liệu vào luôn ra cùng mã.
func parseEvents(t *testing.T, records []loggen.Record, now time.Time, next *uint64) []*eventv1.NormalizedEvent {
	t.Helper()
	lines := map[string][][]byte{}
	for _, r := range records {
		if parser := r.Kind.Parser(); parser != "" {
			lines[parser] = append(lines[parser], loggen.RFC5424{}.Encode(nil, r))
		}
	}
	var events []*eventv1.NormalizedEvent
	for _, parser := range slices.Sorted(maps.Keys(lines)) {
		tried, err := normalize.TrialShipped(t.Context(), parser, parser, time.UTC, now, lines[parser])
		if err != nil {
			t.Fatalf("parser %s: %v", parser, err)
		}
		for i, line := range tried {
			ev := line.Event
			if ev == nil || ev.GetParseError() != "" && ev.GetUnmappedJson() == "" && ev.GetClassUid() == 0 {
				t.Fatalf("parser %s không đọc được dòng thứ %d của loggen", parser, i+1)
			}
			*next++
			id := make([]byte, 16)
			binary.BigEndian.PutUint64(id[8:], *next)
			ev.EventId = id
			events = append(events, ev)
		}
	}
	return events
}

// parseRecords trả dòng như kho có của records, xếp theo giờ: thứ câu của luật và bộ khớp đọc.
func parseRecords(t *testing.T, records []loggen.Record, next *uint64) []query.Row {
	t.Helper()
	events := parseEvents(t, records, scenarioStart, next)
	rows := make([]query.Row, len(events))
	for i, ev := range events {
		match.EventRow(&rows[i], ev)
	}
	slices.SortStableFunc(rows, func(a, b query.Row) int { return a.Time.Compare(b.Time) })
	return rows
}

// eventKind là "loại sự kiện" của một dòng, để đo cỡ mẫu kêu nhầm: lớp OCSF, hay mã sự kiện Windows khi chưa có lớp.
func eventKind(row *query.Row) string {
	if class := row.Value("class_uid"); class != "0" {
		return "class " + class
	}
	if id := row.Value("unmapped.EventID"); id != "" {
		return "event " + id
	}
	return "base"
}

// kindsRead trả những loại sự kiện mà luật r đọc, lấy từ chính các mẫu "match" của nó.
func kindsRead(t *testing.T, r detect.Rule, run detect.RunRaw) map[string]bool {
	t.Helper()
	var seen [][]string // các loại sự kiện của từng mẫu dòng thô: một dòng tách ra nhiều sự kiện thì nhiều loại
	samples := samplesOf(t, r, func(s detect.RawSample) ([]*query.Row, error) {
		rows, err := run(s)
		if err != nil {
			seen = append(seen, nil)
			return nil, err
		}
		kinds := make([]string, len(rows))
		for i, row := range rows {
			kinds[i] = eventKind(row)
		}
		seen = append(seen, kinds)
		return rows, nil
	})
	out := map[string]bool{}
	n := 0
	for _, s := range samples {
		if s.Raw && n < len(seen) {
			if s.Match {
				for _, kind := range seen[n] {
					out[kind] = true
				}
			}
			n++
		}
	}
	return out
}

// tally là ba số của một luật cùng cỡ mẫu.
type tally struct {
	expected, caught, wrong int
	// other là số sự kiện cùng loại mà luật đã thấy ngoài những đợt đáp án đòi nó kêu: cỡ mẫu của cột kêu nhầm. 0 là chưa
	// đo được, khác hẳn "không kêu nhầm lần nào".
	other int
}

// noiseRows sinh nhiễu nền của các bộ sinh mặc định, cố định theo hạt giống, rồi phân tích chúng.
func noiseRows(t *testing.T, next *uint64) []query.Row {
	t.Helper()
	rng := rand.New(rand.NewPCG(34, 1)) //nolint:gosec // G404: dữ liệu thử, cần lặp lại được
	sources := loggen.DefaultSources()
	var total int
	for _, s := range sources {
		total += s.Weight
	}
	records := make([]loggen.Record, 0, noiseRecords)
	for i := range noiseRecords {
		at := scenarioStart.Add(time.Duration(i) * (noiseSpan / noiseRecords))
		n := rng.IntN(total)
		for _, s := range sources {
			if n -= s.Weight; n < 0 {
				records = append(records, s.Source.Next(at, rng))
				break
			}
		}
	}
	return parseRecords(t, records, next)
}

// TestScenarios_Report chạy mọi luật đi kèm trên chín kịch bản (mỗi kịch bản scenarioSeeds đợt) và trên nhiễu nền, in ba số
// cho từng luật, và hỏng khi một cảnh báo trong đáp án bị sót hay có cảnh báo ngoài đáp án. Vì vậy sửa parser, luật hay
// kịch bản mà làm lệch kết quả đều đỏ ở CI.
func TestScenarios_Report(t *testing.T) {
	t.Parallel()
	rules := shippedRules(t)
	p := newReplay(t, rules)
	stats := map[string]*tally{}
	reads := map[string]map[string]bool{}
	for _, r := range rules {
		stats[r.ID] = &tally{}
		reads[r.ID] = kindsRead(t, r, rulesample.Run)
	}
	// seen cộng cỡ mẫu kêu nhầm của mọi luật từ rows, trừ những luật mà đợt này đòi kêu.
	seen := func(rows []query.Row, expected map[string]bool) {
		count := map[string]int{}
		for i := range rows {
			count[eventKind(&rows[i])]++
		}
		for id, kinds := range reads {
			for k := range kinds {
				if !expected[id] {
					stats[id].other += count[k]
				}
			}
		}
	}
	var next uint64
	waves := 0
	missed := map[string]bool{}
	for _, sc := range loggen.DefaultScenarios() {
		for seed := range uint64(scenarioSeeds) {
			waves++
			records := sc.Build(scenarioStart, rand.New(rand.NewPCG(seed, 0))) //nolint:gosec // G404: cần lặp lại được
			rows := parseRecords(t, records, &next)
			got := p.alerts(t, rows)
			expected := map[string]bool{}
			for _, d := range sc.Answer(records) {
				tl, ok := stats[d.Rule]
				if !ok {
					t.Fatalf("%s: đáp án gọi luật %q không đi kèm", sc.Name, d.Rule)
				}
				expected[d.Rule] = true
				tl.expected++
				key := alertKey(d.Rule, d.Entity)
				if got[key] {
					tl.caught++
					delete(got, key)
				} else if !missed[sc.Name+d.Rule] {
					missed[sc.Name+d.Rule] = true // báo một lần cho mỗi cặp, không hai mươi lần
					t.Errorf("%s hạt giống %d: bỏ sót %s", sc.Name, seed, key)
				}
			}
			for key := range got {
				stats[keyRule(key)].wrong++
				t.Errorf("%s hạt giống %d: kêu nhầm %s", sc.Name, seed, key)
			}
			seen(rows, expected)
		}
	}
	noise := noiseRows(t, &next)
	for key := range p.alerts(t, noise) {
		stats[keyRule(key)].wrong++
		t.Errorf("nhiễu nền: kêu nhầm %s", key)
	}
	seen(noise, nil)
	t.Log(report(stats, waves, len(noise)))
}

// report dựng bảng ba số. Luật mà không kịch bản nào chạm ghi "chưa đo", không ghi 0 (mục 3B.8: chưa đo thì nói chưa đo).
func report(stats map[string]*tally, waves, noise int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\nSỐ TRÊN LOG GIẢ của loggen: %d đợt tấn công (chín kịch bản, mỗi kịch bản %d đợt) và %d sự kiện nền đọc được.\n",
		waves, scenarioSeeds, noise)
	fmt.Fprintf(&b, "Không nói gì về tỉ lệ báo sai trên mạng thật.\n\n")
	w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "luật\tbắt đúng\tbỏ sót\tkêu nhầm\tcỡ mẫu kêu nhầm (sự kiện cùng loại)")
	ids := make([]string, 0, len(stats))
	for id := range stats {
		if id != smokeRule { // luật thử đường đi không phải luật phát hiện
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	measured := 0
	for _, id := range ids {
		s := stats[id]
		caught, missed := "chưa đo", "chưa đo"
		if s.expected > 0 {
			measured++
			caught, missed = fmt.Sprintf("%d/%d", s.caught, s.expected), fmt.Sprintf("%d/%d", s.expected-s.caught, s.expected)
		}
		falseAlarms, sample := strconv.Itoa(s.wrong), strconv.Itoa(s.other)
		if s.other == 0 && s.wrong == 0 {
			falseAlarms, sample = "chưa đo", "0"
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", id, caught, missed, falseAlarms, sample)
	}
	_ = w.Flush() // ghi vào strings.Builder không lỗi
	fmt.Fprintf(&b, "\n%d/%d luật có kịch bản đo \"bắt đúng\".\n", measured, len(ids))
	return b.String()
}

// connection là một kết nối bị tường lửa chặn trong bài ngưỡng của luật quét cổng.
type connection struct {
	src, dst string
	port     int
}

// blocked dựng log của một tường lửa: mỗi kết nối một dòng CEF đúng dạng loggen sinh, dòng sau cách dòng trước gap, dòng đầu
// ở giờ from.
func blocked(from time.Time, gap time.Duration, conns []connection) []loggen.Record {
	records := make([]loggen.Record, len(conns))
	for i, c := range conns {
		at := from.Add(time.Duration(i) * gap)
		records[i] = loggen.Record{
			Time: at, Host: "fw-01", App: "vfw", Facility: loggen.FacilityLocal0, Severity: loggen.SeverityWarning,
			Kind: loggen.KindFirewall,
			Message: fmt.Sprintf("CEF:0|SiemGo|vFW|1.0|200|traffic denied|3|rt=%d src=%s spt=%d dst=%s dpt=%d proto=TCP act=deny",
				at.UnixMilli(), c.src, 40000+i, c.dst, c.port),
		}
	}
	return records
}

// ports trả n kết nối từ src tới dst, mỗi kết nối một cổng khác nhau kể từ cổng first.
func ports(src, dst string, first, n int) []connection {
	out := make([]connection, n)
	for i := range out {
		out[i] = connection{src: src, dst: dst, port: first + i}
	}
	return out
}

// TestScenarios_PortScanThreshold giữ ranh giới của luật quét cổng: cái nó đếm là số cổng đích KHÁC NHAU của một cặp
// (nguồn, đích) trong một cửa sổ, nên mỗi ca "không kêu" bỏ đúng một trong bốn điều kiện đó. Mọi luật đi kèm cùng chạy,
// để một luật khác kêu trên các dòng này cũng làm bài đỏ.
func TestScenarios_PortScanThreshold(t *testing.T) {
	t.Parallel()
	const scanner, target = "45.9.1.2", "10.0.0.5"
	hit := []string{alertKey("quet-cong", []string{scanner, target})}
	// repeated là 100 kết nối tới cùng cổng 443, như một máy khách bận rộn.
	repeated := make([]connection, 100)
	for i := range repeated {
		repeated[i] = connection{src: scanner, dst: target, port: 443}
	}
	p := newReplay(t, shippedRules(t))
	tests := []struct {
		name  string
		from  time.Time
		gap   time.Duration
		conns []connection
		want  []string
	}{
		{name: "20 cổng khác nhau", from: scenarioStart, gap: time.Second, conns: ports(scanner, target, 1, 20), want: hit},
		{
			name: "đợt vắt qua mốc năm phút", from: scenarioStart.Add(5*time.Minute - 10*time.Second), gap: time.Second,
			conns: ports(scanner, target, 1, 20), want: hit,
		},
		{name: "19 cổng", from: scenarioStart, gap: time.Second, conns: ports(scanner, target, 1, 19)},
		{name: "100 kết nối tới một cổng", from: scenarioStart, gap: time.Second, conns: repeated},
		{
			name: "20 cổng rải trên hai máy đích", from: scenarioStart, gap: time.Second,
			conns: append(ports(scanner, target, 1, 10), ports(scanner, "10.0.0.6", 11, 10)...),
		},
		{
			name: "20 cổng từ hai địa chỉ", from: scenarioStart, gap: time.Second,
			conns: append(ports(scanner, target, 1, 10), ports("45.9.1.3", target, 11, 10)...),
		},
		// Giới hạn đã biết: quét chậm lọt.
		{name: "20 cổng, mỗi phút một cổng", from: scenarioStart, gap: time.Minute, conns: ports(scanner, target, 1, 20)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var next uint64 // mã sự kiện chỉ cần khác nhau trong một đợt
			got := p.alerts(t, parseRecords(t, blocked(tt.from, tt.gap, tt.conns), &next))
			if diff := cmp.Diff(tt.want, slices.Sorted(maps.Keys(got)), cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("cảnh báo (-muốn +có):\n%s", diff)
			}
		})
	}
}
