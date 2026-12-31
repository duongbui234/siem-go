// Package gate chạy sáu cổng của ADR-0032 trên một tệp parser và các dòng mẫu của nó (LLD 11 mục 3.5). Cùng một mã cho
// CI (parser đi kèm), `siemctl parser test` và lúc thêm hay sửa parser, nên ba nơi không thể chấm khác nhau. Thuần,
// không I/O.
package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/normalize/decl"
	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
)

const (
	gates = 6
	// budget là thời gian nhiều nhất cho cả sáu cổng; quá là hỏng cổng 2. Một dòng không chạy mãi được (regex là RE2,
	// dòng có trần), nên chỉ cần hỏi giữa các dòng.
	budget = 10 * time.Second
	// maxProblems là số lỗi nhiều nhất in cho một cổng; phần còn lại chỉ đếm.
	maxProblems = 10
)

// titles là tên sáu cổng theo thứ tự.
var titles = [gates]string{
	"compiles",
	"runs on samples and junk within the limits",
	"samples give the stated events with the required OCSF fields",
	"values come from the line, junk is not read, every branch has a sample",
	"IPs, users and hosts of the samples are mapped",
	"samples of the previous revision still give the same fields",
}

// Result là kết quả một cổng. Đạt khi Problems rỗng.
type Result struct {
	Number   int
	Title    string
	Problems []string
	Note     string // chuyện đáng nói dù đạt, như "chưa có bản trước"
	dropped  int    // số lỗi quá maxProblems
}

// Passed báo cổng này đạt.
func (r Result) Passed() bool { return len(r.Problems) == 0 }

// fail ghi một lỗi; quá maxProblems thì chỉ đếm.
func (r *Result) fail(format string, args ...any) {
	if len(r.Problems) >= maxProblems {
		r.dropped++
		return
	}
	r.Problems = append(r.Problems, fmt.Sprintf(format, args...))
}

// Dropped là số lỗi của cổng không nằm trong Problems.
func (r Result) Dropped() int { return r.dropped }

// Report là kết quả kiểm một tệp parser. Name và Version rỗng khi tệp không biên dịch được.
type Report struct {
	Name, Version string
	Results       [gates]Result
}

// Passed đếm số cổng đạt.
func (r Report) Passed() int {
	n := 0
	for _, g := range r.Results {
		if g.Passed() {
			n++
		}
	}
	return n
}

// Summary trả dạng ngắn cho bảng liệt kê, như "6/6".
func (r Report) Summary() string { return fmt.Sprintf("%d/%d", r.Passed(), gates) }

// Err trả nil khi cả sáu cổng đạt, ngược lại một lỗi liệt kê từng cổng hỏng cùng lỗi đầu tiên của nó. Lỗi có thể chép giá
// trị từ dòng mẫu: nó dành cho người đã đưa mẫu vào, không ghi vào log của siem-go.
func (r Report) Err() error {
	var b strings.Builder
	for _, g := range r.Results {
		if !g.Passed() {
			fmt.Fprintf(&b, "\n  gate %d (%s): %s", g.Number, g.Title, g.Problems[0])
			if more := len(g.Problems) - 1 + g.dropped; more > 0 {
				fmt.Fprintf(&b, " (and %d more)", more)
			}
		}
	}
	if b.Len() == 0 {
		return nil
	}
	return fmt.Errorf("%d of %d gates passed; `siemctl parser test` shows every problem:%s", r.Passed(), gates, b.String())
}

// Check chạy sáu cổng và trả id, phiên bản cùng lỗi của Report.Err. Đúng kiểu mà content.ParserStore đòi. Trả id cả khi
// có cổng hỏng, miễn tệp biên dịch được, để người gọi nói được về parser nào. Chặn nhiều nhất budget.
func Check(source, samples, previous []byte) (name, version string, err error) {
	r := Run(context.Background(), source, samples, previous)
	return r.Name, r.Version, r.Err()
}

// parsed là một sự kiện mà một dòng mẫu đọc được sinh ra, cùng điều mẫu nói về nó. Một dòng thường ra một sự kiện; parser
// có split_array thì ra một sự kiện mỗi phần tử, và cổng 3 tới 5 xét từng cái (LLD 13 mục 3.1).
type parsed struct {
	sample  Sample
	want    map[string]any // điều mẫu nói về đúng sự kiện này: Event, hay một mục của Events
	visible string         // dòng của mẫu sau bước mask
	number  int            // thứ tự của mẫu, từ 1
	child   int            // vị trí của sự kiện trong các sự kiện của dòng, từ 0
	total   int            // số sự kiện của dòng
	flat    map[string]any
	// timed là tên nhánh của ca đã nhận sự kiện này khi ca đó là ca lớp 0 đặt time (ADR-0065), rỗng khi không phải.
	timed string
}

// label là cách gọi sự kiện trong lời báo: "sample 3", thêm "event 2" khi dòng sinh nhiều sự kiện.
func (p parsed) label() string {
	if p.total < 2 {
		return fmt.Sprintf("sample %d", p.number)
	}
	return fmt.Sprintf("sample %d event %d", p.number, p.child+1)
}

// Run chạy sáu cổng trên source với samples; previous là tệp mẫu của bản đang chạy, rỗng khi chưa có. Cổng 1 hỏng thì
// các cổng sau không chạy được và cũng tính là hỏng.
func Run(ctx context.Context, source, samples, previous []byte) Report {
	var report Report
	for i := range report.Results {
		report.Results[i] = Result{Number: i + 1, Title: titles[i]}
	}
	g := &report.Results
	program, err := decl.Compile(source)
	if err != nil {
		g[0].fail("%v", err)
		for i := 1; i < gates; i++ {
			g[i].fail("not run: the file does not compile")
		}
		return report
	}
	report.Name, report.Version = program.Name(), program.Version()

	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	list, err := ParseSamples(samples)
	if err != nil {
		g[1].fail("%v", err)
		for i := 2; i < gates; i++ {
			g[i].fail("not run: no usable samples")
		}
		return report
	}

	r := runner{ctx: ctx, program: program, limits: &g[1], visited: map[string]bool{}}
	results := make([]parsed, 0, len(list))
	for i, s := range list {
		number := i + 1
		// lines là tên nhánh ca của từng phần tử đã đọc, đúng thứ tự: dòng thường một phần tử, dòng tách mỗi phần tử một
		// ca (apply báo ca trước cả khi bỏ hay sample). at của parse nói sự kiện nào ứng với phần tử nào.
		var lines []string
		events, at, err := r.parse(s.Line, s.ReceivedAt, func(branch string) {
			r.visited[branch] = true
			if deviceTime, ok := program.CaseOf(branch); ok {
				lines = append(lines, "")
				if deviceTime {
					lines[len(lines)-1] = branch
				}
			}
		})
		switch {
		case s.Dropped:
			if !errors.Is(err, parsers.ErrDropped) {
				g[2].fail("sample %d: the sample says this line is dropped, the parser keeps it", number)
			}
		case err != nil:
			g[2].fail("sample %d: not read: %v", number, err)
		case len(events) != len(s.wants()):
			g[2].fail("sample %d: the line gives %d events, the sample states %d (use \"events\" for a split line)",
				number, len(events), len(s.wants()))
		default:
			// Giá trị đã che thì cổng 5 không đòi nằm ở trường nào.
			masked, _ := program.Mask([]byte(s.Line))
			for child, ev := range events {
				p := parsed{
					sample: s, want: s.wants()[child], visible: string(masked), number: number,
					child: child, total: len(events), flat: flatten(ev),
				}
				if at[child] < len(lines) {
					p.timed = lines[at[child]]
				}
				checkRequired(&g[2], p)
				checkOutcomeStated(&g[2], p)
				checkExpected(&g[2], p.label(), p.want, p.flat)
				results = append(results, p)
			}
		}
	}

	r.checkIPs(&g[3], results)
	r.checkProcesses(&g[3], results)
	checkTimes(&g[3], results)
	checkDeviceTime(&g[2], &g[3], results)
	for _, branch := range program.Branches() {
		if !r.visited[branch] {
			g[3].fail("no sample reaches %s", branch)
		}
	}
	for i, line := range junk() {
		switch events, _, err := r.parse(line, defaultReceived, nil); {
		case err == nil && classOf(events) == ocsf.ClassBase && program.ReadsStructure():
			// Parser đọc cấu trúc được có ca lớp 0 nhận hết (ADR-0050): dòng hỏng định dạng thì bộ đọc đã báo lỗi, nên rác
			// duy nhất tới được đây là sự kiện XML đúng cú pháp của kênh Application, và lớp 0 không biến nó thành đăng
			// nhập (T-81). Parser đọc chữ mà nhận được rác, kể cả bằng lớp 0, vẫn hỏng: đó là ca nhận hết bị cấm.
		case err == nil:
			g[3].fail("junk line %d was read as class %d", i+1, classOf(events))
		case errors.Is(err, parsers.ErrDropped):
			// Ca drop rộng quá mức thì nuốt cả log lạ mà không ai thấy.
			g[3].fail("junk line %d was dropped: the condition of a drop case is too wide", i+1)
		}
	}
	checkCoverage(&g[4], results)
	r.checkPrevious(&g[5], previous)
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		g[1].fail("the gates took more than %s", budget)
	case ctx.Err() != nil:
		g[1].fail("the check was interrupted")
	}
	return report
}

// runner chạy chương trình trên các dòng và gom những gì chỉ cổng 2 quan tâm: panic và quá giờ.
type runner struct {
	ctx     context.Context
	program *decl.Program
	limits  *Result // cổng 2
	visited map[string]bool
}

// parse chạy chương trình trên một dòng, giờ nhận và múi giờ cố định, và trả các sự kiện còn lại của dòng: một, hay
// một mỗi phần tử khi parser tách được mảng. at cùng cỡ với events và nói sự kiện đó là phần tử thứ mấy của dòng (dòng
// không tách thì 0), để người gọi ghép được sự kiện với ca đã nhận nó khi có phần tử bị bỏ. Mọi phần tử bị drop thì trả
// parsers.ErrDropped như một dòng bị drop; một phần tử không đọc được thì cả dòng là lỗi, vì mẫu phải đọc được trọn.
// Panic thành lỗi và ghi vào cổng 2 mà không chép giá trị panic, vì nó thường mang nguyên dòng. Quá giờ thì không chạy
// nữa.
func (r *runner) parse(line string, received time.Time, visit func(string)) (events []ocsf.Event, at []int, err error) {
	if r.ctx.Err() != nil {
		return nil, nil, errors.New("out of time")
	}
	defer func() {
		if recover() != nil {
			r.limits.fail("the parser panicked")
			events, at, err = nil, nil, errors.New("the parser panicked")
		}
	}()
	// Che như Normalizer làm, để mẫu được so với đúng thứ sẽ vào kho.
	payload, _ := r.program.TraceMask([]byte(line), visit)
	in := parsers.Input{Payload: payload, Location: time.UTC, ReceivedAt: received}
	// Split trước rồi mới Parse, đúng thứ tự của Normalizer. visit nil thì TraceSplit không ghi nhánh nào.
	if parts, ok := r.program.TraceSplit(r.ctx, in, nil, visit); ok {
		for i, part := range parts {
			switch {
			case errors.Is(part.Err, parsers.ErrDropped), errors.Is(part.Err, parsers.ErrSampled):
			case part.Err != nil:
				return nil, nil, fmt.Errorf("element %d: %w", i+1, part.Err)
			default:
				events, at = append(events, part.Event), append(at, i)
			}
		}
		if len(events) == 0 {
			return nil, nil, parsers.ErrDropped
		}
		return events, at, nil
	}
	var ev ocsf.Event
	if visit != nil {
		ev, err = r.program.Trace(r.ctx, in, visit)
	} else {
		ev, err = r.program.Parse(r.ctx, in)
	}
	if err != nil {
		return nil, nil, err
	}
	return []ocsf.Event{ev}, []int{0}, nil
}

// classOf trả lớp đầu tiên khác "chưa có lớp" trong các sự kiện của một dòng, hay ocsf.ClassBase khi cả dòng là lớp 0.
func classOf(events []ocsf.Event) uint32 {
	for _, ev := range events {
		if ev.ClassUID != ocsf.ClassBase {
			return ev.ClassUID
		}
	}
	return ocsf.ClassBase
}

// required là trường mà OCSF đòi ở từng lớp ngoài các trường chung, trong những lớp parser ghi được hôm nay. Tên kết
// thúc bằng dấu chấm nghĩa là cần ít nhất một trường của đối tượng đó.
var required = map[uint32][]string{
	ocsf.ClassAuthentication:   {"user.name"},
	ocsf.ClassProcessActivity:  {"process."},
	ocsf.ClassNetworkActivity:  {"dst_endpoint."},
	ocsf.ClassFileActivity:     {"file."},
	ocsf.ClassDNSActivity:      {"query."},
	ocsf.ClassRegistryValue:    {"reg_value."},
	ocsf.ClassHTTPActivity:     {"http_response."},
	ocsf.ClassUserManagement:   {"user.name"},
	ocsf.ClassEventLogActivity: {"log_name"},
}

// checkRequired kiểm các trường OCSF bắt buộc của sự kiện một mẫu. Kiểu thì trình biên dịch đã giữ. Sự kiện "chưa có
// lớp" (ca lớp 0, ADR-0050) không có hành động hay mức nào để đòi; mẫu chờ một lớp mà nhận lớp 0 thì checkExpected bắt.
func checkRequired(g *Result, p parsed) {
	if noClass(p.flat) {
		return
	}
	for _, field := range []string{"class_uid", "activity_id", "severity_id"} {
		if v, ok := p.flat[field].(json.Number); !ok || v.String() == "0" {
			g.fail("%s: %s is not set", p.label(), field)
		}
	}
	class, _ := p.flat["class_uid"].(json.Number)
	n, _ := class.Int64()
	for _, field := range required[uint32(n)] { //nolint:gosec // G115: class_uid do trình biên dịch giữ trong 32 bit
		_, ok := p.flat[field]
		if strings.HasSuffix(field, ".") {
			ok = slices.ContainsFunc(slices.Collect(maps.Keys(p.flat)), func(k string) bool { return strings.HasPrefix(k, field) })
		}
		if !ok {
			g.fail("%s: class %d needs %s", p.label(), n, strings.TrimSuffix(field, "."))
		}
	}
}

// checkOutcomeStated đòi mẫu khai status_id khi parser ghi nó. ADR-0032 không cho loại hành động là hằng số: máy không tự
// biết dòng nào là đăng nhập hỏng, nên mẫu phải nói, và checkExpected so từng dòng. class_uid và activity_id thì
// ParseSamples đã đòi.
func checkOutcomeStated(g *Result, p parsed) {
	if _, set := p.flat["status_id"]; set && p.want["status_id"] == nil {
		g.fail("%s: the parser sets status_id, so the sample must state what it should be", p.label())
	}
}

// checkExpected so từng trường mà mẫu nêu với sự kiện thật. what là cách gọi mẫu trong lời báo.
func checkExpected(g *Result, what string, want, got map[string]any) {
	for _, field := range slices.Sorted(maps.Keys(want)) {
		expected := want[field]
		if text, ok := expected.(string); ok && field == "time" {
			at, err := time.Parse(time.RFC3339Nano, text)
			if err != nil {
				g.fail("%s: time %q is not RFC 3339", what, text)
				continue
			}
			expected = json.Number(fmt.Sprint(at.UnixMilli()))
		}
		actual, ok := got[field]
		switch {
		case !ok:
			g.fail("%s: %s is missing, want %v", what, field, expected)
		case !reflect.DeepEqual(expected, actual):
			g.fail("%s: %s = %#v, want %#v", what, field, actual, expected)
		}
	}
}

// flatten đổi sự kiện thành bảng phẳng "a.b" → giá trị, đúng tên mà tệp parser và tệp mẫu dùng. Đi qua JSON nên tên
// trường luôn là tên của ocsf_json.
func flatten(ev ocsf.Event) map[string]any {
	raw, err := json.Marshal(ev)
	if err != nil {
		return nil // Event chỉ có chữ và số: không xảy ra
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var tree map[string]any
	if err := dec.Decode(&tree); err != nil {
		return nil
	}
	out := map[string]any{}
	var walk func(prefix string, node map[string]any)
	walk = func(prefix string, node map[string]any) {
		for k, v := range node {
			if child, ok := v.(map[string]any); ok {
				walk(prefix+k+".", child)
				continue
			}
			// hashes là danh sách fingerprint của OCSF, còn tệp parser và tệp mẫu gọi nó là hashes.sha256 (ADR-0064).
			if list, ok := v.([]any); ok && k == "hashes" {
				for _, item := range list {
					if sum, ok := item.(map[string]any); ok && sum["algorithm_id"] == json.Number(fmt.Sprint(ocsf.AlgorithmSHA256)) {
						out[prefix+"hashes.sha256"] = sum["value"]
					}
				}
				continue
			}
			out[prefix+k] = v
		}
	}
	walk("", tree)
	return out
}

// checkTimes đòi các mẫu cho ra ít nhất hai giờ khác nhau: một parser ghi giờ cố định hay không đọc giờ thì mọi mẫu ra
// một giờ.
func checkTimes(g *Result, results []parsed) {
	seen := map[string]bool{}
	for _, p := range results {
		if t, ok := p.flat["time"].(json.Number); ok && t.String() != "0" {
			seen[t.String()] = true
		}
	}
	if len(seen) < 2 {
		g.fail("the samples must give at least two different times, so the time is seen to come from the line")
	}
}

// checkDeviceTime là phần của cổng 3 và 4 cho ca lớp 0 đặt time (ADR-0065). time là thứ duy nhất ca đó ghi, nên mọi mẫu
// của nó phải nêu time (cổng 3, so đúng hay sai do checkExpected), và mỗi ca phải có ít nhất một mẫu mà giờ nêu khác giờ
// nhận giả (cổng 4): giờ 0 nghĩa là parser không đọc được giờ nào và Normalizer sẽ lấy giờ nhận, nên cũng không tính.
// Cổng không phân biệt giờ do set đọc với giờ của header syslog; mẫu của parser đi kèm chốt điều đó bằng cách viết hai
// giờ khác nhau.
func checkDeviceTime(stated, origin *Result, results []parsed) {
	shown := map[string]bool{} // nhánh ca → có mẫu cho thấy giờ đọc từ dòng
	var cases []string         // các ca đã thấy, theo thứ tự mẫu, để lời báo ổn định
	for _, p := range results {
		if p.timed == "" {
			continue
		}
		if _, seen := shown[p.timed]; !seen {
			shown[p.timed], cases = false, append(cases, p.timed)
		}
		want, ok := p.want["time"]
		if !ok {
			stated.fail("%s: this case sets time, so the sample must state it", p.label())
			continue
		}
		if at, ok := millis(want); ok && at != 0 && at != p.sample.ReceivedAt.UnixMilli() {
			shown[p.timed] = true
		}
	}
	for _, c := range cases {
		if !shown[c] {
			origin.fail("%s sets time, but no sample states a time other than the receive time, so it is not seen to come from the line", c)
		}
	}
}

// millis đổi giá trị time mà mẫu nêu (chữ RFC 3339 hay số mili giây) sang mili giây epoch; ok là false khi không đổi
// được, và checkExpected đã báo lỗi đó.
func millis(v any) (int64, bool) {
	switch t := v.(type) {
	case string:
		at, err := time.Parse(time.RFC3339Nano, t)
		return at.UnixMilli(), err == nil
	case json.Number:
		n, err := t.Int64()
		return n, err == nil
	}
	return 0, false
}

// classFields là các trường mà một dòng đổi khi nó từ "chưa có lớp" thành có lớp.
var classFields = []string{"class_uid", "category_uid", "activity_id", "type_uid", "severity_id"}

// checkPrevious chạy mẫu của bản đang chạy bằng chương trình mới: trường nào mẫu cũ đòi thì vẫn phải ra đúng, để luật
// đang dựa vào nó không lặng lẽ ngừng khớp. Mỗi sự kiện mẫu cũ nêu phải khớp một sự kiện riêng của bản mới, đúng thứ tự;
// bản mới ra thêm sự kiện (bớt drop, hay thêm split_array) thì không mất gì, như dòng từng bị bỏ nay được giữ.
func (r *runner) checkPrevious(g *Result, previous []byte) {
	if len(bytes.TrimSpace(previous)) == 0 {
		g.Note = "no earlier revision with samples"
		return
	}
	list, err := ParseSamples(previous)
	if err != nil {
		g.fail("samples of the previous revision: %v", err)
		return
	}
	for i, s := range list {
		if s.Dropped {
			continue // bản mới giữ lại dòng từng bỏ thì không mất gì
		}
		events, _, err := r.parse(s.Line, s.ReceivedAt, nil)
		if err != nil {
			g.fail("old sample %d: not read any more: %v", i+1, err)
			continue
		}
		got := make([]map[string]any, len(events))
		for j, ev := range events {
			got[j] = flatten(ev)
		}
		wants := s.wants()
		next := 0 // sự kiện đầu tiên của bản mới chưa được mẫu cũ nào nhận
		for j, want := range wants {
			what := fmt.Sprintf("old sample %d", i+1)
			if len(wants) > 1 {
				what = fmt.Sprintf("old sample %d event %d", i+1, j+1)
			}
			found := slices.IndexFunc(got[next:], func(fields map[string]any) bool {
				var probe Result
				checkExpected(&probe, what, r.stillExpected(s.Line, want, fields), fields)
				return probe.Passed()
			})
			switch {
			case found >= 0:
				next += found + 1
			case next < len(got):
				checkExpected(g, what, r.stillExpected(s.Line, want, got[next]), got[next])
			default:
				g.fail("%s: the line gives %d events now, and none is left for it", what, len(got))
			}
		}
	}
}

// stillExpected bỏ khỏi want của một mẫu cũ những điều mà bản mới được phép đổi, so với sự kiện got của nó.
func (r *runner) stillExpected(line string, want, got map[string]any) map[string]any {
	// Bản mới cho một dòng "chưa có lớp" một lớp là thêm thông tin. Không có ngoại lệ này thì một dòng đã khai lớp 0
	// không bao giờ map được nữa, vì mẫu cũ nằm trong kho và không sửa được. Trường khác của mẫu cũ vẫn phải ra đúng.
	if noClass(want) && !noClass(got) {
		want = maps.Clone(want)
		maps.DeleteFunc(want, func(field string, _ any) bool { return slices.Contains(classFields, field) })
	}
	// Bản mới che thêm một giá trị mà mẫu cũ còn ghi rõ thì không phải đọc sai: không có ngoại lệ này thì không thêm
	// được bước mask cho một parser đang chạy, vì mẫu cũ nằm trong kho và không sửa được.
	if _, changed := r.program.Mask([]byte(line)); changed {
		want = maps.Clone(want)
		maps.DeleteFunc(want, func(field string, _ any) bool {
			v, ok := got[field].(string)
			return ok && strings.Contains(v, "***")
		})
	}
	return want
}
