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

// parsed là kết quả chạy parser trên một dòng mẫu.
type parsed struct {
	sample  Sample
	visible string // dòng của mẫu sau bước mask
	number  int    // thứ tự của mẫu, từ 1
	flat    map[string]any
	ok      bool // đọc được, không lỗi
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
		p := parsed{sample: s, number: i + 1}
		ev, err := r.parse(s.Line, s.ReceivedAt, func(branch string) { r.visited[branch] = true })
		switch {
		case s.Dropped:
			if !errors.Is(err, parsers.ErrDropped) {
				g[2].fail("sample %d: the sample says this line is dropped, the parser keeps it", p.number)
			}
		case err != nil:
			g[2].fail("sample %d: not read: %v", p.number, err)
		default:
			p.flat, p.ok = flatten(ev), true
			checkRequired(&g[2], p)
			checkOutcomeStated(&g[2], p)
			checkExpected(&g[2], fmt.Sprintf("sample %d", p.number), s.Event, p.flat)
		}
		results = append(results, p)
	}

	r.checkIPs(&g[3], results)
	r.checkProcesses(&g[3], results)
	checkTimes(&g[3], results)
	for _, branch := range program.Branches() {
		if !r.visited[branch] {
			g[3].fail("no sample reaches %s", branch)
		}
	}
	for i, line := range junk() {
		switch ev, err := r.parse(line, defaultReceived, nil); {
		case err == nil && ev.ClassUID == ocsf.ClassBase && program.ReadsStructure():
			// Parser đọc cấu trúc được có ca lớp 0 nhận hết (ADR-0050): dòng hỏng định dạng thì bộ đọc đã báo lỗi, nên rác
			// duy nhất tới được đây là sự kiện XML đúng cú pháp của kênh Application, và lớp 0 không biến nó thành đăng
			// nhập (T-81). Parser đọc chữ mà nhận được rác, kể cả bằng lớp 0, vẫn hỏng: đó là ca nhận hết bị cấm.
		case err == nil:
			g[3].fail("junk line %d was read as class %d", i+1, ev.ClassUID)
		case errors.Is(err, parsers.ErrDropped):
			// Ca drop rộng quá mức thì nuốt cả log lạ mà không ai thấy.
			g[3].fail("junk line %d was dropped: the condition of a drop case is too wide", i+1)
		}
	}
	// Giá trị đã che thì không đòi nằm ở trường nào.
	for i := range results {
		masked, _ := program.Mask([]byte(results[i].sample.Line))
		results[i].visible = string(masked)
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

// parse chạy chương trình trên một dòng, giờ nhận và múi giờ cố định. Panic thành lỗi và ghi vào cổng 2 mà không chép giá
// trị panic, vì nó thường mang nguyên dòng. Quá giờ thì không chạy nữa.
func (r *runner) parse(line string, received time.Time, visit func(string)) (ev ocsf.Event, err error) {
	if r.ctx.Err() != nil {
		return ocsf.Event{}, errors.New("out of time")
	}
	defer func() {
		if recover() != nil {
			r.limits.fail("the parser panicked")
			err = errors.New("the parser panicked")
		}
	}()
	// Che như Normalizer làm, để mẫu được so với đúng thứ sẽ vào kho.
	payload, _ := r.program.TraceMask([]byte(line), visit)
	in := parsers.Input{Payload: payload, Location: time.UTC, ReceivedAt: received}
	if visit != nil {
		return r.program.Trace(r.ctx, in, visit)
	}
	return r.program.Parse(r.ctx, in)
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
			g.fail("sample %d: %s is not set", p.number, field)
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
			g.fail("sample %d: class %d needs %s", p.number, n, strings.TrimSuffix(field, "."))
		}
	}
}

// checkOutcomeStated đòi mẫu khai status_id khi parser ghi nó. ADR-0032 không cho loại hành động là hằng số: máy không tự
// biết dòng nào là đăng nhập hỏng, nên mẫu phải nói, và checkExpected so từng dòng. class_uid và activity_id thì
// ParseSamples đã đòi.
func checkOutcomeStated(g *Result, p parsed) {
	if _, set := p.flat["status_id"]; set && p.sample.Event["status_id"] == nil {
		g.fail("sample %d: the parser sets status_id, so the sample must state what it should be", p.number)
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

// classFields là các trường mà một dòng đổi khi nó từ "chưa có lớp" thành có lớp.
var classFields = []string{"class_uid", "category_uid", "activity_id", "type_uid", "severity_id"}

// checkPrevious chạy mẫu của bản đang chạy bằng chương trình mới: trường nào mẫu cũ đòi thì vẫn phải ra đúng, để luật
// đang dựa vào nó không lặng lẽ ngừng khớp.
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
		ev, err := r.parse(s.Line, s.ReceivedAt, nil)
		if err != nil {
			g.fail("old sample %d: not read any more: %v", i+1, err)
			continue
		}
		want, got := s.Event, flatten(ev)
		// Bản mới cho một dòng "chưa có lớp" một lớp là thêm thông tin. Không có ngoại lệ này thì một dòng đã khai lớp 0
		// không bao giờ map được nữa, vì mẫu cũ nằm trong kho và không sửa được. Trường khác của mẫu cũ vẫn phải ra đúng.
		if noClass(want) && !noClass(got) {
			want = maps.Clone(want)
			maps.DeleteFunc(want, func(field string, _ any) bool { return slices.Contains(classFields, field) })
		}
		// Bản mới che thêm một giá trị mà mẫu cũ còn ghi rõ thì không phải đọc sai: không có ngoại lệ này thì không thêm
		// được bước mask cho một parser đang chạy, vì mẫu cũ nằm trong kho và không sửa được.
		if _, changed := r.program.Mask([]byte(s.Line)); changed {
			want = maps.Clone(want)
			maps.DeleteFunc(want, func(field string, _ any) bool {
				v, ok := got[field].(string)
				return ok && strings.Contains(v, "***")
			})
		}
		checkExpected(g, fmt.Sprintf("old sample %d", i+1), want, got)
	}
}
