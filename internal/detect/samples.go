package detect

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/siem-go/internal/query"
)

// Tệp này là khoá tests của tệp luật (LLD 11c mục 3.2 và 3.7): đọc từng mẫu, chạy nó qua bộ lọc của luật, và mức kiểm
// chặt của tệp nằm trong Git. Đây là chỗ duy nhất đọc mẫu.
//
// Một mẫu viết theo một trong hai cách. Bảng trường ({trường: giá trị}) là sự kiện đã chuẩn hoá viết tay: nhanh, nhưng
// không nói gì về parser. Dòng thô ({parser, raw}) đi qua parser thật rồi mới tới bộ lọc, nên parser đổi mà luật hết
// khớp thì mẫu đỏ (F-21).

// RawSample là một mẫu viết bằng dòng log thô.
type RawSample struct {
	Parser   string // tên parser đi kèm, hay "siem-go-audit" cho một dòng của bản sao nhật ký kiểm toán
	Line     string // đúng dòng nguồn gửi tới
	SourceID string // mã nguồn của sự kiện; rỗng thì người chạy đặt một mã giả
}

// Luật tra bảng ("lookup") chạy mẫu trên các bảng viết trong khoá test_tables của chính tệp đó (testtables.go).

// Runner là hai phép người gọi đưa vào để chạy được mọi mẫu. Một trường để nil thì mẫu cần nó là trượt, không phải bỏ
// qua. rulesample.Runner() trả bộ của sản phẩm.
type Runner struct {
	Raw   RunRaw    // mẫu viết bằng dòng log thô
	Table ReadTable // bảng của khoá test_tables
}

// RunRaw đưa một dòng thô qua đúng đường sản phẩm đi (parser rồi cách kho ghi sự kiện) và trả các dòng để bộ lọc xét:
// một, hay nhiều khi parser tách dòng thành nhiều sự kiện; không lỗi thì có ít nhất một. Lỗi khi không có parser đó, hay
// parser không đọc được dòng; lỗi không chép nội dung dòng.
//
// detect khai kiểu này thay vì tự chạy parser vì nó không được biết normalizer (depguard); siemctl và app đưa
// rulesample.Run vào.
type RunRaw func(RawSample) ([]*query.Row, error)

// Sample là kết quả chạy một mục của khoá tests.
type Sample struct {
	Line  int   // dòng của mục trong tệp
	Match bool  // mục viết "match" (true) hay "no_match"
	Raw   bool  // mục là dòng log thô
	Err   error // nil: bộ lọc trả lời đúng như mục nói
}

// RunSamples chạy lại khoá tests của luật r, đọc từ r.Source, và trả kết quả từng mục theo thứ tự trong tệp; luật không
// khai tests thì trả nil. run chạy mẫu dòng thô và dựng bảng của test_tables. Lỗi khi khoá tests không phải danh sách dùng
// được, hay test_tables sai (các *FieldError mang dòng trong tệp, File là r.File); một mục sai thì là Sample có Err.
func RunSamples(r Rule, run Runner) ([]Sample, error) {
	root, err := document([]byte(r.Source))
	if err != nil {
		return nil, err
	}
	if run.Raw == nil {
		run.Raw = noRawRunner
	}
	tests, tables, tablesLine := sampleKeys(root)
	samples, problems, err := samplesOf(tests, tables, tablesLine, r, &run)
	if err != nil {
		return nil, err
	}
	return samples, problemsError(r.File, problems)
}

// sampleKeys tìm giá trị của khoá tests và test_tables trong tệp đã đọc, và dòng của khoá test_tables; nil khi tệp không
// có khoá đó.
func sampleKeys(root *yaml.Node) (tests, tables *yaml.Node, tablesLine int) {
	for i := 0; i+1 < len(root.Content); i += 2 {
		switch k := root.Content[i]; k.Value {
		case "tests":
			tests = root.Content[i+1]
		case testTablesKey:
			tables, tablesLine = root.Content[i+1], k.Line
		}
	}
	return tests, tables, tablesLine
}

// problemsError điền tên tệp vào các chỗ sai rồi gộp thành một lỗi; nil khi không có chỗ nào.
func problemsError(file string, problems []*FieldError) error {
	errs := make([]error, len(problems))
	for i, p := range problems {
		p.File = file
		errs[i] = p
	}
	return errors.Join(errs...)
}

// noRawRunner đứng vào chỗ RunRaw khi người gọi không đưa gì: một mẫu không chạy được không được tính là đạt.
func noRawRunner(RawSample) ([]*query.Row, error) {
	return nil, errors.New("cannot run a raw line here: no parser runner")
}

// SampleErrors chạy RunSamples và gộp các mục trượt thành lỗi có dòng và khoá như lỗi của Parse; nil khi mọi mục đạt.
// Cổng REST và trang web gọi nó khi lưu luật, vì Parse không chạy mẫu dòng thô, cũng không chạy mẫu của luật tra bảng.
func SampleErrors(file string, r Rule, run Runner) error {
	r.File = file
	samples, err := RunSamples(r, run)
	if err != nil {
		if _, located := errors.AsType[*FieldError](err); located {
			return err
		}
		return fmt.Errorf("%s: %w", file, err)
	}
	var errs []error
	for _, s := range samples {
		if s.Err != nil {
			errs = append(errs, &FieldError{File: file, Line: s.Line, Key: "tests", Err: s.Err})
		}
	}
	return errors.Join(errs...)
}

// Check trả mức kiểm của tệp luật nằm trong Git, cho "siemctl rule validate", "diff" và "sync": mọi điều Parse đòi, mọi
// mẫu đúng kể cả dòng thô và luật tra bảng (chạy bằng run), và luật không phải nháp phải có ít nhất một mẫu match và một mẫu no_match.
// Thiếu một bên thì không ai biết bộ lọc có đang lọc đúng thứ, hay đang nhận tất cả (ADR-0034). Nháp được miễn vì luật
// chỉ rời nháp khi đã có mẫu.
//
// Parse không đòi điều này: đòi ở đó là làm hỏng "siemctl migrate up" của một bản cài đang chạy và chặn sửa luật cũ
// trên web. Lỗi có cùng dạng *FieldError như của Parse.
func Check(run Runner) func(file string, data []byte) (Rule, error) {
	return func(file string, data []byte) (Rule, error) {
		r, err := Parse(file, data)
		if err != nil {
			return r, err
		}
		r.File = file
		samples, err := RunSamples(r, run)
		if err != nil {
			if _, located := errors.AsType[*FieldError](err); located {
				return Rule{}, err
			}
			return Rule{}, fmt.Errorf("%s: %w", file, err)
		}
		var match, noMatch bool
		var errs []error
		for _, s := range samples {
			if s.Err != nil {
				errs = append(errs, &FieldError{File: file, Line: s.Line, Key: "tests", Err: s.Err})
			}
			if s.Match {
				match = true
			} else {
				noMatch = true
			}
		}
		if len(errs) > 0 {
			return Rule{}, errors.Join(errs...)
		}
		if r.Mode == ModeDraft {
			return r, nil
		}
		var missing []string
		if !match {
			missing = append(missing, "match")
		}
		// Bộ lọc "*" nhận mọi sự kiện, nên không viết được mẫu không khớp nào; trừ luật tra bảng có "where", thứ vẫn
		// loại được sự kiện.
		if !noMatch && (r.Plan.Filter != nil || len(r.Plan.TableNames()) > 0 && slices.ContainsFunc(r.Plan.Pre, isWhere)) {
			missing = append(missing, "no_match")
		}
		if len(missing) > 0 {
			hint := ""
			if len(r.Plan.TableNames()) > 0 {
				hint = `; a rule that uses "lookup" also needs "test_tables" with the table rows`
			}
			// Thiếu cả khoá thì không có dòng của nó: chỉ vào đầu tệp, nơi khoá id đứng.
			return Rule{}, &FieldError{
				File: file, Line: cmp.Or(r.lines["tests"], r.lines["id"]), Key: "tests",
				Err: fmt.Errorf("a rule that is not a draft needs at least one %s sample%s", strings.Join(missing, " and one "), hint),
			}
		}
		return r, nil
	}
}

// isWhere báo lệnh s là một "where", lệnh duy nhất sau bộ lọc bỏ được sự kiện.
func isWhere(s query.Stage) bool {
	_, ok := s.(*query.Where)
	return ok
}

// Carried trả tên các trường mà sự kiện của một mẫu "match" dạng dòng thô phải mang: khoá gom và trường được đếm của
// stats, thực thể của cảnh báo, và khoá "requires". Bộ lọc khớp chưa đủ: thiếu các trường này thì cảnh báo ra sai hay
// không có thực thể.
func (r Rule) Carried() []string {
	out := slices.Clone(r.Requires)
	if r.Plan != nil {
		out = append(out, r.Plan.Grouped()...)
	}
	for _, f := range r.entity {
		out = append(out, f.String())
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// systemFields là các trường do đường ống ghi chứ không do parser đọc ra, nên phá parser không bỏ được chúng.
var systemFields = map[string]bool{"source_id": true, "parser": true, "parse_error": true, "raw_data": true, "event_id": true}

// ParserFields trả tên các trường luật cần mà parser phải đọc ra: những gì câu truy vấn đọc, cộng Carried, trừ trường do
// đường ống ghi. Bài thử phá parser trong CI bỏ lần lượt từng trường này (F-21).
func (r Rule) ParserFields() []string {
	out := r.Carried()
	if r.Plan != nil {
		out = append(out, r.Plan.Reads()...)
	}
	slices.Sort(out)
	return slices.DeleteFunc(slices.Compact(out), func(name string) bool { return systemFields[name] })
}

// samplesOf chạy từng mục của tests (giá trị của khoá tests) qua luật r, với các bảng của tables (giá trị của khoá
// test_tables, nằm ở dòng tablesLine). r.Plan nil (câu sai, đã được báo ở khoá query) thì chỉ kiểm dạng.
//
// run nil là đọc tệp mà không có gì bên ngoài (Parse): mẫu dòng thô và mẫu của luật tra bảng chỉ được kiểm dạng, vì
// chạy chúng cần parser và bộ đọc bảng. Trả kết quả từng mục, các chỗ sai của test_tables (File chưa điền), và lỗi khi
// tests không phải danh sách dùng được.
func samplesOf(tests, tables *yaml.Node, tablesLine int, r Rule, run *Runner) ([]Sample, []*FieldError, error) {
	reads := r.Plan != nil && len(r.Plan.TableNames()) > 0
	var list []testTable
	var problems []*FieldError
	switch {
	case tables == nil && tests != nil && reads:
		problems = append(problems, &FieldError{Line: tests.Line, Key: testTablesKey, Err: fmt.Errorf(
			`the samples of a rule that uses "lookup" need a "test_tables" key with a CSV for %s`,
			strings.Join(r.Plan.TableNames(), ", "))})
	case tables != nil && tests == nil:
		problems = append(problems, &FieldError{Line: tablesLine, Key: testTablesKey, Err: errors.New(
			`only serves "tests", and this file has none`)})
	case tables != nil:
		list, problems = testTables(tables, tablesLine, r)
	}
	if tests == nil {
		return nil, problems, nil
	}
	if tests.Kind != yaml.SequenceNode || len(tests.Content) > maxSamples {
		return nil, problems, fmt.Errorf("must be a list of at most %d sample events, each {match: {…}} or {no_match: {…}}", maxSamples)
	}
	// Mẫu không có bảng first_seen: khoá có giá trị được coi là đã biết, tuổi 0 (xem query.Plan.StubSeen). r là bản chép,
	// nên luật trả về không đổi.
	if r.Plan != nil {
		r.Plan = r.Plan.StubSeen()
	}
	// runnable là các mẫu chạy được ngay: luật không tra bảng, hay luật tra bảng đã gắn được vào bảng của tệp.
	runnable := r.Plan != nil && (!reads || run != nil && len(problems) == 0)
	if runnable && reads {
		bound, bad := bindTestTables(r, list, tablesLine, run.Table)
		if len(bad) > 0 {
			return nil, bad, nil
		}
		r = bound
	}
	out := make([]Sample, len(tests.Content))
	for i, item := range tests.Content {
		s := &out[i]
		s.Line = item.Line
		want, event, raw, err := sample(item)
		s.Match = want
		s.Raw = raw != nil
		switch {
		case err != nil || !runnable:
		case raw == nil:
			var got bool
			if got, err = r.Plan.MatchEvent(event); err == nil {
				err = verdict(got, want, "event")
			}
		case run != nil:
			err = r.runRaw(want, *raw, run.Raw)
		}
		if err != nil {
			s.Err = fmt.Errorf("item %d: %w", i+1, err)
		}
	}
	// Có test_tables sai thì không mẫu nào của luật tra bảng đã chạy: trả chỗ sai, không trả mẫu "đạt" chưa hề chạy.
	if run != nil && len(problems) > 0 {
		return nil, problems, nil
	}
	return out, problems, nil
}

// runRaw chạy một mẫu dòng thô: đưa dòng qua parser, xét bộ lọc trên từng sự kiện của dòng. Mẫu "match" (want) đòi ít
// nhất một sự kiện khớp, và mọi sự kiện khớp mang đủ Carried: thiếu ở một cái là có cảnh báo không thực thể. Mẫu
// "no_match" đòi không sự kiện nào khớp. Trả lý do trượt.
func (r Rule) runRaw(want bool, raw RawSample, run RunRaw) error {
	rows, err := run(raw)
	if err != nil {
		return err
	}
	var matched []*query.Row
	for _, row := range rows {
		if r.Plan.MatchRow(row) {
			matched = append(matched, row)
		}
	}
	if err := verdict(len(matched) > 0, want, "line"); err != nil {
		return err
	}
	if !want {
		return nil
	}
	for _, row := range matched {
		for _, name := range r.Carried() {
			if row.Value(name) == "" {
				return fmt.Errorf("the event that parser %q makes from this line has no %s", raw.Parser, name)
			}
		}
	}
	return nil
}

// verdict so câu trả lời got của bộ lọc với điều mục nói (want); what là "event" hay "line" cho lời lỗi.
func verdict(got, want bool, what string) error {
	switch {
	case got && !want:
		return fmt.Errorf("the filter matches this %s, but the item says no_match", what)
	case !got && want:
		return fmt.Errorf("the filter does not match this %s, but the item says match", what)
	}
	return nil
}

// sample đọc một mục của tests: want là true với "match". Mục là bảng trường thì trả event, tên trường và chữ của nó
// (giá trị null là trường không có). Mục có khoá "raw" là dòng thô và trả raw; "raw" không phải tên trường nào, nên hai
// cách viết không lẫn được.
func sample(item *yaml.Node) (want bool, event map[string]string, raw *RawSample, err error) {
	shape := errors.New("must be {match: {field: value}}, {match: {parser: name, raw: line}}, or the same with no_match")
	if item.Kind != yaml.MappingNode || len(item.Content) != 2 {
		return false, nil, nil, shape
	}
	side, fields := item.Content[0].Value, item.Content[1]
	if side != "match" && side != "no_match" || fields.Kind != yaml.MappingNode {
		return false, nil, nil, shape
	}
	want = side == "match"
	event = map[string]string{}
	for i := 0; i+1 < len(fields.Content); i += 2 {
		name, v := fields.Content[i].Value, fields.Content[i+1]
		if _, dup := event[name]; dup {
			return want, nil, nil, fmt.Errorf("%s: given twice", name)
		}
		if v.Kind != yaml.ScalarNode {
			return want, nil, nil, fmt.Errorf("%s: must be a single value", name)
		}
		if v.ShortTag() != "!!null" {
			event[name] = v.Value
		} else {
			event[name] = ""
		}
	}
	if _, isRaw := event["raw"]; !isRaw {
		return want, event, nil, nil
	}
	raw = &RawSample{Parser: event["parser"], SourceID: event["source_id"], Line: strings.TrimSuffix(event["raw"], "\n")}
	for _, name := range []string{"raw", "parser", "source_id"} {
		delete(event, name)
	}
	switch {
	case len(event) > 0:
		return want, nil, raw, errors.New("a raw-line sample takes only parser, raw and source_id")
	case raw.Parser == "" || raw.Line == "":
		return want, nil, raw, errors.New("a raw-line sample needs both parser and raw")
	}
	return want, nil, raw, nil
}
