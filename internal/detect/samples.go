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

// RunRaw đưa một dòng thô qua đúng đường sản phẩm đi (parser rồi cách kho ghi sự kiện) và trả dòng để bộ lọc xét. Lỗi
// khi không có parser đó, hay parser không đọc được dòng; lỗi không chép nội dung dòng.
//
// detect khai kiểu này thay vì tự chạy parser vì nó không được biết normalizer (depguard); siemctl và app đưa
// rulesample.Run vào.
type RunRaw func(RawSample) (*query.Row, error)

// Sample là kết quả chạy một mục của khoá tests.
type Sample struct {
	Line  int   // dòng của mục trong tệp
	Match bool  // mục viết "match" (true) hay "no_match"
	Raw   bool  // mục là dòng log thô
	Err   error // nil: bộ lọc trả lời đúng như mục nói
}

// RunSamples chạy lại khoá tests của luật r, đọc từ r.Source, và trả kết quả từng mục theo thứ tự trong tệp; luật không
// khai tests thì trả nil. run chạy các mẫu dòng thô; nil thì mẫu như vậy là trượt, không phải bỏ qua. Lỗi chỉ khi khoá
// tests không phải danh sách dùng được; mục sai là Sample có Err.
func RunSamples(r Rule, run RunRaw) ([]Sample, error) {
	root, err := document([]byte(r.Source))
	if err != nil {
		return nil, err
	}
	if run == nil {
		run = noRawRunner
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "tests" {
			return samplesOf(root.Content[i+1], r, run)
		}
	}
	return nil, nil
}

// noRawRunner đứng vào chỗ RunRaw khi người gọi không đưa gì: một mẫu không chạy được không được tính là đạt.
func noRawRunner(RawSample) (*query.Row, error) {
	return nil, errors.New("cannot run a raw line here: no parser runner")
}

// SampleErrors chạy RunSamples và gộp các mục trượt thành lỗi có dòng và khoá như lỗi của Parse; nil khi mọi mục đạt.
// Cổng REST và trang web gọi nó khi lưu luật, vì Parse không chạy mẫu dòng thô.
func SampleErrors(file string, r Rule, run RunRaw) error {
	samples, err := RunSamples(r, run)
	if err != nil {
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
// mẫu đúng kể cả dòng thô (chạy bằng run), và luật không phải nháp phải có ít nhất một mẫu match và một mẫu no_match.
// Thiếu một bên thì không ai biết bộ lọc có đang lọc đúng thứ, hay đang nhận tất cả (ADR-0034). Nháp được miễn vì luật
// chỉ rời nháp khi đã có mẫu.
//
// Parse không đòi điều này: đòi ở đó là làm hỏng "siemctl migrate up" của một bản cài đang chạy và chặn sửa luật cũ
// trên web. Lỗi có cùng dạng *FieldError như của Parse.
func Check(run RunRaw) func(file string, data []byte) (Rule, error) {
	return func(file string, data []byte) (Rule, error) {
		r, err := Parse(file, data)
		if err != nil {
			return r, err
		}
		samples, err := RunSamples(r, run)
		if err != nil {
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
		// Luật tra bảng không viết được mẫu (samplesOf), nên không đòi.
		if r.Mode == ModeDraft || len(r.Plan.TableNames()) > 0 {
			return r, nil
		}
		var missing []string
		if !match {
			missing = append(missing, "match")
		}
		// Bộ lọc "*" nhận mọi sự kiện, nên không viết được mẫu không khớp nào.
		if !noMatch && r.Plan.Filter != nil {
			missing = append(missing, "no_match")
		}
		if len(missing) > 0 {
			// Thiếu cả khoá thì không có dòng của nó: chỉ vào đầu tệp, nơi khoá id đứng.
			return Rule{}, &FieldError{
				File: file, Line: cmp.Or(r.lines["tests"], r.lines["id"]), Key: "tests",
				Err: fmt.Errorf("a rule that is not a draft needs at least one %s sample", strings.Join(missing, " and one ")),
			}
		}
		return r, nil
	}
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

// samplesOf chạy từng mục của node, giá trị của khoá tests, qua luật r. r.Plan nil (câu sai, đã được báo ở khoá query)
// thì chỉ kiểm dạng. run nil là đọc tệp mà không có parser (Parse): mẫu dòng thô cũng chỉ kiểm dạng. Trả lỗi khi node
// không phải danh sách dùng được.
func samplesOf(node *yaml.Node, r Rule, run RunRaw) ([]Sample, error) {
	// Mẫu là một sự kiện đứng một mình, chưa có chỗ khai nội dung bảng tra đi kèm (khoá "lookup" của mẫu, ticket 31), nên
	// luật tra bảng chưa kiểm được bằng mẫu (TD-95).
	if r.Plan != nil && len(r.Plan.TableNames()) > 0 {
		return nil, errors.New(`sample events cannot check a rule that uses "lookup" yet: remove the "tests" key`)
	}
	if node.Kind != yaml.SequenceNode || len(node.Content) > maxSamples {
		return nil, fmt.Errorf("must be a list of at most %d sample events, each {match: {…}} or {no_match: {…}}", maxSamples)
	}
	out := make([]Sample, len(node.Content))
	for i, item := range node.Content {
		s := &out[i]
		s.Line = item.Line
		want, event, raw, err := sample(item)
		s.Match = want
		s.Raw = raw != nil
		switch {
		case err != nil || r.Plan == nil:
		case raw == nil:
			var got bool
			if got, err = r.Plan.MatchEvent(event); err == nil {
				err = verdict(got, want, "event")
			}
		case run != nil:
			err = r.runRaw(want, *raw, run)
		}
		if err != nil {
			s.Err = fmt.Errorf("item %d: %w", i+1, err)
		}
	}
	return out, nil
}

// runRaw chạy một mẫu dòng thô: đưa dòng qua parser, xét bộ lọc, và với mẫu "match" (want) đòi sự kiện mang đủ Carried.
// Trả lý do trượt.
func (r Rule) runRaw(want bool, raw RawSample, run RunRaw) error {
	row, err := run(raw)
	if err != nil {
		return err
	}
	if err := verdict(r.Plan.MatchRow(row), want, "line"); err != nil {
		return err
	}
	if !want {
		return nil
	}
	for _, name := range r.Carried() {
		if row.Value(name) == "" {
			return fmt.Errorf("the event that parser %q makes from this line has no %s", raw.Parser, name)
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
