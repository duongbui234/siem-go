package detect

import (
	"cmp"
	"errors"
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/siem-go/internal/query"
)

// Tệp này là khoá tests của tệp luật (LLD 11c mục 3.2): đọc các sự kiện giả, chạy chúng qua bộ lọc của luật, và mức
// kiểm chặt của tệp nằm trong Git. Đây là chỗ duy nhất đọc mẫu, nên khi mẫu thành dòng log thô đi qua parser (ticket 19)
// thì chỉ tệp này đổi.

// Sample là kết quả chạy một mục của khoá tests.
type Sample struct {
	Line  int   // dòng của mục trong tệp
	Match bool  // mục viết "match" (true) hay "no_match"
	Err   error // nil: bộ lọc trả lời đúng như mục nói
}

// RunSamples chạy lại khoá tests của luật r, đọc từ r.Source, và trả kết quả từng mục theo thứ tự trong tệp; luật không
// khai tests thì trả nil. Lỗi chỉ khi khoá tests không phải danh sách dùng được; mục sai là Sample có Err.
func RunSamples(r Rule) ([]Sample, error) {
	root, err := document([]byte(r.Source))
	if err != nil {
		return nil, err
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "tests" {
			return samplesOf(root.Content[i+1], r.Plan)
		}
	}
	return nil, nil
}

// Check là mức kiểm của tệp luật nằm trong Git, cho "siemctl rule validate", "diff" và "sync": mọi điều Parse đòi, cộng
// mẫu. Luật không phải nháp phải có ít nhất một mẫu match và một mẫu no_match; thiếu một bên thì không ai biết bộ lọc có
// đang lọc đúng thứ, hay đang nhận tất cả (ADR-0034). Nháp được miễn vì luật chỉ rời nháp khi đã có mẫu.
//
// Parse không đòi điều này: đòi ở đó là làm hỏng "siemctl migrate up" của một bản cài đang chạy và chặn sửa luật cũ
// trên web. Lỗi có cùng dạng *FieldError như của Parse.
func Check(file string, data []byte) (Rule, error) {
	r, err := Parse(file, data)
	if err != nil || r.Mode == ModeDraft {
		return r, err
	}
	samples, err := RunSamples(r)
	if err != nil {
		return Rule{}, fmt.Errorf("%s: %w", file, err)
	}
	var match, noMatch bool
	for _, s := range samples {
		if s.Match {
			match = true
		} else {
			noMatch = true
		}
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

// samplesOf chạy từng mục của node, giá trị của khoá tests, qua bộ lọc của plan. plan nil (câu sai, đã được báo ở khoá
// query) thì chỉ kiểm dạng. Trả lỗi khi node không phải danh sách dùng được.
func samplesOf(node *yaml.Node, plan *query.Plan) ([]Sample, error) {
	if node.Kind != yaml.SequenceNode || len(node.Content) > maxSamples {
		return nil, fmt.Errorf("must be a list of at most %d sample events, each {match: {…}} or {no_match: {…}}", maxSamples)
	}
	out := make([]Sample, len(node.Content))
	for i, item := range node.Content {
		want, event, err := sample(item)
		if err == nil && plan != nil {
			var got bool
			got, err = plan.MatchEvent(event)
			switch {
			case err != nil:
			case got && !want:
				err = errors.New("the filter matches this event, but the item says no_match")
			case !got && want:
				err = errors.New("the filter does not match this event, but the item says match")
			}
		}
		out[i] = Sample{Line: item.Line, Match: want}
		if err != nil {
			out[i].Err = fmt.Errorf("item %d: %w", i+1, err)
		}
	}
	return out, nil
}

// sample đọc một mục của tests: want là true với "match". event là tên trường và chữ của nó; giá trị null là trường
// không có.
func sample(item *yaml.Node) (want bool, event map[string]string, err error) {
	shape := errors.New("must be {match: {field: value}} or {no_match: {field: value}}")
	if item.Kind != yaml.MappingNode || len(item.Content) != 2 {
		return false, nil, shape
	}
	verdict, fields := item.Content[0].Value, item.Content[1]
	if verdict != "match" && verdict != "no_match" || fields.Kind != yaml.MappingNode {
		return false, nil, shape
	}
	event = map[string]string{}
	for i := 0; i+1 < len(fields.Content); i += 2 {
		name, v := fields.Content[i].Value, fields.Content[i+1]
		if _, dup := event[name]; dup {
			return false, nil, fmt.Errorf("%s: given twice", name)
		}
		if v.Kind != yaml.ScalarNode {
			return false, nil, fmt.Errorf("%s: must be a single value", name)
		}
		if v.ShortTag() != "!!null" {
			event[name] = v.Value
		} else {
			event[name] = ""
		}
	}
	return verdict == "match", event, nil
}
