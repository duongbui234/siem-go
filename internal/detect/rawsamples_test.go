package detect_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/query"
)

// rawRule là một luật hợp lệ chờ thêm mẫu dòng thô.
const rawRule = `id: thu
version: 1
name: Thử
severity: low
mode: record
every: 1m
window: 5m
entity: [src_endpoint.ip]
requires: [user.name]
query: class_uid=3002 | stats count() as lan by src_endpoint.ip
tests:
`

// fakeRun đứng thay parser: dòng là "lớp địa-chỉ tên" cách nhau bằng dấu cách, "-" là trường không có. Nhiều sự kiện
// của một dòng tách được viết cách nhau bằng ";".
func fakeRun(s detect.RawSample) ([]*query.Row, error) {
	var rows []*query.Row
	for part := range strings.SplitSeq(s.Line, ";") {
		parts := strings.Fields(part)
		if s.Parser != "gia" || len(parts) != 3 {
			return nil, errors.New("cannot read")
		}
		row := &query.Row{}
		for i, f := range []query.Field{query.FieldClassUID, query.FieldSrcIP, query.FieldUserName} {
			if parts[i] != "-" {
				row.Values[f] = parts[i]
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// TestCheck_RawSamples: dạng của mẫu dòng thô, phép chạy, và đòi hỏi sự kiện mang đủ thực thể, khoá gom và requires.
// Parse không chạy dòng thô nên nhận cả mẫu trượt, miễn đúng dạng.
func TestCheck_RawSamples(t *testing.T) {
	t.Parallel()
	const good = `  - match: {parser: gia, raw: "3002 45.9.1.2 root"}
  - no_match: {parser: gia, raw: "1001 45.9.1.2 root"}
`
	for _, tt := range []struct {
		name, tests string
		check       string // đoạn phải có trong lỗi của Check; rỗng là đạt
		parse       bool   // Parse cũng phải lỗi
	}{
		{name: "đạt", tests: good},
		{name: "bộ lọc trả lời sai", tests: good + `  - match: {parser: gia, raw: "1001 45.9.1.2 root"}`, check: "does not match this line"},
		{name: "thiếu khoá gom", tests: good + `  - match: {parser: gia, raw: "3002 - root"}`, check: "has no src_endpoint.ip"},
		{name: "thiếu requires", tests: good + `  - match: {parser: gia, raw: "3002 45.9.1.2 -"}`, check: "has no user.name"},
		{name: "parser không đọc được", tests: good + `  - no_match: {parser: khac, raw: "x"}`, check: "cannot read"},
		// Dòng tách ra nhiều sự kiện: một cái khớp là đủ cho match, không cái nào được khớp cho no_match, và mọi cái khớp
		// phải mang đủ thực thể.
		{name: "dòng tách, một sự kiện khớp", tests: good + `  - match: {parser: gia, raw: "1001 - -; 3002 45.9.1.2 root"}`},
		{name: "dòng tách, no_match mà có cái khớp", tests: good + `  - no_match: {parser: gia, raw: "1001 - -; 3002 45.9.1.2 root"}`, check: "matches this line"},
		{name: "dòng tách, cái khớp thiếu thực thể", tests: good + `  - match: {parser: gia, raw: "3002 45.9.1.2 root; 3002 - root"}`, check: "has no src_endpoint.ip"},
		{name: "thiếu parser", tests: good + `  - match: {raw: "x"}`, check: "needs both parser and raw", parse: true},
		{name: "khoá thừa", tests: good + `  - match: {parser: gia, raw: "x", user.name: a}`, check: "takes only parser, raw and source_id", parse: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data := []byte(rawRule + tt.tests + "\n")
			_, err := detect.Check(detect.Runner{Raw: fakeRun})("thu.yaml", data)
			if tt.check == "" && err != nil || tt.check != "" && (err == nil || !strings.Contains(err.Error(), tt.check)) {
				t.Errorf("Check = %v, muốn %q", err, tt.check)
			}
			if _, err := detect.Parse("thu.yaml", data); (err != nil) != tt.parse {
				t.Errorf("Parse = %v, muốn lỗi: %v", err, tt.parse)
			}
		})
	}
	// Không có parser thì mẫu dòng thô không được tính là đạt.
	if _, err := detect.Check(detect.Runner{})("thu.yaml", []byte(rawRule+good)); err == nil || !strings.Contains(err.Error(), "no parser runner") {
		t.Errorf("Check(nil) = %v", err)
	}
}

// TestRule_ParserFields: trường của parser gồm câu đọc gì, thực thể và requires; trường của đường ống thì không.
func TestRule_ParserFields(t *testing.T) {
	t.Parallel()
	r, err := detect.Parse("thu.yaml", []byte(strings.ReplaceAll(rawRule, "class_uid=3002", "source_id=a class_uid=3002")+
		`  - match: {parser: gia, raw: "3002 45.9.1.2 root"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := r.ParserFields(), []string{"class_uid", "src_endpoint.ip", "user.name"}; !slices.Equal(got, want) {
		t.Errorf("ParserFields = %v, muốn %v", got, want)
	}
}

// TestParse_Requires: requires chỉ nhận tên trường có thật, không lặp.
func TestParse_Requires(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"user.name", "[khong_co]", "[user.name, user.name]", "[1]"} {
		data := strings.ReplaceAll(rawRule, "requires: [user.name]", "requires: "+bad)
		data = strings.TrimSuffix(data, "tests:\n")
		if _, err := detect.Parse("thu.yaml", []byte(data)); err == nil || !strings.Contains(err.Error(), "requires") {
			t.Errorf("requires: %s → %v", bad, err)
		}
	}
}
