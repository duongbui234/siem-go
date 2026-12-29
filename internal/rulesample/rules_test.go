package rulesample_test

import (
	"io/fs"
	"slices"
	"testing"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/rulesample"
)

// Hai bài ở đây là F-21 cho luật đi kèm: mẫu là dòng log thô đi qua parser thật, và phá parser thì mẫu phải đỏ.
// `make rules-check` chạy chúng.

// shippedRules đọc mọi luật nhúng trong binary.
func shippedRules(t *testing.T) []detect.Rule {
	t.Helper()
	files, err := fs.Glob(content.Rules, "rules/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("không thấy luật đi kèm: %v", err)
	}
	rules := make([]detect.Rule, 0, len(files))
	for _, file := range files {
		data, err := content.Rules.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		r, err := detect.Parse(file, data)
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, r)
	}
	return rules
}

// samplesOf chạy mẫu của r bằng run.
func samplesOf(t *testing.T, r detect.Rule, run detect.RunRaw) []detect.Sample {
	t.Helper()
	samples, err := detect.RunSamples(r, run)
	if err != nil {
		t.Fatalf("%s: %v", r.ID, err)
	}
	return samples
}

// TestRules_RawSamples_F21: mỗi luật đi kèm có ít nhất hai mẫu match và hai mẫu no_match, đều là dòng thô và đều đúng;
// ít nhất một mẫu no_match "gần giống", tức cùng parser và cùng lớp sự kiện với một mẫu match, nên bộ lọc thật sự phải
// phân biệt chứ không chỉ loại một loại log khác.
func TestRules_RawSamples_F21(t *testing.T) {
	t.Parallel()
	for _, r := range shippedRules(t) {
		t.Run(r.ID, func(t *testing.T) {
			t.Parallel()
			samples := samplesOf(t, r, rulesample.Run)
			var match, noMatch int
			kinds := map[[2]string]bool{}
			for _, s := range samples {
				if s.Err != nil {
					t.Errorf("dòng %d: %v", s.Line, s.Err)
				}
				if !s.Raw {
					t.Errorf("dòng %d: mẫu của luật đi kèm phải là dòng thô {parser, raw}", s.Line)
				}
				if s.Match {
					match++
					kinds[[2]string{s.Parser, s.Class}] = true
				} else {
					noMatch++
				}
			}
			if match < 2 || noMatch < 2 {
				t.Errorf("có %d match và %d no_match, muốn ít nhất 2 mỗi bên", match, noMatch)
			}
			near := slices.ContainsFunc(samples, func(s detect.Sample) bool {
				return !s.Match && kinds[[2]string{s.Parser, s.Class}]
			})
			if !near {
				t.Error("không mẫu no_match nào cùng parser và cùng class_uid với một mẫu match")
			}
		})
	}
}

// unnoticed bỏ lần lượt từng trường mà r cần khỏi sự kiện của mọi mẫu, như thể parser không đọc được trường đó nữa, và
// trả những trường mà bỏ đi không mẫu nào đỏ. Trường như vậy không được mẫu nào kiểm: parser hỏng nó thì luật câm mà CI
// vẫn xanh.
func unnoticed(t *testing.T, r detect.Rule, run detect.RunRaw) []string {
	t.Helper()
	fields := r.ParserFields()
	if len(fields) == 0 && r.Plan.Filter != nil {
		t.Fatalf("%s: không trường nào để phá", r.ID)
	}
	var out []string
	for _, field := range fields {
		broken := func(s detect.RawSample) (*query.Row, error) {
			row, err := run(s)
			if err != nil {
				return nil, err
			}
			return row.Without(field), nil
		}
		red := slices.ContainsFunc(samplesOf(t, r, broken), func(s detect.Sample) bool { return s.Err != nil })
		if !red {
			out = append(out, field)
		}
	}
	return out
}

// TestRules_BrokenParserMustFail: với mỗi luật đi kèm, parser mất bất kỳ trường nào luật cần thì ít nhất một mẫu đỏ.
func TestRules_BrokenParserMustFail(t *testing.T) {
	t.Parallel()
	for _, r := range shippedRules(t) {
		t.Run(r.ID, func(t *testing.T) {
			t.Parallel()
			if got := unnoticed(t, r, rulesample.Run); len(got) > 0 {
				t.Errorf("parser mất các trường %v mà mẫu vẫn xanh: thêm mẫu kiểm chúng", got)
			}
		})
	}
}

// TestUnnoticed_FindsAWeakSample: phép phá phải tự chứng minh là nó bắt được. Luật loại tài khoản root mà không có mẫu
// nào của root thì parser mất user.name không làm mẫu nào đỏ; thêm mẫu đó thì đỏ.
func TestUnnoticed_FindsAWeakSample(t *testing.T) {
	t.Parallel()
	const head = `id: thu
version: 1
name: Thử
severity: low
mode: record
every: 1m
window: 5m
entity: [src_endpoint.ip]
query: class_uid=3002 NOT user.name=root | stats count() as lan by src_endpoint.ip
tests:
  - match: {parser: sshd, raw: "<86>Dec  3 10:11:12 h sshd[1]: Failed password for ann from 45.9.1.2 port 1 ssh2"}
`
	const root = `  - no_match: {parser: sshd, raw: "<86>Dec  3 10:11:13 h sshd[1]: Failed password for root from 45.9.1.2 port 2 ssh2"}
`
	for _, tt := range []struct {
		name, source string
		want         []string
	}{
		{"thiếu mẫu root", head, []string{"user.name"}},
		{"đủ mẫu", head + root, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r, err := detect.Parse("thu.yaml", []byte(tt.source))
			if err != nil {
				t.Fatal(err)
			}
			if got := unnoticed(t, r, rulesample.Run); !slices.Equal(got, tt.want) {
				t.Errorf("unnoticed = %v, muốn %v", got, tt.want)
			}
		})
	}
}
