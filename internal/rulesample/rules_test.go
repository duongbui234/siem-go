package rulesample_test

import (
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/lookup"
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

// tableRule là mẫu của một luật tra bảng: nội dung từng bảng nó đọc (CSV, dòng đầu là tên cột) và các dòng log thô.
type tableRule struct {
	tables         map[string]string
	match, noMatch []detect.RawSample
}

// tableSamples giữ mẫu của những luật đi kèm tra bảng. Tệp luật chưa khai được nội dung bảng đi kèm mẫu (TD-95; đề xuất ở
// ADR-0060), nên chúng nằm ở đây thay vì trong tệp, và đi qua đúng hai phép kiểm F-21 như mẫu của mọi luật khác.
var tableSamples = map[string]tableRule{
	"ket-noi-ip-xau": {
		tables: map[string]string{"ip_xau": "dia_chi,nguon,ngay_them\n45.9.1.0/24,spamhaus_drop,2026-12-30\n"},
		match: []detect.RawSample{
			{Parser: "sshd", Line: "<86>Dec 30 10:11:12 web-01 sshd[41]: Accepted password for an from 45.9.1.2 port 51234 ssh2"},
			{Parser: "nginx", Line: `45.9.1.7 - - [30/Dec/2026:10:00:00 +0700] "GET / HTTP/1.1" 200 153 "-" "curl/8.0"`},
		},
		noMatch: []detect.RawSample{
			{Parser: "sshd", Line: "<86>Dec 30 10:11:13 web-01 sshd[42]: Accepted password for an from 10.0.1.5 port 51514 ssh2"},
			// Ngay ngoài dải /24.
			{Parser: "nginx", Line: `45.9.2.1 - - [30/Dec/2026:10:00:00 +0700] "GET / HTTP/1.1" 200 153 "-" "curl/8.0"`},
		},
	},
}

// memoryTable cài query.LookupTable trên một bảng đọc từ CSV của mẫu.
type memoryTable struct{ t *lookup.Table }

// Version thực hiện query.LookupTable; bảng của mẫu chỉ có một bản.
func (memoryTable) Version() int64 { return 1 }

// Columns thực hiện query.LookupTable.
func (m memoryTable) Columns() []string { return m.t.Columns() }

// Len thực hiện query.LookupTable.
func (m memoryTable) Len() int { return m.t.Len() }

// Row thực hiện query.LookupTable.
func (m memoryTable) Row(i int) []string { return m.t.Row(i) }

// Dictionary thực hiện query.LookupTable: bảng của mẫu không có trong kho.
func (memoryTable) Dictionary() string { return "" }

// Form thực hiện query.LookupTable. Các bảng của mẫu hiện đều có khoá là địa chỉ.
func (memoryTable) Form() query.KeyForm { return query.KeyIP }

// Find thực hiện query.LookupTable.
func (m memoryTable) Find(value string) ([]string, bool) {
	i, ok := m.t.Find(value)
	if !ok {
		return nil, false
	}
	return m.t.Row(i), true
}

// memoryTables cài query.Tables trên các bảng của một luật.
type memoryTables map[string]memoryTable

// Table thực hiện query.Tables.
func (m memoryTables) Table(name string) (query.LookupTable, bool) {
	t, ok := m[name]
	return t, ok
}

// tableResults chạy mẫu của luật tra bảng r bằng run, theo cùng phép mà detect chạy mẫu trong tệp: bộ lọc phải trả lời
// đúng, và sự kiện của một mẫu match phải mang đủ Carried. Line là số thứ tự của mẫu, để kindsOf phân biệt chúng.
func tableResults(t *testing.T, r detect.Rule, run detect.RunRaw) []detect.Sample {
	t.Helper()
	spec, ok := tableSamples[r.ID]
	if !ok {
		t.Fatalf("%s tra bảng nên tệp của nó chưa mang mẫu được: thêm mẫu vào tableSamples", r.ID)
	}
	tables := memoryTables{}
	for name, csv := range spec.tables {
		table, err := lookup.ReadCSV(strings.NewReader(csv), name, lookup.KindIP)
		if err != nil {
			t.Fatalf("%s: bảng mẫu %s: %v", r.ID, name, err)
		}
		tables[name] = memoryTable{table}
	}
	plan, err := r.Plan.Bind(tables)
	if err != nil {
		t.Fatalf("%s: %v", r.ID, err)
	}
	var out []detect.Sample
	one := func(raw detect.RawSample, want bool) {
		s := detect.Sample{Line: len(out) + 1, Match: want, Raw: true}
		row, err := run(raw)
		switch {
		case err != nil:
			s.Err = err
		case plan.MatchRow(row) != want:
			s.Err = errors.New("the filter disagrees with the sample")
		case want:
			for _, name := range r.Carried() {
				if row.Value(name) == "" {
					s.Err = errors.New("the event has no " + name)
				}
			}
		}
		out = append(out, s)
	}
	for _, raw := range spec.match {
		one(raw, true)
	}
	for _, raw := range spec.noMatch {
		one(raw, false)
	}
	return out
}

// samplesOf chạy mẫu của r bằng run: mẫu trong tệp luật, hay ở tableSamples với luật tra bảng.
func samplesOf(t *testing.T, r detect.Rule, run detect.RunRaw) []detect.Sample {
	t.Helper()
	if len(r.Plan.TableNames()) > 0 {
		return tableResults(t, r, run)
	}
	samples, err := detect.RunSamples(r, run)
	if err != nil {
		t.Fatalf("%s: %v", r.ID, err)
	}
	return samples
}

// kind là thứ một mẫu dòng thô thật sự là: parser đọc nó, và lớp OCSF hay mã sự kiện Windows của nó.
type kind struct{ parser, key string }

// kindsOf chạy mẫu của r và trả, cho từng dòng thô, các kind của sự kiện nó sinh ra.
func kindsOf(t *testing.T, r detect.Rule) (samples []detect.Sample, byLine map[int][]kind) {
	t.Helper()
	var seen [][]kind
	samples = samplesOf(t, r, func(s detect.RawSample) (*query.Row, error) {
		row, err := rulesample.Run(s)
		if err != nil {
			seen = append(seen, nil)
			return nil, err
		}
		var kinds []kind
		if class := row.Value("class_uid"); class != "0" {
			kinds = append(kinds, kind{s.Parser, "class " + class})
		}
		if id := row.Value("unmapped.EventID"); id != "" {
			kinds = append(kinds, kind{s.Parser, "event " + id})
		}
		if len(kinds) == 0 {
			kinds = []kind{{s.Parser, "base"}}
		}
		seen = append(seen, kinds)
		return row, nil
	})
	byLine = map[int][]kind{}
	n := 0
	for _, s := range samples {
		if s.Raw && n < len(seen) {
			byLine[s.Line], n = seen[n], n+1
		}
	}
	return samples, byLine
}

// TestRules_RawSamples_F21: mỗi luật đi kèm có ít nhất hai mẫu match và hai mẫu no_match, đều là dòng thô và đều đúng;
// ít nhất một mẫu no_match "gần giống", tức cùng parser và cùng lớp sự kiện (hay cùng mã sự kiện Windows) với một mẫu
// match, nên bộ lọc thật sự phải phân biệt chứ không chỉ loại một loại log khác.
func TestRules_RawSamples_F21(t *testing.T) {
	t.Parallel()
	for _, r := range shippedRules(t) {
		t.Run(r.ID, func(t *testing.T) {
			t.Parallel()
			samples, kinds := kindsOf(t, r)
			var match, noMatch int
			matched := map[kind]bool{}
			for _, s := range samples {
				if s.Err != nil {
					t.Errorf("dòng %d: %v", s.Line, s.Err)
				}
				if !s.Raw {
					t.Errorf("dòng %d: mẫu của luật đi kèm phải là dòng thô {parser, raw}", s.Line)
				}
				if !s.Match {
					noMatch++
					continue
				}
				match++
				for _, k := range kinds[s.Line] {
					matched[k] = true
				}
			}
			if match < 2 || noMatch < 2 {
				t.Errorf("có %d match và %d no_match, muốn ít nhất 2 mỗi bên", match, noMatch)
			}
			near := slices.ContainsFunc(samples, func(s detect.Sample) bool {
				return !s.Match && slices.ContainsFunc(kinds[s.Line], func(k kind) bool { return matched[k] })
			})
			if !near {
				t.Error("không mẫu no_match nào cùng parser và cùng lớp hay mã sự kiện với một mẫu match")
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
