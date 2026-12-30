package detect_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/query"
)

// badIPs là một bảng tra hai cột (ip, nguon) giữ trong bộ nhớ, cài query.Tables và query.LookupTable với tên "xau".
type badIPs map[string]string

// Table trả chính nó khi hỏi "xau".
func (b badIPs) Table(name string) (query.LookupTable, bool) { return b, name == "xau" }

// Version là số bản cố định của bảng giả.
func (badIPs) Version() int64 { return 2 }

// Columns trả tên cột, cột khoá đứng đầu.
func (badIPs) Columns() []string { return []string{"ip", "nguon"} }

// Len trả số dòng.
func (b badIPs) Len() int { return len(b) }

// Row không dùng trong các bài này: chỉ "inputlookup" đọc theo dòng.
func (badIPs) Row(int) []string { return nil }

// Form: khoá là địa chỉ.
func (badIPs) Form() query.KeyForm { return query.KeyIP }

// Dictionary rỗng: bảng giả không có trong kho.
func (badIPs) Dictionary() string { return "" }

// Find tra một địa chỉ.
func (b badIPs) Find(value string) ([]string, bool) {
	source, ok := b[value]
	return []string{value, source}, ok
}

// lookupRule là luật tức thời tra bảng "xau".
const lookupRule = `id: do-mat-khau
version: 1
name: Đăng nhập hỏng từ IP xấu
severity: high
mode: record
kind: realtime
entity: [src_endpoint.ip]
query: class_uid=3002 status_id=2 | lookup xau src_endpoint.ip as x | where x.nguon=*
`

// lookupTables là khoá test_tables và hai mẫu đúng của lookupRule, nối vào sau tệp: bảng có một địa chỉ xấu.
const lookupTables = `test_tables:
  xau: |
    ip,nguon
    45.9.1.2,thu
tests:
  - match: {class_uid: 3002, status_id: 2, src_endpoint.ip: 45.9.1.2}
  - no_match: {class_uid: 3002, status_id: 2, src_endpoint.ip: 10.0.0.1}
`

// csvTable đứng thay rulesample.ReadTable: bảng là các dòng CSV sau dòng tên cột, mỗi dòng "khoá,nguồn". kind "hong"
// hay CSV có chữ "hỏng" là bảng không đọc được.
func csvTable(_, kind, csv string) (query.LookupTable, error) {
	if kind == "hong" || strings.Contains(csv, "hỏng") {
		return nil, errors.New("cannot read the CSV")
	}
	out := badIPs{}
	for line := range strings.Lines(csv) {
		if key, source, ok := strings.Cut(strings.TrimSpace(line), ","); ok && key != "ip" {
			out[key] = source
		}
	}
	return out, nil
}

// TestRuleFile_Lookup: luật tức thời tra bảng khai mẫu cùng test_tables; nháp được bỏ mẫu; luật theo lịch chưa dùng
// được "lookup", và không luật nào đọc bằng "inputlookup".
func TestRuleFile_Lookup(t *testing.T) {
	t.Parallel()
	check := detect.Check(detect.Runner{Table: csvTable})
	r, err := check("x.yaml", []byte(lookupRule+lookupTables))
	if err != nil {
		t.Fatalf("Check luật có lookup và mẫu: %v", err)
	}
	if names := r.Plan.TableNames(); !cmp.Equal(names, []string{"xau"}) {
		t.Errorf("bảng của luật = %v", names)
	}
	if _, err := check("x.yaml", []byte(strings.Replace(lookupRule, "mode: record", "mode: draft", 1))); err != nil {
		t.Errorf("nháp không có mẫu = %v, muốn đạt", err)
	}
	rejects(t, strings.Replace(lookupRule, "kind: realtime", "every: 1m\nwindow: 5m", 1),
		`other commands are not available in rules yet`)
	for _, q := range []string{"'| inputlookup xau'", "'| inputlookup xau | where nguon=*'"} {
		source := strings.Replace(lookupRule, "query: class_uid=3002 status_id=2 | lookup xau src_endpoint.ip as x | where x.nguon=*", "query: "+q, 1)
		for _, text := range []string{source, strings.Replace(source, "kind: realtime", "every: 1m\nwindow: 5m", 1)} {
			if _, err := detect.Parse("x.yaml", []byte(text)); err == nil || !strings.Contains(err.Error(), "reads a lookup table") {
				t.Errorf("luật %q = %v, muốn bị từ chối", q, err)
			}
		}
	}
}

// TestRuleFile_TestTables_ADR0060: mỗi chỗ sai của khoá test_tables hay của mẫu trên nó được báo đúng dòng trong tệp.
// Parse kiểm được dạng và tên bảng mà không cần bộ đọc; Check chạy mẫu trên bảng.
func TestRuleFile_TestTables_ADR0060(t *testing.T) {
	t.Parallel()
	// lookupRule có 8 dòng, nên "test_tables:" ở dòng 9 và "xau:" ở dòng 10.
	with := func(old, repl string) string {
		if !strings.Contains(lookupTables, old) {
			t.Fatalf("lookupTables không có %q", old)
		}
		return lookupRule + strings.Replace(lookupTables, old, repl, 1)
	}
	for _, tt := range []struct {
		name, data string
		want       string // đoạn phải có trong lỗi của Check; rỗng là đạt
		parse      bool   // Parse cũng phải lỗi
	}{
		{name: "đúng", data: lookupRule + lookupTables},
		{name: "dạng {kind, csv}", data: with("xau: |\n    ip,nguon\n    45.9.1.2,thu", "xau: {kind: ip, csv: \"ip,nguon\\n45.9.1.2,thu\"}")},
		{name: "mẫu mà không có bảng", data: lookupRule + "tests:\n  - match: {class_uid: 3002}\n", want: `x.yaml:10: test_tables: the samples of a rule that uses "lookup" need a "test_tables" key with a CSV for xau`, parse: true},
		{name: "thiếu bảng câu tra", data: with("xau:", "khac:"), want: `x.yaml:9: test_tables: no CSV for lookup table "xau"`, parse: true},
		{name: "bảng thừa", data: with("tests:", "  khac: \"ip,nguon\"\ntests:"), want: `x.yaml:13: test_tables: khac: the query does not look up this table`, parse: true},
		{name: "bảng khai hai lần", data: with("tests:", "  xau: \"ip,nguon\"\ntests:"), want: `x.yaml:13: test_tables: xau: given twice`, parse: true},
		{name: "không phải bảng tên", data: lookupRule + "test_tables: [xau]\ntests: []\n", want: `x.yaml:9: test_tables: must be a mapping`, parse: true},
		{name: "giá trị sai dạng", data: with("xau: |\n    ip,nguon\n    45.9.1.2,thu", "xau: {kind: ip}"), want: `x.yaml:10: test_tables: xau: must be CSV text`, parse: true},
		{name: "khoá lạ trong mục", data: with("xau: |\n    ip,nguon\n    45.9.1.2,thu", "xau: {csv: a, rows: b}"), want: `x.yaml:10: test_tables: xau: must be CSV text`, parse: true},
		{name: "bảng mà không có mẫu", data: lookupRule + "test_tables:\n  xau: \"ip,nguon\"\n", want: `x.yaml:9: test_tables: only serves "tests"`, parse: true},
		{name: "luật không tra bảng", data: rawRule + "  - match: {parser: gia, raw: \"3002 1.2.3.4 a\"}\ntest_tables:\n  xau: \"ip\"\n", want: `test_tables: the query reads no lookup table`, parse: true},
		{name: "CSV không đọc được", data: with("45.9.1.2,thu", "hỏng"), want: `x.yaml:10: test_tables: xau: cannot read the CSV`},
		{name: "mẫu trả lời sai", data: with("45.9.1.2,thu", "45.9.9.9,thu"), want: `the filter does not match this event, but the item says match`},
		{name: "thiếu no_match", data: with("  - no_match: {class_uid: 3002, status_id: 2, src_endpoint.ip: 10.0.0.1}\n", ""), want: `at least one no_match sample`},
		// Bộ lọc "*" mà có "where" thì vẫn loại được sự kiện, nên vẫn đòi no_match.
		{name: "bộ lọc * có where", data: strings.Replace(
			with("  - no_match: {class_uid: 3002, status_id: 2, src_endpoint.ip: 10.0.0.1}\n", ""),
			"query: class_uid=3002 status_id=2 | lookup xau src_endpoint.ip as x | where x.nguon=*",
			"query: '* | lookup xau src_endpoint.ip as x | where x.nguon=*'", 1), want: `at least one no_match sample`},
		{name: "không mẫu nào", data: lookupRule, want: `at least one match and one no_match sample; a rule that uses "lookup" also needs "test_tables"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := detect.Check(detect.Runner{Raw: fakeRun, Table: csvTable})("x.yaml", []byte(tt.data))
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Errorf("Check = %v, muốn %q", err, tt.want)
			}
			if _, err := detect.Parse("x.yaml", []byte(tt.data)); (err != nil) != tt.parse {
				t.Errorf("Parse = %v, muốn lỗi: %v", err, tt.parse)
			}
		})
	}
	// Không có bộ đọc bảng thì mẫu của luật tra bảng không được tính là đạt.
	_, err := detect.Check(detect.Runner{})("x.yaml", []byte(lookupRule+lookupTables))
	if err == nil || !strings.Contains(err.Error(), "no table reader") {
		t.Errorf("Check không có bộ đọc = %v", err)
	}
}

// TestBacktest_Lookup: lần thử của luật tra bảng gắn bảng trước khi đọc kho, nên chỉ đếm sự kiện có địa chỉ trong bảng.
// Không có nơi đọc bảng, hay bảng không có, thì lần thử là lỗi chứ không phải một bảng toàn số 0.
func TestBacktest_Lookup(t *testing.T) {
	t.Parallel()
	b := backtester(&fakeEvents{events: threeDays()})
	b.Tables = func(context.Context, []string) (query.Tables, error) { return badIPs{"10.0.0.2": "thu"}, nil }
	got, err := b.Run(t.Context(), job(t, lookupRule), past(), query.AllSources(), hanoi)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	want := [][]string{{"2026-12-23", "0", "0", "0", "0"}, {"2026-12-24", "0", "0", "0", "0"}, {"2026-12-25", "2", "1", "0", "1"}}
	if diff := cmp.Diff(want, got.Rows); diff != "" {
		t.Errorf("bảng kết quả (-muốn +được):\n%s", diff)
	}

	missing := strings.Replace(lookupRule, "lookup xau", "lookup khac", 1)
	var syntax *query.SyntaxError
	if _, err := b.Run(t.Context(), job(t, missing), past(), query.AllSources(), hanoi); !errors.As(err, &syntax) {
		t.Errorf("bảng không có: %v, muốn *query.SyntaxError", err)
	}
	b.Tables = nil
	if _, err := b.Run(t.Context(), job(t, lookupRule), past(), query.AllSources(), hanoi); err == nil {
		t.Error("không có nơi đọc bảng mà vẫn chạy được")
	}
}
