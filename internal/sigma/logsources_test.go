package sigma_test

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/normalize/decl"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/rulesample"
	"github.com/duongbui234/siem-go/internal/sigma"
)

// TestParseSources_Errors kiểm bảng nguồn log sai thì không đọc được, thay vì sinh ra luật khớp sai.
func TestParseSources_Errors(t *testing.T) {
	t.Parallel()
	// entry dựng một mục đúng rồi thêm hay thay phần cần thử.
	entry := func(extra string) string {
		return "sources:\n  - logsource: {product: p}\n    filter: ['class_uid=1']\n    entity: [user.name]\n" + extra
	}
	tests := []struct{ name, data string }{
		{"khoá lạ", entry("    unknown: 1\n")},
		{"thiếu logsource", "sources:\n  - filter: ['class_uid=1']\n    entity: [user.name]\n"},
		{"thiếu filter", "sources:\n  - logsource: {product: p}\n    entity: [user.name]\n"},
		{"filter không biên dịch", "sources:\n  - logsource: {product: p}\n    filter: ['nope=1']\n    entity: [user.name]\n"},
		{"thực thể lạ", "sources:\n  - logsource: {product: p}\n    filter: ['class_uid=1']\n    entity: [unmapped.x]\n"},
		{"không thực thể", "sources:\n  - logsource: {product: p}\n    filter: ['class_uid=1']\n"},
		{"trường đích lạ", entry("    fields: {A: {to: [nope]}}\n")},
		{"trường không đích", entry("    fields: {A: {}}\n")},
		{"tên unmapped hỏng", entry("    unmapped: ['a b']\n")},
		{"vừa qua thẳng vừa đóng", entry("    passthrough: true\n    unmapped: [A]\n")},
		{"moved không qua thẳng", entry("    moved: [{field: A, to: user.name, events: [1]}]\n")},
		{"moved thiếu mã", entry("    passthrough: true\n    moved: [{field: A, to: user.name}]\n")},
		{"hai mục cùng logsource", entry("") + "  - logsource: {product: p}\n    filter: ['class_uid=2']\n    entity: [user.name]\n"},
		{"records không loại nào", entry("    unmapped: [t]\n    records: {field: t, common: [t]}\n")},
		{"records thiếu trường loại", entry("    unmapped: [t, a]\n    records: {field: t, kinds: {X: [a]}}\n")},
		{"records có tên ngoài unmapped", entry("    unmapped: [t]\n    records: {field: t, common: [t], kinds: {X: [a]}}\n")},
		{"records với bộ lọc loại cả một loại bản ghi", "sources:\n  - logsource: {product: p}\n    filter: ['unmapped.t=X']\n" +
			"    entity: [user.name]\n    unmapped: [t]\n    records: {field: t, common: [t], kinds: {X: [t], Y: [t]}}\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := sigma.ParseSources([]byte(tt.data)); err == nil {
				t.Errorf("ParseSources(%q) error = nil, want an error", tt.data)
			}
		})
	}
	if _, err := sigma.ParseSources([]byte(entry(""))); err != nil {
		t.Errorf("ParseSources() of a valid entry: error = %v", err)
	}
}

// TestSigma_ZeroSources kiểm bảng rỗng (giá trị zero) chỉ cho ra "không biết loại log", không panic.
func TestSigma_ZeroSources(t *testing.T) {
	t.Parallel()
	_, err := sigma.Translate(sigmaRule(processCreation, "sel: {Image: a}\ncondition: sel"), sigma.Sources{})
	var skip *sigma.Skip
	if !errors.As(err, &skip) || skip.Reason != sigma.ReasonUnknownLogsource {
		t.Fatalf("Translate() error = %v, want %s", err, sigma.ReasonUnknownLogsource)
	}
}

// parserCase là phần của một ca parser mà phép đối chiếu cần.
type parserCase struct {
	Name string `yaml:"name"`
	When struct {
		Eq string `yaml:"eq"`
	} `yaml:"when"`
	Set map[string]struct {
		From string `yaml:"from"`
		As   string `yaml:"as"`
		Map  map[string]any
	} `yaml:"set"`
}

// sysmonCategories nói loại log Sigma nào đọc sự kiện Sysmon mã nào, cho những mã parser đã có ca.
var sysmonCategories = map[string]string{
	"1": "process_creation", "3": "network_connection", "11": "file_event", "13": "registry_set", "22": "dns_query",
}

// TestLogsources_ParsersKeepFields chạy từng ca của parser Windows đi kèm: dựng một sự kiện mang mọi trường ca đó đọc,
// rồi dịch cho mỗi trường một luật Sigma gọi nó bằng tên của Windows và đòi luật khớp sự kiện. Parser chuyển một trường
// vào cột mà bảng nguồn log không biết thì luật sinh ra không bao giờ kêu, mà không có gì báo; test này đỏ thay.
func TestLogsources_ParsersKeepFields(t *testing.T) {
	t.Parallel()
	seen := 0
	for _, file := range []string{"parsers/windows-security.yaml", "parsers/sysmon.yaml"} {
		data, err := content.Parsers.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		var parser struct {
			Cases []parserCase `yaml:"cases"`
		}
		if err := yaml.Unmarshal(data, &parser); err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		for _, c := range parser.Cases {
			if c.When.Eq == "" {
				continue // ca nhận mọi mã còn lại: trường ở nguyên trong unmapped
			}
			seen++
			t.Run(c.Name, func(t *testing.T) {
				t.Parallel()
				checkCase(t, c)
			})
		}
	}
	if seen < 9 {
		t.Fatalf("checked %d parser cases, want at least 9: the test no longer reads the parsers", seen)
	}
}

// checkCase làm phép đối chiếu cho một ca.
func checkCase(t *testing.T, c parserCase) {
	t.Helper()
	// event_key là "<kênh>/<bên phát>/<mã>", kênh có thể chứa "/".
	pieces := strings.Split(c.When.Eq, "/")
	id, provider, channel := pieces[len(pieces)-1], pieces[len(pieces)-2], strings.Join(pieces[:len(pieces)-2], "/")
	values := map[string]string{}
	var data []string
	computer := "may-1"
	for _, set := range c.Set {
		if set.From == "" || values[set.From] != "" {
			continue
		}
		value := "abc-value"
		switch {
		case set.As == "ip":
			value = "203.0.113.7"
		case set.As == "port":
			value = "51234"
		case set.As == "int":
			value = "4242"
		case set.As == "basename" || strings.HasSuffix(set.From, "Image") || strings.HasSuffix(set.From, "Name") && strings.Contains(set.From, "Process"):
			value = `C:\tools\abc.exe`
		case len(set.Map) > 0:
			value = "true"
		case set.From == "Computer":
			value = computer
		case set.From == "Channel":
			value = channel
		}
		values[set.From] = value
		if set.From != "Computer" && set.From != "Channel" {
			data = append(data, set.From, value)
		}
	}
	row := rowOf(t, xmlEvent(channel, provider, id, computer, data...))
	logsources := []string{"{product: windows, service: security}"}
	if strings.Contains(channel, "Sysmon") {
		logsources = []string{"{product: windows, service: sysmon}", "{product: windows, category: " + sysmonCategories[id] + "}"}
	} else if id == "4688" {
		logsources = append(logsources, processCreation)
	}
	for _, logsource := range logsources {
		for field, value := range values {
			quoted, err := yaml.Marshal(value)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			detection := "sel:\n  EventID: " + id + "\n  " + field + ": " + strings.TrimSpace(string(quoted)) + "\ncondition: sel"
			r, err := sigma.Translate(sigmaRule(logsource, detection), builtin(t))
			var skip *sigma.Skip
			switch {
			case errors.As(err, &skip) && (skip.Reason == sigma.ReasonUnsearchableField || skip.Reason == sigma.ReasonUnknownField):
				// Nói ra là được: thà không dịch còn hơn dịch ra luật câm. Trường loại log không có (danh sách đóng) cũng vậy.
				continue
			case err != nil:
				t.Errorf("%s %s: Translate() error = %v", logsource, field, err)
			case matchRow(t, r.Query, row):
			case !slices.ContainsFunc(r.Notes, func(n string) bool { return strings.Contains(n, "trường "+field+" không tìm được") }):
				t.Errorf("%s: a rule on %s=%q does not match the event and says nothing\n query %s", logsource, field, value, r.Query)
			}
		}
	}
}

// TestLogsources_ClosedListsKeepParsedFields kiểm chiều còn lại: với loại log có danh sách đóng, mọi trường parser đọc
// đều hoặc dịch được, hoặc nằm trong unsearchable. Thiếu một trường trong danh sách là mất mọi luật dùng nó.
func TestLogsources_ClosedListsKeepParsedFields(t *testing.T) {
	t.Parallel()
	for id, category := range sysmonCategories {
		data, err := content.Parsers.ReadFile("parsers/sysmon.yaml")
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		var parser struct {
			Cases []parserCase `yaml:"cases"`
		}
		if err := yaml.Unmarshal(data, &parser); err != nil {
			t.Fatalf("parse: %v", err)
		}
		for _, c := range parser.Cases {
			if !strings.HasSuffix(c.When.Eq, "/"+id) {
				continue
			}
			for _, set := range c.Set {
				if set.From == "" {
					continue
				}
				logsource := "{product: windows, category: " + category + "}"
				_, err := sigma.Translate(sigmaRule(logsource, "sel: {"+set.From+": '1'}\ncondition: sel"), builtin(t))
				var skip *sigma.Skip
				if errors.As(err, &skip) && skip.Reason == sigma.ReasonUnknownField {
					t.Errorf("%s: field %s of parser case %s is missing from logsources.yaml", category, set.From, c.Name)
				}
			}
		}
	}
}

// auditd là logsource của luật auditd trong SigmaHQ.
const auditd = "{product: linux, service: auditd}"

// auditdRows đưa mọi dòng mẫu của parser auditd qua parser thật, trả dòng như trong kho. Mỗi dòng auditd là một sự kiện.
func auditdRows(t *testing.T) []*query.Row {
	t.Helper()
	data, err := content.Parsers.ReadFile("parsers/samples/auditd.ndjson")
	if err != nil {
		t.Fatalf("read samples: %v", err)
	}
	var rows []*query.Row
	for line := range strings.SplitSeq(strings.TrimSpace(string(data)), "\n") {
		var sample struct {
			Line string `json:"line"`
		}
		if err := json.Unmarshal([]byte(line), &sample); err != nil {
			t.Fatalf("sample: %v", err)
		}
		got, err := rulesample.Run(detect.RawSample{Parser: "auditd", Line: sample.Line})
		if err != nil {
			t.Fatalf("Run(%q) error = %v", sample.Line, err)
		}
		rows = append(rows, got...)
	}
	return rows
}

// sigmaValue viết v thành một giá trị Sigma khớp đúng chữ đó: "*", "?" và "\" là ký tự đại diện nên phải thoát, và cả giá
// trị để trong YAML.
func sigmaValue(v string) string {
	escaped := strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`).Replace(v)
	// Trong dấu nháy đơn, YAML không đọc gì ngoài cặp ''.
	return "'" + strings.ReplaceAll(escaped, "'", "''") + "'"
}

// TestLogsources_AuditdRecordsKeepParsedFields đối chiếu bảng records với dòng parser đọc được: với mỗi dòng mẫu và mỗi
// trường của nó, luật "type=<loại của dòng> và trường=giá trị" phải dịch được và khớp chính dòng đó. Bảng thiếu một trường
// ở một loại bản ghi thì bộ dịch báo never_one_record cho luật chạy được, và test này đỏ.
func TestLogsources_AuditdRecordsKeepParsedFields(t *testing.T) {
	t.Parallel()
	for i, row := range auditdRows(t) {
		var fields map[string]string
		if err := json.Unmarshal([]byte(row.Values[query.FieldUnmapped]), &fields); err != nil {
			t.Fatalf("row %d: unmapped: %v", i, err)
		}
		kind := fields["type"]
		for name, value := range fields {
			if name == "type" || value == "" {
				continue
			}
			detection := "sel: {type: " + kind + ", " + name + ": " + sigmaValue(value) + "}\ncondition: sel"
			r, err := sigma.Translate(sigmaRule(auditd, detection), builtin(t))
			if err != nil {
				t.Errorf("row %d (%s): a rule on %s: Translate() error = %v", i, kind, name, err)
				continue
			}
			if !matchRow(t, r.Query, row) {
				t.Errorf("row %d (%s): a rule on %s=%q does not match\n query %s", i, kind, name, value, r.Query)
			}
		}
	}
}

// TestLogsources_AuditdListIsSchema kiểm danh sách đóng của mục auditd bằng đúng tập khoá unmapped mà parser khai: thiếu
// một tên là mất mọi luật dùng nó, thừa một tên là dịch ra luật trên trường không bao giờ có.
func TestLogsources_AuditdListIsSchema(t *testing.T) {
	t.Parallel()
	src, err := content.Parsers.ReadFile("parsers/auditd.yaml")
	if err != nil {
		t.Fatalf("read parser: %v", err)
	}
	program, err := decl.Compile(src)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	var parsed []string
	for _, c := range program.Schema() {
		for _, f := range c.Fields {
			if name, ok := strings.CutPrefix(f, "unmapped."); ok {
				parsed = append(parsed, name)
			}
		}
	}
	data, err := os.ReadFile("logsources.yaml")
	if err != nil {
		t.Fatalf("read table: %v", err)
	}
	var table struct {
		Sources []struct {
			Logsource map[string]string `yaml:"logsource"`
			Unmapped  []string          `yaml:"unmapped"`
		} `yaml:"sources"`
	}
	if err := yaml.Unmarshal(data, &table); err != nil {
		t.Fatalf("parse table: %v", err)
	}
	var listed []string
	for _, s := range table.Sources {
		if s.Logsource["service"] == "auditd" {
			listed = s.Unmapped
		}
	}
	slices.Sort(parsed)
	parsed = slices.Compact(parsed)
	slices.Sort(listed)
	if !slices.Equal(parsed, listed) {
		t.Errorf("auditd unmapped list differs from the parser schema\n parser: %v\n  table: %v", parsed, listed)
	}
	// Mọi tên trong danh sách phải có ít nhất một loại bản ghi mang: một mình nó không được thành never_one_record.
	for _, name := range listed {
		if _, err := sigma.Translate(sigmaRule(auditd, "sel: {"+name+": x}\ncondition: sel"), builtin(t)); err != nil {
			t.Errorf("a rule on %s alone: Translate() error = %v", name, err)
		}
	}
}

// TestSigma_Auditd cho các dạng luật auditd hay gặp của SigmaHQ: dạng nào dịch được thì khớp đúng những dòng nào, dạng
// nào đòi hai bản ghi một lúc thì không dịch.
func TestSigma_Auditd(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		detection string
		matches   int // số dòng mẫu khớp; -1 là never_one_record
	}{
		{"tham số của lệnh", "sel: {type: EXECVE, a0: cat, a1|contains: shadow}\ncondition: sel", 1},
		{"chữ thường vẫn khớp", "sel: {type: execve, a0: cat}\ncondition: sel", 1},
		{"tệp bị đụng", "sel: {type: PATH, name: /etc/shadow}\ncondition: sel", 1},
		{"lời gọi hệ thống có khoá", "sel: {SYSCALL: execve, key: doc-mat-khau}\ncondition: sel", 1},
		{"một trong hai loại", "a: {type: EXECVE, a1: /etc/shadow}\nb: {type: PATH, name: /etc/shadow}\ncondition: a or b", 2},
		{"loại trừ trên cùng bản ghi", "sel: {type: EXECVE}\nf: {a0: tar}\ncondition: sel and not f", 1},
		{"từ khoá", "keywords: [doc-mat-khau]\ncondition: keywords", 1},
		{"name của PATH trên EXECVE", "sel: {type: EXECVE, name: /etc/shadow}\ncondition: sel", -1},
		{"tham số trên PATH", "sel: {type: PATH, a0: cat}\ncondition: sel", -1},
		{"hai loại cùng lúc", "a: {type: SYSCALL}\nb: {type: PATH}\ncondition: a and b", -1},
		{"trường riêng của hai loại", "sel: {a0: cat, nametype: CREATE}\ncondition: sel", -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r, err := sigma.Translate(sigmaRule(auditd, tt.detection), builtin(t))
			var skip *sigma.Skip
			if tt.matches < 0 {
				if !errors.As(err, &skip) || skip.Reason != sigma.ReasonNeverOneRecord {
					t.Fatalf("Translate() = %q, error = %v, want %s", r.Query, err, sigma.ReasonNeverOneRecord)
				}
				return
			}
			if err != nil {
				t.Fatalf("Translate() error = %v", err)
			}
			// Mỗi bài con đọc dòng riêng: MatchRow ghi vào dòng nó đọc, nên dòng không dùng chung giữa hai goroutine được.
			got := 0
			for _, row := range auditdRows(t) {
				if matchRow(t, r.Query, row) {
					got++
				}
			}
			if got != tt.matches {
				t.Errorf("matched %d sample lines, want %d\n query %s", got, tt.matches, r.Query)
			}
			if !slices.ContainsFunc(r.Notes, func(n string) bool { return strings.Contains(n, "một loại bản ghi") }) {
				t.Errorf("Notes = %q, want one saying each line is one record", r.Notes)
			}
		})
	}
}

// jsonRecords trả các bản ghi của một dòng mẫu: chính đối tượng JSON trên dòng, hay từng phần tử khi dòng gói chúng trong
// mảng ở khoá list (như cách parser tách). Phần header syslog đứng trước "{" bị bỏ.
func jsonRecords(t *testing.T, line, list string) []map[string]any {
	t.Helper()
	start := strings.IndexByte(line, '{')
	if start < 0 {
		t.Fatalf("dòng mẫu không có JSON: %s", line)
	}
	var object map[string]any
	if err := json.Unmarshal([]byte(line[start:]), &object); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	elements, split := object[list].([]any)
	if !split {
		return []map[string]any{object}
	}
	out := make([]map[string]any, len(elements))
	for i, element := range elements {
		record, ok := element.(map[string]any)
		if !ok {
			t.Fatalf("phần tử %d không phải đối tượng", i)
		}
		out[i] = record
	}
	return out
}

// leaves gom mọi giá trị chữ, số, đúng sai của object vào out, tên nối bằng "." như bộ đọc json. Mảng và null bỏ qua:
// mảng là chỗ bảng nguồn log khai unsearchable, null thì parser coi như không có.
func leaves(prefix string, object map[string]any, out map[string]any) {
	for key, value := range object {
		switch v := value.(type) {
		case map[string]any:
			leaves(prefix+key+".", v, out)
		case string, float64, bool:
			out[prefix+key] = v
		}
	}
}

// TestLogsources_CloudFieldsSearchable chạy mẫu của parser CloudTrail và Kubernetes audit, rồi với mỗi trường của mỗi bản
// ghi dịch một luật Sigma gọi trường đó bằng tên trong log: luật phải khớp đúng sự kiện ấy, hoặc bộ dịch phải nói là không
// tìm được. Hai loại log này qua thẳng, nên đây là chỗ duy nhất đỏ khi parser chuyển một trường vào cột mà bảng nguồn log
// không biết.
func TestLogsources_CloudFieldsSearchable(t *testing.T) {
	t.Parallel()
	tests := []struct{ parser, list, logsource string }{
		{"cloudtrail", "Records", "{product: aws, service: cloudtrail}"},
		{"kubernetes-audit", "items", "{product: kubernetes, service: audit}"},
	}
	for _, tt := range tests {
		t.Run(tt.parser, func(t *testing.T) {
			t.Parallel()
			data, err := content.Parsers.ReadFile("parsers/samples/" + tt.parser + ".ndjson")
			if err != nil {
				t.Fatal(err)
			}
			checked := 0
			for raw := range strings.SplitSeq(strings.TrimSpace(string(data)), "\n") {
				var sample struct {
					Line string `json:"line"`
				}
				if err := json.Unmarshal([]byte(raw), &sample); err != nil {
					t.Fatalf("Unmarshal() error = %v", err)
				}
				records := jsonRecords(t, sample.Line, tt.list)
				rows, err := rulesample.Run(detect.RawSample{Parser: tt.parser, Line: sample.Line})
				if err != nil || len(rows) != len(records) {
					t.Fatalf("Run() = %d dòng, %v; muốn %d", len(rows), err, len(records))
				}
				for i, record := range records {
					fields := map[string]any{}
					leaves("", record, fields)
					for name, value := range fields {
						checked++
						quoted, err := yaml.Marshal(value)
						if err != nil {
							t.Fatalf("Marshal() error = %v", err)
						}
						detection := "sel:\n  " + name + ": " + strings.TrimSpace(string(quoted)) + "\ncondition: sel"
						r, err := sigma.Translate(sigmaRule(tt.logsource, detection), builtin(t))
						var skip *sigma.Skip
						switch {
						case errors.As(err, &skip) && skip.Reason == sigma.ReasonUnsearchableField:
						// Tên mang ký tự mà bộ đọc đã đổi thành "_" ("k8s.io/decision") thì luật viết theo log không tìm được, và bộ
						// dịch nói vậy. Mọi tên khác mà bị coi là lạ là nguồn qua thẳng đã hỏng.
						case errors.As(err, &skip) && skip.Reason == sigma.ReasonUnknownField && !parsers.ValidName(name):
						case err != nil:
							t.Errorf("%s=%v: Translate() error = %v", name, value, err)
						case !matchRow(t, r.Query, rows[i]):
							t.Errorf("a rule on %s=%v does not match its own event\n query %s", name, value, r.Query)
						}
					}
				}
			}
			if checked < 40 {
				t.Fatalf("chỉ soát %d trường: phép thử không còn đọc được mẫu", checked)
			}
		})
	}
}
