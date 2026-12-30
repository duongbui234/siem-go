package sigma_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/siem-go/content"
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
