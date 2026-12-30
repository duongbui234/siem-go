//go:build sigmaverify

// Bài này chạy bằng `make sigma-verify` (scripts/sigma-verify.sh), không nằm trong make check: nó cần bộ mẫu thật của
// SigmaHQ, tải qua mạng theo commit đã ghim và không chép vào repo, vì giấy phép của mẫu chưa ghi rõ (phép thử 5).

package rulesample_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/rulesample"
	"github.com/duongbui234/siem-go/internal/sigma"
)

// verifiedPath là tệp mà bài viết lại khi SIGMA_VERIFY_UPDATE khác rỗng, tính từ thư mục của gói.
const verifiedPath = "../../content/sigma/verified.yaml"

// sampleInfo là phần của một info.yml của bộ mẫu mà bài cần.
type sampleInfo struct {
	Rules []struct {
		ID string `yaml:"id"`
	} `yaml:"rule_metadata"`
	Tests []struct {
		Type       string `yaml:"type"`
		MatchCount int    `yaml:"match_count"`
		Path       string `yaml:"path"`
	} `yaml:"regression_tests_info"`
}

// TestSigma_VerifySamples chạy mọi bộ mẫu thật của luật đã dịch qua đúng đường sản phẩm (parser windows, che bí mật,
// dòng kho, câu của luật) và so danh sách luật đã kêu với content/sigma/verified.yaml (LLD 13 mục 3.4). Khác là đỏ: luật
// trong danh sách được rời nháp mà không cần mẫu của người dùng (ADR-0058), nên danh sách phải đúng.
func TestSigma_VerifySamples(t *testing.T) {
	archive := os.Getenv("SIGMA_SAMPLES")
	if archive == "" {
		t.Fatal("SIGMA_SAMPLES is not set: run `make sigma-verify`, which downloads the samples")
	}
	data, err := os.ReadFile(archive) //nolint:gosec // đường dẫn do scripts/sigma-verify.sh đặt, tệp đã so SHA-256
	if err != nil {
		t.Fatal(err)
	}
	files, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	sources, err := sigma.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := sigma.Load(content.Sigma, sources)
	if err != nil {
		t.Fatal(err)
	}

	var (
		tried, fired   = map[string]bool{}, map[string]bool{}
		sets, other    int // bộ mẫu evtx của luật đã dịch; mục không phải evtx
		untranslated   int // bộ mẫu của luật không dịch được hay không có trong bản ghim
		events, unread int // sự kiện đã chạy; sự kiện parser không đọc được
		exact, counted int // bộ khớp đúng match_count; bộ có ghi match_count
	)
	for _, f := range files.File {
		if !strings.Contains(f.Name, "/regression_data/") || path.Base(f.Name) != "info.yml" {
			continue
		}
		var info sampleInfo
		if err := yaml.Unmarshal(read(t, files, f.Name), &info); err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		top, _, _ := strings.Cut(f.Name, "/")
		for _, test := range info.Tests {
			if test.Type != "evtx" {
				other++
				continue
			}
			var rows []*query.Row
			loaded := false
			for _, meta := range info.Rules {
				id := "sigma-" + strings.ToLower(meta.ID)
				rule, ok := catalog.Rule(id)
				if !ok {
					untranslated++
					continue
				}
				if !loaded {
					loaded = true
					json := top + "/" + strings.TrimSuffix(test.Path, ".evtx") + ".json"
					for _, line := range eventLines(t, json, read(t, files, json)) {
						events++
						got, err := rulesample.Run(detect.RawSample{Parser: "windows", Line: line})
						if err != nil {
							unread++
							t.Logf("%s: %v", json, err)
							continue
						}
						rows = append(rows, got...)
					}
				}
				plan, err := query.Compile(rule.Query)
				if err != nil {
					t.Fatalf("%s: %v", id, err)
				}
				matched := 0
				for _, row := range rows {
					if plan.MatchRow(row) {
						matched++
					}
				}
				sets++
				tried[id] = true
				if matched > 0 {
					fired[id] = true
				} else {
					t.Logf("không kêu: %s (%s)", id, rule.Title)
				}
				if test.MatchCount > 0 {
					counted++
					if matched == test.MatchCount {
						exact++
					}
				}
			}
		}
	}
	// Đi nhầm thư mục trong zip thì không có bộ nào mà vẫn "không khác": phải thấy đủ nhiều.
	if len(tried) < 100 {
		t.Fatalf("only %d translated rules have a sample: the archive layout changed", len(tried))
	}
	got := slices.Sorted(maps.Keys(fired))
	t.Logf("bộ mẫu evtx của luật đã dịch: %d; bỏ qua %d mục loại khác, %d bộ của luật không dịch", sets, other, untranslated)
	t.Logf("sự kiện đã chạy: %d, parser không đọc được: %d", events, unread)
	t.Logf("khớp đúng match_count: %d trên %d bộ có ghi số", exact, counted)
	t.Logf("kêu đúng: %d trên %d luật đã dịch có mẫu", len(got), len(tried))

	commit := catalog.Pin().SamplesCommit
	if os.Getenv("SIGMA_VERIFY_UPDATE") != "" {
		writeVerified(t, commit, len(tried), got)
		return
	}
	var have sigma.Verified
	current, err := fs.ReadFile(content.Sigma, "sigma/verified.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(current, &have); err != nil {
		t.Fatal(err)
	}
	for _, id := range got {
		if !slices.Contains(have.Rules, id) {
			t.Errorf("verified.yaml thiếu %s: luật đã kêu trên mẫu", id)
		}
	}
	for _, id := range have.Rules {
		if !fired[id] {
			t.Errorf("verified.yaml có %s mà luật không kêu trên mẫu", id)
		}
	}
	if have.SamplesCommit != commit || have.Tried != len(tried) {
		t.Errorf("verified.yaml ghi mẫu %s, thử %d luật; lần này là %s, %d", have.SamplesCommit, have.Tried, commit, len(tried))
	}
}

// writeVerified viết lại content/sigma/verified.yaml.
func writeVerified(t *testing.T, commit string, tried int, rules []string) {
	t.Helper()
	body, err := yaml.Marshal(sigma.Verified{License: "MIT", SamplesCommit: commit, Tried: tried, Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	head := "# Mã những luật trong kho Sigma đã kêu trên mẫu thật của SigmaHQ: cổng rời nháp của ADR-0058 cho chúng qua.\n" +
		"# `make sigma-verify-update` viết tệp này; đừng sửa tay.\n"
	if err := os.WriteFile(verifiedPath, append([]byte(head), body...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(verifiedPath, 0o644); err != nil { //nolint:gosec // tệp đi cùng repo, ai đọc cũng được
		t.Fatal(err)
	}
	t.Logf("đã viết %s: %d luật", verifiedPath, len(rules))
}

// read đọc một mục của zip mẫu, không quá 16 MiB.
func read(t *testing.T, files *zip.Reader, name string) []byte {
	t.Helper()
	f, err := files.Open(name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, 16<<20+1))
	if err != nil || len(data) > 16<<20 {
		t.Fatalf("%s: larger than 16 MiB or unreadable: %v", name, err)
	}
	return data
}

// eventLines đổi một tệp JSON của evtx_dump (một hay nhiều đối tượng nối nhau) thành các dòng XML một sự kiện như Fluent
// Bit gửi.
func eventLines(t *testing.T, name string, data []byte) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	dec.UseNumber()
	var lines []string
	for {
		var doc map[string]map[string]any
		if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
			return lines
		} else if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		line, err := eventXML(doc["Event"])
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		lines = append(lines, line)
	}
}

// systemElements là thứ tự phần tử của <System> mà Windows viết.
var systemElements = []string{
	"Provider", "EventID", "Version", "Level", "Task", "Opcode", "Keywords", "TimeCreated", "EventRecordID", "Correlation",
	"Execution", "Channel", "Computer", "Security",
}

// eventXML dựng XML một dòng của một sự kiện: System, rồi EventData (mỗi khoá một <Data Name=…>) hay UserData.
func eventXML(event map[string]any) (string, error) {
	system, ok := event["System"].(map[string]any)
	if !ok {
		return "", errors.New("no System section")
	}
	var b strings.Builder
	b.WriteString(`<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>`)
	for _, name := range systemElements {
		if value, ok := system[name]; ok {
			writeElement(&b, name, value)
		}
	}
	b.WriteString(`</System>`)
	for _, section := range []string{"EventData", "UserData"} {
		value, ok := event[section]
		if !ok || value == nil {
			continue
		}
		if section == "UserData" {
			writeElement(&b, section, value)
			continue
		}
		fields, ok := value.(map[string]any)
		if !ok {
			return "", fmt.Errorf("EventData is %T", value)
		}
		if err := writeEventData(&b, fields); err != nil {
			return "", err
		}
	}
	b.WriteString(`</Event>`)
	return b.String(), nil
}

// writeEventData viết <EventData>. evtx_dump gom các <Data> không tên vào khoá "Data" và đoạn <Binary> vào "Binary".
func writeEventData(b *strings.Builder, fields map[string]any) error {
	b.WriteString(`<EventData>`)
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		value := fields[name]
		switch {
		case strings.HasPrefix(name, "#"):
		case name == "Binary":
			writeElement(b, name, value)
		case name == "Data":
			unnamed, ok := value.(map[string]any)
			if !ok {
				b.WriteString(`<Data>` + escape(scalarText(value)) + `</Data>`)
				continue
			}
			list, ok := unnamed["#text"].([]any)
			if !ok {
				list = []any{unnamed["#text"]}
			}
			for _, v := range list {
				b.WriteString(`<Data>` + escape(scalarText(v)) + `</Data>`)
			}
		default:
			switch value.(type) {
			case map[string]any, []any:
				return fmt.Errorf("EventData.%s is %T", name, value)
			}
			b.WriteString(`<Data Name='` + escape(name) + `'>` + escape(scalarText(value)) + `</Data>`)
		}
	}
	b.WriteString(`</EventData>`)
	return nil
}

// writeElement viết một phần tử bất kỳ: "#attributes" thành thuộc tính, "#text" thành chữ, khoá khác thành phần tử con.
// Khoá không phải tên XML bị bỏ.
func writeElement(b *strings.Builder, name string, value any) {
	if name == "" || strings.ContainsAny(name, " <>&'\"/=#") {
		return
	}
	object, ok := value.(map[string]any)
	if !ok {
		b.WriteString("<" + name + ">" + escape(scalarText(value)) + "</" + name + ">")
		return
	}
	b.WriteString("<" + name)
	if attrs, ok := object["#attributes"].(map[string]any); ok {
		for _, k := range slices.Sorted(maps.Keys(attrs)) {
			if k != "xmlns" {
				b.WriteString(" " + k + "='" + escape(scalarText(attrs[k])) + "'")
			}
		}
	}
	b.WriteString(">")
	for _, k := range slices.Sorted(maps.Keys(object)) {
		switch k {
		case "#attributes":
		case "#text":
			b.WriteString(escape(scalarText(object[k])))
		default:
			writeElement(b, k, object[k])
		}
	}
	b.WriteString("</" + name + ">")
}

// scalarText là chữ của một giá trị JSON đơn: null là rỗng, số giữ nguyên chữ.
func scalarText(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case string:
		return v
	default:
		return fmt.Sprint(v)
	}
}

// escape thoát một chữ theo XML; xuống dòng thành tham chiếu ký tự nên cả sự kiện nằm trên một dòng.
func escape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s)) // ghi vào strings.Builder không lỗi
	return b.String()
}
