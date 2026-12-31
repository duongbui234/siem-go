package detect_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/detect"
)

// validRule là tệp luật ở LLD 04 mục 3.7, chép nguyên. Mỗi bài sai sửa đúng một dòng của nó.
const validRule = `id: do-mat-khau
version: 1
name: Dò mật khẩu SSH
severity: high
mode: alert
every: 1m
window: 5m
entity: [src_endpoint.ip]
query: |
  class_uid=3002 status_id=2
  | stats count() as lan by src_endpoint.ip
  | where lan >= 10
`

// with trả validRule đã thay dòng bắt đầu bằng "key:" (và khối đi theo, với query) bằng line. line
// rỗng là bỏ khoá đó.
func with(t *testing.T, key, line string) string {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(validRule, "\n"), "\n")
	var out []string
	found, skipping := false, false
	for _, l := range lines {
		if skipping && strings.HasPrefix(l, "  ") {
			continue
		}
		skipping = false
		if !strings.HasPrefix(l, key+":") {
			out = append(out, l)
			continue
		}
		found, skipping = true, true
		if line != "" {
			out = append(out, line)
		}
	}
	if !found {
		t.Fatalf("validRule không có khoá %s", key)
	}
	return strings.Join(out, "\n") + "\n"
}

// TestRuleFile_Valid: tệp mẫu của LLD đọc ra đúng từng trường.
func TestRuleFile_Valid(t *testing.T) {
	t.Parallel()
	r, err := detect.Parse("do-mat-khau.yaml", []byte(validRule))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	got := []any{r.ID, r.Version, r.Name, r.Severity, r.Mode, r.Every, r.Window, r.Query, r.Plan.String()}
	want := []any{
		"do-mat-khau", int32(1), "Dò mật khẩu SSH", alert.SeverityHigh, detect.ModeAlert, time.Minute, 5 * time.Minute,
		"class_uid=3002 status_id=2\n| stats count() as lan by src_endpoint.ip\n| where lan >= 10\n",
		"class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip | where lan>=10",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Rule (-muốn +nhận):\n%s", diff)
	}
	for _, mode := range []detect.Mode{detect.ModeDraft, detect.ModeRecord, detect.ModePaused} {
		got, err := detect.Parse("x.yaml", []byte(with(t, "mode", "mode: "+string(mode))))
		if err != nil || got.Mode != mode {
			t.Errorf("mode: %s = %q, %v", mode, got.Mode, err)
		}
	}
}

// rejects đọc data và đòi lỗi có mọi chuỗi trong want.
func rejects(t *testing.T, data string, want ...string) {
	t.Helper()
	_, err := detect.Parse("x.yaml", []byte(data))
	if err == nil {
		t.Fatalf("Parse nhận tệp sai:\n%s", data)
	}
	for _, w := range want {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("lỗi = %q\nmuốn có %q", err, w)
		}
	}
}

// TestRuleFile_UnknownKey: khoá lạ là lỗi, nêu dòng và tên khoá; không bao giờ bị lờ đi.
func TestRuleFile_UnknownKey(t *testing.T) {
	t.Parallel()
	rejects(t, validRule+"threshold: 10\n", "x.yaml:13: threshold: unknown key")
	rejects(t, with(t, "mode", "Mode: alert"), "x.yaml:5: Mode: unknown key", "x.yaml:1: mode: missing")
}

// TestRuleFile_OptionalKeys: author, cooldown, technique là tuỳ chọn; không khai cooldown thì là 60 phút, và 0 là tắt.
func TestRuleFile_OptionalKeys(t *testing.T) {
	t.Parallel()
	r, err := detect.Parse("x.yaml", []byte(validRule))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if r.Cooldown != time.Hour || r.Author != "" || r.Technique != nil || r.Source != validRule {
		t.Errorf("mặc định = %v, %q, %q; muốn 1h, rỗng, nil, và giữ nguyên văn tệp", r.Cooldown, r.Author, r.Technique)
	}
	r, err = detect.Parse("x.yaml", []byte(validRule+"author: nhóm SOC\ncooldown: 10m\ntechnique: [T1110, T1110.001]\n"+
		"reference: https://github.com/SigmaHQ/sigma/blob/abc/rules/a.yml\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if r.Cooldown != 10*time.Minute || r.Author != "nhóm SOC" || !slices.Equal(r.Technique, []string{"T1110", "T1110.001"}) ||
		r.Reference != "https://github.com/SigmaHQ/sigma/blob/abc/rules/a.yml" {
		t.Errorf("Rule = %v, %q, %q, %q", r.Cooldown, r.Author, r.Technique, r.Reference)
	}
	for _, off := range []string{"0", "0s", "'0'"} {
		r, err = detect.Parse("x.yaml", []byte(validRule+"cooldown: "+off+"\n"))
		if err != nil || r.Cooldown != 0 {
			t.Errorf("cooldown: %s = %v, %v; muốn 0", off, r.Cooldown, err)
		}
	}
}

// TestRuleFile_Step_TD15: cửa sổ mặc định gối nhau nửa cửa sổ; step khai được từ một phần mười cửa sổ tới đúng cửa sổ (tắt
// gối), và khoảng ấy được kiểm dù step đứng trước hay sau window trong tệp.
func TestRuleFile_Step_TD15(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		data string
		want time.Duration
	}{
		{validRule, 2*time.Minute + 30*time.Second},
		{validRule + "step: 1m\n", time.Minute},
		{validRule + "step: 30s\n", 30 * time.Second},
		{validRule + "step: 5m\n", 5 * time.Minute},
		{"step: 1m\n" + validRule, time.Minute},
	} {
		r, err := detect.Parse("x.yaml", []byte(tc.data))
		if err != nil || r.Step != tc.want {
			t.Errorf("Step = %v, %v; muốn %v, từ tệp\n%s", r.Step, err, tc.want, tc.data)
		}
	}
	// 2m không chia hết 5m: cửa sổ canh theo epoch sẽ phủ lệch.
	for _, line := range []string{"step: 29s", "step: 5m1s", "step: 2m", "step: 0", "step: -1m", "step: 30500ms", "step: 60", "step: x"} {
		rejects(t, validRule+line+"\n", "x.yaml:13: step:")
	}
	rejects(t, "step: 10m\n"+validRule, "x.yaml:1: step:", "must divide window (5m0s) evenly and be at least a tenth of it (30s)")
}

// TestRuleFile_OptionalKeys_Bad: giá trị sai của khoá tuỳ chọn bị từ chối, nêu đúng dòng và khoá.
func TestRuleFile_OptionalKeys_Bad(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ line, want string }{
		"cooldown dưới 1m":        {"cooldown: 30s", "x.yaml:13: cooldown:"},
		"cooldown trên 24h":       {"cooldown: 24h1m", "cooldown:"},
		"cooldown âm":             {"cooldown: -1m", "cooldown:"},
		"cooldown là số":          {"cooldown: 60", "cooldown:"},
		"author quá dài":          {"author: " + strings.Repeat("a", 201), "x.yaml:13: author:"},
		"author có điều khiển":    {`author: "a\x1b"`, "author:"},
		"reference http":          {"reference: http://example.org/r.yml", "x.yaml:13: reference:"},
		"reference javascript":    {"reference: javascript:alert(1)", "reference:"},
		"reference không máy":     {"reference: https:///r.yml", "reference:"},
		"reference có mật khẩu":   {"reference: https://u:p@example.org/r.yml", "reference:"},
		"reference có khoảng":     {"reference: 'https://example.org/a b'", "reference:"},
		"reference có điều khiển": {`reference: "https://example.org/\x1b"`, "reference:"},
		"reference quá dài":       {"reference: https://example.org/" + strings.Repeat("a", 500), "reference:"},
		"technique không list":    {"technique: T1110", "x.yaml:13: technique:"},
		"technique chữ thường":    {"technique: [t1110]", "technique:"},
		"technique thiếu số":      {"technique: [T111]", "technique:"},
		"technique con 2 số":      {"technique: [T1110.01]", "technique:"},
		"technique 11 mã":         {"technique: [" + strings.Repeat("T1110, ", 11) + "]", "technique:"},
		"tests không list":        {"tests: {match: {}}", "x.yaml:13: tests:"},
		"tests rỗng cả hai":       {"tests: [{}]", "tests:"},
		"tests cả match no_match": {"tests: [{match: {status_id: 2}, no_match: {status_id: 1}}]", "tests:"},
		"tests khoá lạ":           {"tests: [{maybe: {status_id: 2}}]", "tests:"},
		"tests trường lạ":         {"tests: [{match: {user: a}}]", `unknown field "user"`},
		"tests số sai":            {"tests: [{match: {status_id: hai}}]", "status_id"},
		"tests IP sai":            {"tests: [{match: {src_endpoint.ip: a.b}}]", "src_endpoint.ip"},
		"tests giá trị lồng":      {"tests: [{match: {user.name: [a]}}]", "user.name"},
		"tests lặp trường":        {"tests: [{match: {user.name: a, user.name: b}}]", "user.name"},
		"tests 21 mục":            {"tests: [" + strings.Repeat("{no_match: {status_id: 1}}, ", 21) + "]", "tests:"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rejects(t, validRule+tc.line+"\n", tc.want)
		})
	}
}

// TestRuleFile_SampleEvents: khoá tests chạy bộ lọc của luật trên sự kiện giả, bằng đúng bộ so của câu tìm. Sự kiện
// khai "match" mà không khớp, hay "no_match" mà khớp, là lỗi ở dòng của mục đó; thứ tự khoá trong tệp không quan trọng.
func TestRuleFile_SampleEvents(t *testing.T) {
	t.Parallel()
	good := validRule + `tests:
  - match:    {class_uid: 3002, status_id: 2, src_endpoint.ip: "::ffff:45.9.1.2"}
  - no_match: {class_uid: 3002, status_id: 1}
  - no_match: {}
`
	if _, err := detect.Parse("x.yaml", []byte(good)); err != nil {
		t.Errorf("tests đúng bị từ chối: %v", err)
	}
	rejects(t, validRule+"tests:\n  - match: {class_uid: 3002, status_id: 2}\n  - match: {class_uid: 3002, status_id: 1}\n",
		"x.yaml:15: tests: item 2: the filter does not match this event, but the item says match")
	rejects(t, validRule+"tests:\n  - no_match: {class_uid: 3002, status_id: 2}\n",
		"x.yaml:14: tests: item 1: the filter matches this event, but the item says no_match")
	// tests đứng trước query: vẫn chạy trên bộ lọc của luật.
	rejects(t, "tests:\n  - match: {status_id: 9}\n"+validRule, "x.yaml:2: tests: item 1:")
	// Trường động unmapped.* có trong bộ lọc thì sự kiện giả khai được.
	unmapped := with(t, "query", "query: 'unmapped.tag=prod | stats count() as lan by src_endpoint.ip'")
	if _, err := detect.Parse("x.yaml", []byte(unmapped+"tests:\n  - match: {unmapped.tag: Prod}\n  - no_match: {unmapped.other: prod}\n")); err != nil {
		t.Errorf("tests với unmapped: %v", err)
	}
}

// TestRuleFile_Unsupported: thứ ADR-0034 có nói mà chưa chạy thì báo "chưa hỗ trợ", để người viết
// không tưởng nó đang có tác dụng.
func TestRuleFile_Unsupported(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"dataset"} {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			rejects(t, validRule+key+": x\n", "x.yaml:13: "+key+": not supported yet")
		})
	}
	t.Run("mode lạ", func(t *testing.T) {
		t.Parallel()
		rejects(t, with(t, "mode", "mode: enabled"), "x.yaml:5: mode:", "must be draft, record, alert or paused")
	})
}

// TestRuleFile_Wait_TD16: điều kiện có thể thôi đúng khi thêm sự kiện thì luật chờ cửa sổ đóng rồi chờ thêm wait (mặc
// định 5m, người viết không phải khai gì); điều kiện chỉ lớn lên thì khai wait là lỗi, vì nó sẽ không làm gì.
func TestRuleFile_Wait_TD16(t *testing.T) {
	t.Parallel()
	query := func(having string) string {
		return with(t, "query", "query: '* | stats count() as lan by src_endpoint.ip | where "+having+"'")
	}
	for _, having := range []string{
		"lan < 10", "lan <= 10", "lan = 10", "lan != 10", "NOT lan > 10", "NOT (lan >= 10 OR lan > 20)",
		"lan > 5 lan < 10",
	} {
		t.Run(having, func(t *testing.T) {
			t.Parallel()
			r, err := detect.Parse("x.yaml", []byte(query(having)))
			if err != nil || !r.WaitsForClose() || r.Wait != 5*time.Minute {
				t.Errorf("WaitsForClose = %v, Wait = %v, %v; muốn chờ 5m", r.WaitsForClose(), r.Wait, err)
			}
		})
	}
	for line, want := range map[string]time.Duration{"wait: 0": 0, "wait: 30s": 30 * time.Second, "wait: 1h": time.Hour} {
		r, err := detect.Parse("x.yaml", []byte(query("lan < 10")+line+"\n"))
		if err != nil || r.Wait != want {
			t.Errorf("%s: Wait = %v, %v; muốn %v", line, r.Wait, err, want)
		}
	}
	for _, line := range []string{"wait: 1h1s", "wait: -1s", "wait: 1500ms", "wait: 5", "wait: x"} {
		rejects(t, query("lan < 10")+line+"\n", "x.yaml:10: wait:")
	}
	for _, having := range []string{"lan > 10", "lan >= 10 lan > 3", "lan > 10 OR lan >= 3", `lan > 10 NOT src_endpoint.ip = 45.9.1.2`} {
		t.Run("không chờ: "+having, func(t *testing.T) {
			t.Parallel()
			r, err := detect.Parse("x.yaml", []byte(query(having)))
			if err != nil || r.WaitsForClose() || r.Wait != 0 {
				t.Errorf("WaitsForClose = %v, Wait = %v, %v; muốn không chờ", r.WaitsForClose(), r.Wait, err)
			}
			rejects(t, query(having)+"wait: 5m\n", "x.yaml:10: wait: only for a rule whose condition can stop being true")
		})
	}
}

// TestRuleFile_BadValue: mỗi khoá có ít nhất một ca giá trị sai, và ranh giới của khoảng được nhận.
func TestRuleFile_BadValue(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, key, line string
		want            string // rỗng: phải được nhận
	}{
		{"id thiếu", "id", "", "id: missing"},
		{"id chữ hoa", "id", "id: Do-mat-khau", "x.yaml:1: id:"},
		{"id mở đầu bằng gạch", "id", "id: -a", "id:"},
		{"id 65 ký tự", "id", "id: " + strings.Repeat("a", 65), "id:"},
		{"id 64 ký tự", "id", "id: " + strings.Repeat("a", 64), ""},
		{"version 0", "version", "version: 0", "x.yaml:2: version:"},
		{"version là chữ", "version", `version: "1"`, "version: must be a whole number"},
		{"version quá int32", "version", "version: 2147483648", "version:"},
		{"name rỗng", "name", `name: ""`, "name:"},
		{"name toàn dấu cách", "name", `name: "  "`, "name:"},
		{"name 201 ký tự", "name", "name: " + strings.Repeat("ă", 201), "name:"},
		{"name 200 ký tự", "name", "name: " + strings.Repeat("ă", 200), ""},
		{"name có ký tự điều khiển", "name", `name: "a\x1b[2J"`, "name:"},
		{"name là số", "name", "name: 7", "name: must be a string"},
		{"severity lạ", "severity", "severity: urgent", "x.yaml:4: severity:"},
		{"mode lạ", "mode", "mode: on", "mode:"},
		{"every dưới 10s", "every", "every: 9s", "x.yaml:6: every:"},
		{"every 10s", "every", "every: 10s", ""},
		{"every 24h", "every", "every: 24h", ""},
		{"every trên 24h", "every", "every: 24h1s", "every:"},
		{"every không đơn vị", "every", "every: 60", "every:"},
		{"window dưới 1m", "window", "window: 58s", "x.yaml:7: window:"},
		{"window 1m", "window", "window: 1m", ""},
		{"window giây lẻ", "window", "window: 61s", "window:"},
		{"window lẻ mili giây", "window", "window: 60500ms", "window:"},
		{"window trên 24h", "window", "window: 25h", "window:"},
		{"entity rỗng", "entity", "entity: []", "x.yaml:8: entity:"},
		{"entity không phải danh sách", "entity", "entity: src_endpoint.ip", "entity:"},
		{"entity khác by", "entity", "entity: [user.name]", "entity: must be the same list as \"by\""},
		{"entity thừa trường", "entity", "entity: [src_endpoint.ip, user.name]", "entity:"},
		{"query thiếu", "query", "", "query: missing"},
		{"query sai cú pháp", "query", "query: 'class_uid='", "x.yaml:9: query: at byte 10"},
		{"query không có stats mà có lệnh", "query", "query: 'class_uid=3002 | head 5'", "other commands are not available in rules yet"},
		// Cửa sổ do luật khai; một mốc trong câu sẽ làm luật đọc một khoảng khác cửa sổ nó ghi trên cảnh báo.
		{"query có earliest", "query", "query: 'earliest=-1h * | stats count() by src_endpoint.ip'", "earliest and latest are not allowed"},
		{"query có latest", "query", "query: 'latest=now * | stats count() by src_endpoint.ip'", "earliest and latest are not allowed"},
		{"query có eval", "query", "query: '* | eval a=1 | stats count() by src_endpoint.ip'", "other commands are not available in rules yet"},
		{"query có eval sau stats", "query", "query: '* | stats count() as n by src_endpoint.ip | eval b=n'", "other commands are not available in rules yet"},
		{"query có lệnh trên từng dòng", "query", "query: '* | head 100 | stats count() by src_endpoint.ip'", "other commands are not available in rules yet"},
		{"query gộp khác count", "query", "query: '* | stats dc(user.name) by src_endpoint.ip'", ""},
		{"query hai phép gộp", "query", "query: '* | stats count(), dc(user.name) by src_endpoint.ip'", ""},
		{"query dùng top", "query", "query: '* | top src_endpoint.ip'", "a rule supports only \"stats\""},
		{"query gom theo unmapped", "query", "query: '* | stats count() by unmapped.tag'", "cannot group by unmapped"},
		{"query đọc giờ", "query", "query: '* | where hour(src_endpoint.port)=1 | stats count() by src_endpoint.ip'", "not available in a rule yet"},
		{"stats không by", "query", "query: '* | stats count()'", "entity:"},
		{"by ba trường", "query", "query: '* | stats count() by src_endpoint.ip, user.name, source_id'", "entity:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.want == "" {
				if _, err := detect.Parse("x.yaml", []byte(with(t, tt.key, tt.line))); err != nil {
					t.Errorf("Parse: %v", err)
				}
				return
			}
			rejects(t, with(t, tt.key, tt.line), tt.want)
		})
	}
}

// TestRuleFile_Shape: tệp không phải một đối tượng YAML duy nhất với khoá không lặp bị từ chối.
func TestRuleFile_Shape(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, data, want string }{
		{"rỗng", "", "x.yaml: file is empty"},
		{"chỉ chú thích", "# chưa viết\n", "x.yaml: file is empty"},
		{"là danh sách", "- id: a\n", "must be a mapping"},
		{"không phải YAML", "id: [", "x.yaml:"},
		{"hai tài liệu", validRule + "---\nid: khac\n", "one YAML document"},
		{"khoá lặp", validRule + "mode: paused\n", "x.yaml:13: mode: duplicate key"},
		{"bí danh", "id: &a do-mat-khau\nname: *a\n", "name:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rejects(t, tt.data, tt.want)
		})
	}
}

// TestRuleFile_AllProblems: mọi chỗ sai của một tệp ra cùng một lần, mỗi chỗ một dòng, để người viết
// không phải sửa rồi chạy lại từng lỗi.
func TestRuleFile_AllProblems(t *testing.T) {
	t.Parallel()
	data := "id: X\nversion: 0\nseverity: urgent\ndataset: a\n"
	_, err := detect.Parse("x.yaml", []byte(data))
	if err == nil {
		t.Fatal("Parse = nil")
	}
	for _, want := range []string{
		"x.yaml:1: id:", "x.yaml:2: version:", "x.yaml:3: severity:", "x.yaml:4: dataset: not supported yet",
		"name: missing", "mode: missing", "every: missing", "window: missing", "entity: missing", "query: missing",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("lỗi thiếu %q:\n%v", want, err)
		}
	}
	if n := len(strings.Split(err.Error(), "\n")); n != 10 {
		t.Errorf("số dòng lỗi = %d, muốn 10:\n%v", n, err)
	}
}

// file là một tệp trong thư mục giả, có nội dung data.
func file(data string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(data)} }

// TestLoad: đọc mọi *.yaml theo tên tệp; tệp khác và tệp ẩn bị bỏ qua.
func TestLoad(t *testing.T) {
	t.Parallel()
	rules, err := detect.Load(fstest.MapFS{
		"b.yaml":       file(with(t, "id", "id: hai")),
		"a.yaml":       file(with(t, "id", "id: mot")),
		"README.md":    file("không phải luật"),
		".hidden.yaml": file("rác"),
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var ids []string
	for _, r := range rules {
		ids = append(ids, r.ID)
	}
	if diff := cmp.Diff([]string{"mot", "hai"}, ids); diff != "" {
		t.Errorf("thứ tự luật (-muốn +nhận):\n%s", diff)
	}
}

// TestLoad_Rejects: những thư mục mà chạy tiếp là để lại một điểm mù.
func TestLoad_Rejects(t *testing.T) {
	t.Parallel()
	many := fstest.MapFS{}
	for i := range 201 {
		many[fmt.Sprintf("%03d.yaml", i)] = file(with(t, "id", fmt.Sprintf("id: r%d", i)))
	}
	tests := []struct {
		name string
		fsys fstest.MapFS
		want []string
	}{
		{"rỗng", fstest.MapFS{}, []string{"no rule files"}},
		{"chỉ có tệp khác", fstest.MapFS{"README.md": file("x")}, []string{"no rule files"}},
		{"id trùng", fstest.MapFS{"a.yaml": file(validRule), "b.yaml": file(validRule)}, []string{`b.yaml: id: "do-mat-khau" is already used by a.yaml`}},
		{"quá 200 luật theo lịch", many, []string{"that would make 201 scheduled rules, the limit is 200"}},
		{"tệp quá 64 KiB", fstest.MapFS{"a.yaml": file(validRule + "# " + strings.Repeat("x", 64<<10) + "\n")}, []string{"a.yaml: larger than 65536 bytes"}},
		{"đuôi yml", fstest.MapFS{"a.yaml": file(validRule), "b.yml": file(validRule)}, []string{"b.yml:", "rename it to .yaml"}},
		{"thư mục con", fstest.MapFS{"a.yaml": file(validRule), "linux/b.yaml": file(validRule)}, []string{"linux:", "subdirectories are not read"}},
		{"hai tệp sai", fstest.MapFS{"a.yaml": file("x: 1"), "b.yaml": file("y: 1")}, []string{"a.yaml:1: x: unknown key", "b.yaml:1: y: unknown key"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rules, err := detect.Load(tt.fsys)
			if err == nil || rules != nil {
				t.Fatalf("Load = %d luật, %v; muốn chỉ lỗi", len(rules), err)
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("lỗi = %q\nmuốn có %q", err, w)
				}
			}
		})
	}
}

// FuzzParse: byte bất kỳ không làm Parse panic; thứ nó nhận thì thoả các điều mà bộ chạy luật dựa
// vào.
func FuzzParse(f *testing.F) {
	f.Add([]byte(validRule))
	f.Add([]byte("id: [\n"))
	f.Add([]byte("a: &a [*a]\n"))
	f.Add([]byte("query: '* | stats count() by user.name'\nentity: [user.name]\n"))
	f.Add([]byte(validRule + "tests:\n  - match: {status_id: 2, src_endpoint.ip: 1.2.3.4}\ntechnique: [T1110]\ncooldown: 0\n"))
	f.Add([]byte(validRule + "kind: scheduled\nlicense: MIT\ntests:\n  - no_match: {class_uid: 3001}\n"))
	f.Add([]byte(validRule + "tests: [[], {match: 1}, {no_match: {a: [b]}}]\n"))
	f.Add([]byte(lookupRule + "test_tables: {xau: 'ip,nguon', y: {kind: ip, csv: x}}\ntests: [{match: {class_uid: 3002}}]\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		// Hai lệnh đọc tệp trong Git đi thêm hai đường: mức kiểm chặt và chạy riêng từng mẫu. Cả hai không được panic.
		if r, err := detect.ParseUntested("x.yaml", data); err == nil {
			_, _ = detect.RunSamples(r, detect.Runner{})
		}
		_, _ = detect.Check(detect.Runner{})("x.yaml", data)
		r, err := detect.Parse("x.yaml", data)
		if err != nil {
			return
		}
		// Luật tức thời không chạy theo lịch; luật theo lịch chạy không dày hơn 10 giây. Thực thể là một hay hai trường,
		// của "by" hay của khoá entity với luật khớp từng sự kiện.
		scheduled := r.Realtime && r.Every == 0 && r.Step == 0 && r.Wait == 0 || !r.Realtime && r.Every >= 10*time.Second
		if r.ID == "" || r.Version < 1 || r.Severity < alert.SeverityInfo || r.Severity > alert.SeverityCritical ||
			!scheduled || r.Window < time.Minute || r.Window%(2*time.Second) != 0 ||
			r.Plan == nil || len(r.EntityNames()) < 1 || len(r.EntityNames()) > 2 {
			t.Errorf("Parse nhận một luật không dùng được: %+v", r)
		}
	})
}

// TestShippedRules: luật đi kèm repo đọc được (sai thì jobs của một bản cài mới không khởi động), và giữ lời của
// ADR-0032: chỉ ba luật có từ trước được cảnh báo ngay, mọi luật thêm sau chỉ ghi nhận. Luật phát hiện nào cũng có mã
// ATT&CK (F-21) và hai câu cho người trực; luật thử của "siemctl smoke" không phát hiện gì nên được miễn. Danh sách mã ghi
// rõ để một tệp mất hay đổi tên không qua được lặng lẽ: 35 luật phát hiện và luật thử.
func TestShippedRules(t *testing.T) {
	t.Parallel()
	rules, err := detect.LoadDir("../../content/rules")
	if err != nil {
		t.Fatalf("content/rules: %v", err)
	}
	alerting := map[string]bool{"do-mat-khau": true, "do-mat-khau-siem-go": true, "thu-duong-di": true}
	var ids []string
	for _, r := range rules {
		ids = append(ids, r.ID)
		if want := alerting[r.ID]; (r.Mode == detect.ModeAlert) != want || !want && r.Mode != detect.ModeRecord {
			t.Errorf("%s: mode %s; luật mới đi kèm phải là record", r.ID, r.Mode)
		}
		if r.ID != "thu-duong-di" && (len(r.Technique) == 0 || r.IgnoreWhen == "" || r.SuspiciousWhen == "") {
			t.Errorf("%s: thiếu technique, ignore_when hay suspicious_when", r.ID)
		}
	}
	want := []string{
		"dang-nhap-duoc-sau-nhieu-lan-hong", "dang-nhap-ip-moi", "dns-du-lieu-qua-ten-mien", "do-mat-khau-siem-go", "do-mat-khau",
		"do-nhieu-tai-khoan", "ip-dich-moi", "ket-noi-ip-xau", "ket-noi-toi-ip-xau", "linux-sudo-shell", "linux-them-tai-khoan", "linux-xoa-nhat-ky", "quet-cong",
		"ssh-root-tu-internet", "sudo-khong-duoc-phep", "ten-mien-moi", "thu-duong-di", "web-chen-ma", "web-do-mat-khau",
		"web-khai-thac-log4shell", "web-lo-tep-bi-mat", "web-quet-duong-dan", "web-shell", "windows-cai-dich-vu-la",
		"windows-cong-cu-tai-tep", "windows-doc-lsass", "windows-lenh-dump-lsass", "windows-office-de-tien-trinh",
		"windows-powershell-ma-hoa", "windows-rdp-tu-internet", "windows-tao-tai-khoan", "windows-tat-phong-ve",
		"windows-them-quan-tri", "windows-tu-chay-registry", "windows-xoa-ban-sao-luu", "windows-xoa-nhat-ky",
	}
	if diff := cmp.Diff(want, ids); diff != "" {
		t.Errorf("content/rules (-muốn +có):\n%s", diff)
	}
}

// Luật khớp từng sự kiện: câu chỉ có bộ lọc, thực thể là một hay hai trường của sự kiện hay event_id; không có step.
func TestRuleFile_Instant(t *testing.T) {
	t.Parallel()
	// file là tệp luật chỉ lọc, entity và các khoá thêm do bài đưa.
	file := func(entity, extra string) []byte {
		return []byte("id: them-sudo\nversion: 1\nname: Thêm vào nhóm sudo\nseverity: high\nmode: alert\nevery: 1m\nwindow: 5m\n" +
			"entity: " + entity + "\nquery: 'class_uid=3001 status_id=1'\n" + extra)
	}
	for _, entity := range []string{"[user.name]", "[device.hostname, user.name]", "[event_id]", "[src_endpoint.ip]"} {
		r, err := detect.Parse("them-sudo.yaml", file(entity, ""))
		if err != nil {
			t.Errorf("%s: %v", entity, err)
			continue
		}
		if got := "[" + strings.Join(r.EntityNames(), ", ") + "]"; got != entity || !r.Instant() || r.WaitsForClose() {
			t.Errorf("%s: thực thể %s, Instant %v, WaitsForClose %v", entity, got, r.Instant(), r.WaitsForClose())
		}
	}
	for _, tt := range []struct{ entity, extra, want string }{
		{"[unmapped.group]", "", "entity: must name fields of an event"},
		{"[khong_co]", "", "entity: must name fields of an event"},
		{"[user.name, user.name]", "", "entity: must not name a field twice"},
		{"[event_id, user.name]", "", "entity: event_id must be the only field"},
		{"[user.name]", "step: 1m\n", "step: only for a rule with \"stats\""},
		{"[user.name]", "wait: 1m\n", "wait: only for a rule whose condition"},
	} {
		_, err := detect.Parse("them-sudo.yaml", file(tt.entity, tt.extra))
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s %q: %v, muốn có %q", tt.entity, tt.extra, err, tt.want)
		}
	}
}
