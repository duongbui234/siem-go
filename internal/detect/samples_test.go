package detect_test

import (
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/detect"
)

// bothSamples là khoá tests tối thiểu của validRule: một sự kiện khớp bộ lọc và một không.
const bothSamples = "tests:\n  - match: {class_uid: 3002, status_id: 2}\n  - no_match: {class_uid: 3002, status_id: 1}\n"

// TestCheck: mức kiểm của tệp trong Git đòi mẫu cả hai bên ở mọi luật không phải nháp, và chỉ đòi mẫu khớp khi bộ lọc
// là "*". Parse, dùng lúc lưu trên web và lúc gieo, không đòi gì thêm.
func TestCheck(t *testing.T) {
	t.Parallel()
	all := with(t, "query", "query: '* | stats count() by src_endpoint.ip'")
	tests := []struct {
		name string
		data string
		want string // chuỗi con của lỗi; rỗng là Check nhận
	}{
		{"đủ hai bên", validRule + bothSamples, ""},
		{"không có tests", validRule, "do-mat-khau.yaml:1: tests: a rule that is not a draft needs at least one match and one no_match sample"},
		{"tests rỗng", validRule + "tests: []\n", "do-mat-khau.yaml:13: tests: a rule that is not a draft needs"},
		{"thiếu no_match", validRule + "tests:\n  - match: {class_uid: 3002, status_id: 2}\n", "needs at least one no_match sample"},
		{"thiếu match", validRule + "tests:\n  - no_match: {class_uid: 3001}\n", "needs at least one match sample"},
		{"luật tạm dừng vẫn đòi", with(t, "mode", "mode: paused"), "tests: a rule that is not a draft"},
		{"nháp được miễn", with(t, "mode", "mode: draft"), ""},
		{"lọc mọi sự kiện", all + "tests:\n  - match: {status_id: 2}\n", ""},
		{"mẫu sai vẫn là lỗi của Parse", validRule + "tests:\n  - match: {class_uid: 3001}\n", "item 1: the filter does not match"},
		{"nháp có mẫu sai", with(t, "mode", "mode: draft") + "tests:\n  - no_match: {class_uid: 3002, status_id: 2}\n", "item 1: the filter matches"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r, err := detect.Check(detect.Runner{})("do-mat-khau.yaml", []byte(tt.data))
			switch {
			case tt.want == "" && (err != nil || r.ID != "do-mat-khau"):
				t.Fatalf("Check = %q, %v; muốn nhận", r.ID, err)
			case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
				t.Fatalf("Check = %v\nmuốn có %q", err, tt.want)
			}
		})
	}
	if _, err := detect.Parse("do-mat-khau.yaml", []byte(validRule)); err != nil {
		t.Errorf("Parse phải nhận luật không có mẫu (lưu trên web, gieo): %v", err)
	}
}

// TestRunSamples: mỗi mục một kết quả, đúng dòng và đúng bên; mục trượt không làm mất các mục sau nó.
func TestRunSamples(t *testing.T) {
	t.Parallel()
	data := validRule + "tests:\n" +
		"  - match: {class_uid: 3002, status_id: 2}\n" +
		"  - match: {class_uid: 3001}\n" +
		"  - no_match: {khong_co: 1}\n" +
		"  - no_match: {class_uid: 3001}\n"
	r, err := detect.ParseUntested("x.yaml", []byte(data))
	if err != nil {
		t.Fatalf("ParseUntested: %v", err)
	}
	got, err := detect.RunSamples(r, detect.Runner{})
	if err != nil {
		t.Fatalf("RunSamples: %v", err)
	}
	want := []struct {
		line  int
		match bool
		err   string
	}{
		{14, true, ""},
		{15, true, "item 2: the filter does not match"},
		{16, false, `item 3: unknown field "khong_co"`},
		{17, false, ""},
	}
	if len(got) != len(want) {
		t.Fatalf("RunSamples trả %d mục, muốn %d", len(got), len(want))
	}
	for i, w := range want {
		s := got[i]
		if s.Line != w.line || s.Match != w.match || (s.Err == nil) != (w.err == "") || w.err != "" && !strings.Contains(s.Err.Error(), w.err) {
			t.Errorf("mục %d = dòng %d, match %v, lỗi %v; muốn %+v", i+1, s.Line, s.Match, s.Err, w)
		}
	}
	for _, bad := range []string{"tests: {match: {}}\n", "tests: 3\n"} {
		r, err := detect.ParseUntested("x.yaml", []byte(validRule+bad))
		if err != nil {
			t.Fatalf("ParseUntested: %v", err)
		}
		if _, err := detect.RunSamples(r, detect.Runner{}); err == nil || !strings.Contains(err.Error(), "must be a list") {
			t.Errorf("RunSamples(%q) = %v, muốn lỗi dạng", bad, err)
		}
	}
}

// TestRuleFile_KindLicense: hai khoá mới của ticket 17; "kind: realtime" chạy được từ ticket 26.
func TestRuleFile_KindLicense(t *testing.T) {
	t.Parallel()
	r, err := detect.Parse("x.yaml", []byte(validRule+"kind: scheduled\nauthor: siem-go\nlicense: DRL-1.1\n"))
	if err != nil || r.License != "DRL-1.1" || r.Author != "siem-go" {
		t.Fatalf("Parse = license %q, author %q, %v", r.License, r.Author, err)
	}
	// validRule có every và stats, hai thứ luật tức thời không dùng được.
	rejects(t, validRule+"kind: realtime\n", "x.yaml:6: every: only for a scheduled rule", `x.yaml:9: query: a "realtime" rule runs on each event`)
	rejects(t, validRule+"kind: instant\n", "kind: must be scheduled or realtime")
	rejects(t, validRule+"kind: 1\n", "kind: must be a string")
	rejects(t, validRule+"license: \"\"\n", "license: must be an SPDX license identifier")
	rejects(t, validRule+"license: MIT or Apache\n", "license: must be an SPDX license identifier")
	// Lịch vẫn bắt buộc khi viết kind: thiếu every hay window là lỗi.
	rejects(t, with(t, "every", "")+"kind: scheduled\n", "every: missing")
}

// TestRule_StoredSourceStillRuns: luật đang có trong PostgreSQL chạy như cũ. Bản lưu trước khi có khoá mới vẫn biên
// dịch, và một mẫu hết đúng không làm tắt luật đang canh.
func TestRule_StoredSourceStillRuns(t *testing.T) {
	t.Parallel()
	for name, source := range map[string]string{
		"không có khoá mới": validRule,
		"có khoá mới":       validRule + "license: MIT\nkind: scheduled\n" + bothSamples,
		"mẫu đã hết đúng":   validRule + "tests:\n  - match: {class_uid: 3001}\n",
	} {
		rule := detect.Stored{ID: "do-mat-khau", Version: 1, Mode: "alert", Source: source}.Rule()
		if rule.Broken != nil || rule.Plan == nil {
			t.Errorf("%s: Broken = %v", name, rule.Broken)
		}
	}
}

// TestRunSamples_SeenLookup: mẫu của luật đọc first_seen_* không có bảng nào, nên khoá có giá trị được coi là đã biết,
// tuổi 0, còn sự kiện thiếu khoá thì không khớp; khai bảng first_seen_* trong test_tables là lỗi.
func TestRunSamples_SeenLookup(t *testing.T) {
	t.Parallel()
	const head = `id: moi
version: 1
name: Tên mới
severity: low
mode: record
every: 1m
window: 10m
entity: [query.hostname]
query: class_uid=4003 | lookup first_seen_domain query.hostname as fs | where fs.age < 86400 | stats count() by query.hostname
tests:
  - match: {class_uid: 4003, query.hostname: a.example}
  - no_match: {class_uid: 4003}
  - no_match: {class_uid: 3002, query.hostname: a.example}
`
	r, err := detect.Parse("x.yaml", []byte(head))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	got, err := detect.RunSamples(r, detect.Runner{})
	if err != nil {
		t.Fatalf("RunSamples: %v", err)
	}
	for i, s := range got {
		if s.Err != nil {
			t.Errorf("mục %d: %v", i+1, s.Err)
		}
	}
	if len(got) != 3 {
		t.Errorf("RunSamples trả %d mục, muốn 3", len(got))
	}
	rejects(t, head+"test_tables:\n  first_seen_domain: {kind: domain, csv: \"ten\\n\"}\n", "test_tables")
}
