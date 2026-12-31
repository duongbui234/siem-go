package siemctl

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRuleValidate: bộ luật đi kèm repo qua được lệnh kiểm, không cần biến môi trường hay kho nào.
func TestRuleValidate(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	if err := Run(context.Background(), []string{"rule", "validate", "../../content/rules"}, nil, Stdin{}, &out, &errOut); err != nil {
		t.Fatalf("rule validate: %v", err)
	}
	// Mỗi luật một dòng "id, bản, chế độ" cách nhau bằng tab, dòng cuối là số luật.
	// Danh sách đầy đủ và chế độ của từng luật do TestShippedRules của detect giữ; ở đây chỉ kiểm dạng của lệnh.
	got := out.String()
	for _, want := range []string{"do-mat-khau\tv2\talert\n", "windows-xoa-nhat-ky\tv2\trecord\n", "\nvalid rules: 33\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("out = %q, thiếu %q", got, want)
		}
	}
	if n := strings.Count(got, "\n"); n != 34 {
		t.Errorf("out có %d dòng, muốn 34", n)
	}
}

// TestRuleValidate_Rejects: tệp sai, thư mục không có và đối số thừa đều thoát mã 2, lỗi nêu thư mục,
// tệp và khoá; không có gì ra stdout.
func TestRuleValidate_Rejects(t *testing.T) {
	t.Parallel()
	bad := t.TempDir()
	if err := os.WriteFile(filepath.Join(bad, "x.yaml"), []byte("dataset: a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{"tệp sai", []string{"rule", "validate", bad}, []string{bad, "x.yaml:1: dataset: not supported yet", "x.yaml:1: id: missing"}},
		{"thư mục không có", []string{"rule", "validate", "/khong/co"}, []string{"/khong/co"}},
		{"thư mục rỗng", []string{"rule", "validate", t.TempDir()}, []string{"no rule files"}},
		{"hai thư mục", []string{"rule", "validate", "a", "b"}, []string{`"b"`}},
		{"không lệnh con", []string{"rule"}, []string{"usage"}},
		{"status thiếu DSN quản trị", []string{"rule", "status"}, []string{"SIEM_POSTGRES_ADMIN_DSN"}},
		{"status thừa đối số", []string{"rule", "status", "do-mat-khau"}, []string{`"do-mat-khau"`}},
		{"lệnh con lạ", []string{"rule", "sync"}, []string{"usage"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var out, errOut bytes.Buffer
			err := Run(context.Background(), tt.args, nil, Stdin{}, &out, &errOut)
			if ExitCode(err) != 2 {
				t.Fatalf("Run = %v (mã %d), muốn mã 2", err, ExitCode(err))
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("lỗi = %q\nmuốn có %q", err, w)
				}
			}
			if out.Len() != 0 {
				t.Errorf("out = %q, muốn rỗng", out.String())
			}
		})
	}
}

// sampleRule là tệp luật đủ để qua "rule validate"; tests thêm vào sau.
const sampleRule = `id: do-mat-khau
version: 1
name: Dò mật khẩu SSH
severity: high
mode: alert
every: 1m
window: 5m
entity: [src_endpoint.ip]
query: class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip
`

// goodSamples là một mẫu mỗi bên của sampleRule.
const goodSamples = "tests:\n  - match: {class_uid: 3002, status_id: 2}\n  - no_match: {class_uid: 3002, status_id: 1}\n"

// ruleDir viết mỗi cặp (tên tệp, nội dung) vào một thư mục tạm và trả đường dẫn của nó.
func ruleDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// TestRuleValidate_UnknownField (ca nano 11): trường lạ, thiếu lịch, sai mã ATT&CK và thiếu mẫu đều là lỗi của validate,
// và lệnh nói bao nhiêu trên bao nhiêu tệp sai. Tệp đúng bên cạnh không được che tệp sai.
func TestRuleValidate_UnknownField(t *testing.T) {
	t.Parallel()
	good := strings.Replace(sampleRule, "id: do-mat-khau", "id: luat-tot", 1) + goodSamples
	tests := []struct {
		name string
		rule string
		want string
	}{
		{"trường lạ", sampleRule + goodSamples + "windows: 5m\n", "x.yaml:13: windows: unknown key"},
		{"thiếu lịch", strings.Replace(sampleRule, "every: 1m\n", "", 1) + goodSamples, "every: missing"},
		{"sai mã ATT&CK", sampleRule + goodSamples + "technique: [T11]\n", "x.yaml:13: technique: must be a list of"},
		{"thiếu mẫu", sampleRule, "x.yaml:1: tests: a rule that is not a draft needs at least one match and one no_match sample"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := ruleDir(t, map[string]string{"x.yaml": tt.rule, "tot.yaml": good})
			var out, errOut bytes.Buffer
			err := Run(context.Background(), []string{"rule", "validate", dir}, nil, Stdin{}, &out, &errOut)
			if ExitCode(err) != 2 {
				t.Fatalf("Run = %v (mã %d), muốn mã 2", err, ExitCode(err))
			}
			for _, w := range []string{tt.want, "checked 2 files, 1 invalid"} {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("lỗi = %q\nmuốn có %q", err, w)
				}
			}
			if out.Len() != 0 {
				t.Errorf("out = %q, muốn rỗng", out.String())
			}
		})
	}
}

// TestRuleTest_Counts: "rule test" in số mẫu đạt của mỗi bên cho từng luật; mẫu trượt in kèm dòng và cho mã thoát 1; tệp
// không đọc được cho mã 2 và không có bảng.
func TestRuleTest_Counts(t *testing.T) {
	t.Parallel()
	other := strings.Replace(sampleRule, "id: do-mat-khau", "id: luat-khac", 1)
	tests := []struct {
		name  string
		files map[string]string
		code  int
		out   []string
	}{
		{
			"đạt cả",
			map[string]string{"a.yaml": sampleRule + goodSamples},
			0,
			[]string{"do-mat-khau  1/1    1/1", "samples: 2 passed, 0 failed"},
		},
		{"một mẫu trượt", map[string]string{
			"a.yaml": sampleRule + goodSamples + "  - match: {class_uid: 3001}\n",
			"b.yaml": other,
		}, 1, []string{
			"do-mat-khau  1/2    1/1", "luat-khac    0/0    0/0",
			"a.yaml:13: tests: item 3: the filter does not match this event", "samples: 2 passed, 1 failed",
		}},
		{"tệp sai", map[string]string{"a.yaml": sampleRule + "la: 1\n"}, 2, nil},
		{"tests không phải danh sách", map[string]string{"a.yaml": sampleRule + "tests: 1\n"}, 2, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var out, errOut bytes.Buffer
			err := Run(context.Background(), []string{"rule", "test", ruleDir(t, tt.files)}, nil, Stdin{}, &out, &errOut)
			if ExitCode(err) != tt.code {
				t.Fatalf("Run = %v (mã %d), muốn mã %d", err, ExitCode(err), tt.code)
			}
			for _, w := range tt.out {
				if !strings.Contains(out.String(), w) {
					t.Errorf("out = %q\nmuốn có %q", out.String(), w)
				}
			}
			if tt.code == 2 && out.Len() != 0 {
				t.Errorf("out = %q, muốn rỗng", out.String())
			}
		})
	}
}
