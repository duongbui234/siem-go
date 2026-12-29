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
	if got, want := out.String(), "do-mat-khau-siem-go\tv1\talert\ndo-mat-khau\tv2\talert\nthu-duong-di\tv1\talert\nvalid rules: 3\n"; got != want {
		t.Errorf("out = %q, muốn %q", got, want)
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
