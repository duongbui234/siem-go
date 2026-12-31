package siemctl_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/siemctl"
)

// writeTree ghi các tệp files (đường dẫn tương đối → nội dung) vào dir, tạo thư mục con khi cần.
func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// importRun chạy `siemctl content import dir` với môi trường rỗng, trả lỗi và những gì ra stderr.
func importRun(t *testing.T, dir string) (string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	err := siemctl.Run(t.Context(), []string{"content", "import", dir}, nil, siemctl.Stdin{}, &out, &errOut)
	return errOut.String(), err
}

// TestContentImport_Layout_T85: thư mục là dữ liệu có thể do người khác gửi, nên mọi chỗ sai của bố cục làm hỏng cả lần
// trước khi nối tới đâu: tệp lạ, liên kết đi ra ngoài, quá trần cỡ, quá trần số tệp, mẫu mồ côi, tên bảng sai.
func TestContentImport_Layout_T85(t *testing.T) {
	t.Parallel()
	outside := filepath.Join(t.TempDir(), "ngoai.yaml")
	if err := os.WriteFile(outside, []byte("id: ngoai\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	many := map[string]string{}
	for i := range 201 {
		many[fmt.Sprintf("rules/l%03d.yaml", i)] = "id: x\n"
	}
	for _, tc := range []struct {
		name  string
		files map[string]string
		link  string // đường dẫn trong thư mục của một liên kết trỏ ra ngoài
		want  string
	}{
		{"đuôi lạ trong rules", map[string]string{"rules/a.yml": "x"}, "", "rules/a.yml: only *.yaml"},
		{"đuôi lạ trong dashboards", map[string]string{"dashboards/a.json": "x"}, "", "dashboards/a.json: only *.yaml"},
		{"liên kết ra ngoài", map[string]string{"rules/.giu": ""}, "rules/a.yaml", "rules/a.yaml:"},
		{"tệp quá 64 KiB", map[string]string{"rules/a.yaml": strings.Repeat("#", 64<<10+1)}, "", "larger than 65536 bytes"},
		{"quá 200 tệp một loại", many, "", "rules: 201 files, at most 200"},
		{"mẫu không có parser", map[string]string{"parsers/samples/la.ndjson": "{}"}, "", "parsers/samples/la.ndjson: no parser file"},
		{"tệp lạ trong parsers", map[string]string{"parsers/a.txt": "x"}, "", "parsers/a.txt: only <id>.yaml"},
		{"tên bảng sai", map[string]string{"lookups/Tai-San.csv": "a\n"}, "", `table name "Tai-San"`},
		{"loại bảng sai", map[string]string{"lookups/a.url.csv": "a\n"}, "", `unknown kind "url"`},
		{"một bảng hai tệp", map[string]string{"lookups/a.csv": "a\n", "lookups/a.text.csv": "a\n"}, "", "already given by"},
		{"thư mục trống", map[string]string{"README.md": "x"}, "", "nothing to import"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeTree(t, dir, tc.files)
			if tc.link != "" {
				if err := os.Symlink(outside, filepath.Join(dir, filepath.FromSlash(tc.link))); err != nil {
					t.Fatal(err)
				}
			}
			_, err := importRun(t, dir)
			if _, usage := errors.AsType[*siemctl.UsageError](err); !usage || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("lỗi = %v, muốn lỗi dùng sai chứa %q", err, tc.want)
			}
		})
	}
}

// TestContentImport_NeedsAdmin: nội dung tốt mà không có tài khoản quản trị PostgreSQL thì không làm được; thư mục
// không được nhận được nói ra.
func TestContentImport_NeedsAdmin(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"lookups/tai_san.text.csv": "ten\nweb-01\n", "alerts/a.yaml": "x"})
	errOut, err := importRun(t, dir)
	if err == nil || !strings.Contains(err.Error(), "SIEM_POSTGRES_ADMIN_DSN") {
		t.Errorf("lỗi = %v, muốn đòi DSN quản trị", err)
	}
	if !strings.Contains(errOut, "skipped alerts:") {
		t.Errorf("stderr = %q, muốn nói alerts bị bỏ qua", errOut)
	}
}
