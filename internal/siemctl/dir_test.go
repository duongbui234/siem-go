package siemctl

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/duongbui234/siem-go/internal/installer"
)

// TestContainerCall: lệnh đọc cấu hình được thêm -config đúng chỗ, lệnh đọc tệp của máy chủ nhận nội dung qua stdin,
// và lệnh khác đi nguyên vẹn (như deploy/single/siemctl.sh).
func TestContainerCall(t *testing.T) {
	t.Parallel()
	files := map[string]string{"p/web.yaml": "name: web\n", "p/web.ndjson": "{}\n", "p/one.yaml": "name: one\n", "ips.csv": "1.2.3.4\n"}
	// read đọc từ bảng files, như os.ReadFile.
	read := func(path string) ([]byte, error) {
		data, ok := files[path]
		if !ok {
			return nil, fmt.Errorf("%s: %w", path, fs.ErrNotExist)
		}
		return []byte(data), nil
	}
	const cfg = "/etc/siem-go/siem.yaml"
	for _, tt := range []struct {
		name  string
		args  []string
		want  []string
		input string
		mount string
		fails bool
	}{
		{name: "lệnh thường", args: []string{"source", "list"}, want: []string{"source", "list"}},
		{name: "cần cấu hình", args: []string{"archive", "verify", "-all"}, want: []string{"archive", "verify", "-config", cfg, "-all"}},
		{name: "query", args: []string{"query", "from x"}, want: []string{"query", "-config", cfg, "from x"}},
		{name: "smoke", args: []string{"smoke", "-wait", "1m"}, want: []string{"smoke", "-config", cfg, "-wait", "1m"}},
		{name: "smoke setup", args: []string{"smoke", "setup"}, want: []string{"smoke", "setup"}},
		{name: "content update", args: []string{"content", "update", "geoip"}, want: []string{"content", "update", "geoip", "-config", cfg}},
		{name: "parser có tệp mẫu cùng tên", args: []string{"parser", "add", "p/web.yaml"}, want: []string{"parser", "add"}, input: "name: web\n\x00{}\n"},
		{name: "parser không có tệp mẫu", args: []string{"parser", "test", "p/one.yaml"}, want: []string{"parser", "test"}, input: "name: one\n\x00"},
		{name: "parser nêu tệp mẫu không có", args: []string{"parser", "add", "p/web.yaml", "khong.ndjson"}, fails: true},
		{name: "parser đọc từ stdin", args: []string{"parser", "add"}, want: []string{"parser", "add"}},
		{name: "bảng tra", args: []string{"lookup", "load", "ips", "ips.csv", "-kind", "ip"}, want: []string{"lookup", "load", "ips", "-", "-kind", "ip"}, input: "1.2.3.4\n"},
		{name: "bảng tra không có tệp", args: []string{"lookup", "load", "ips", "khong.csv"}, fails: true},
		{name: "content import", args: []string{"content", "import", "noi-dung"}, want: []string{"content", "import", "/import"}, mount: "noi-dung"},
		{name: "content import thiếu thư mục", args: []string{"content", "import"}, want: []string{"content", "import"}},
		{name: "content import một cờ", args: []string{"content", "import", "-h"}, want: []string{"content", "import", "-h"}},
		{name: "một từ", args: []string{"issues"}, want: []string{"issues"}},
		{name: "nửa khám trong mạng", args: []string{"doctor", "-inside"}, want: []string{"doctor", "-config", cfg, "-inside"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := containerCall(tt.args, read)
			if tt.fails {
				if err == nil {
					t.Fatalf("không lỗi: %q", got.args)
				}
				return
			}
			if err != nil || !slices.Equal(got.args, tt.want) || string(got.input) != tt.input || got.mount != tt.mount {
				t.Errorf("= %q, %q, %q, %v; muốn %q, %q, %q", got.args, got.input, got.mount, err, tt.want, tt.input, tt.mount)
			}
		})
	}
}

// TestReadOnlyMount: thư mục của content import được gắn chỉ đọc theo đường dẫn thật, và mọi thứ Docker sẽ hiểu sai
// (không có, không phải thư mục, có dấu ":") bị từ chối trước khi gọi Docker (T-85).
func TestReadOnlyMount(t *testing.T) {
	t.Parallel()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	content, file, colon, link := filepath.Join(base, "noi-dung"), filepath.Join(base, "tep"), filepath.Join(base, "a:b"),
		filepath.Join(base, "lien-ket")
	for _, dir := range []string{content, colon} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(content, link); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, dir, want string
	}{
		{name: "thư mục", dir: content, want: content + ":/import:ro"},
		{name: "liên kết được giải", dir: link, want: content + ":/import:ro"},
		{name: "không có", dir: filepath.Join(base, "khong-co")},
		{name: "là tệp", dir: file},
		{name: "có dấu hai chấm", dir: colon},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := readOnlyMount(tt.dir, "/import")
			if got != tt.want || (err == nil) != (tt.want != "") {
				t.Errorf("= %q, %v; muốn %q", got, err, tt.want)
			}
			var usage *UsageError
			if err != nil && !errors.As(err, &usage) {
				t.Errorf("lỗi %v không phải UsageError", err)
			}
		})
	}
}

// TestExitCode_Rollback: quay lui hỏng thoát 2 để script và systemd phân biệt được với "bản cũ đã chạy lại".
func TestExitCode_Rollback(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		err  error
		want int
	}{
		{fmt.Errorf("%w: smoke", installer.ErrRolledBack), 1},
		{fmt.Errorf("%w: up", installer.ErrRollbackFailed), 2},
		{errors.New("khác"), 1},
		{installer.ErrDoctorYellow, 1},
		{fmt.Errorf("%w: chưa cài", installer.ErrDoctorRed), 2},
	} {
		if got := ExitCode(tt.err); got != tt.want {
			t.Errorf("ExitCode(%v) = %d, muốn %d", tt.err, got, tt.want)
		}
	}
}
