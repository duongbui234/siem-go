package atomicfile_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/duongbui234/siem-go/internal/platform/atomicfile"
)

// entries trả tên mọi thứ trong dir, để bài kiểm rằng không còn tệp tạm sót lại.
func entries(t *testing.T, dir string) []string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(list))
	for _, e := range list {
		names = append(names, e.Name())
	}
	return names
}

// Ghi tạo mới hay đè lên tệp cũ, đúng quyền đã đòi (không bị umask cắt), và không để lại tệp tạm.
func TestWrite(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		perm fs.FileMode
		old  string // nội dung sẵn có; rỗng: chưa có tệp
	}{
		{name: "tệp mới", perm: 0o600},
		{name: "đè tệp cũ, cho mọi người đọc", perm: 0o644, old: "cũ dài hơn nội dung mới rất nhiều"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := filepath.Join(dir, "blocked")
			if tt.old != "" {
				if err := os.WriteFile(path, []byte(tt.old), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := atomicfile.Write(path, []byte("mới\n"), tt.perm); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(path) //nolint:gosec // G304: tệp bài vừa ghi trong thư mục tạm
			if err != nil || string(got) != "mới\n" {
				t.Errorf("đọc lại = %q, %v; muốn \"mới\\n\"", got, err)
			}
			info, err := os.Stat(path)
			if err != nil || info.Mode().Perm() != tt.perm {
				t.Errorf("quyền = %v, %v; muốn %v", info.Mode().Perm(), err, tt.perm)
			}
			if names := entries(t, dir); len(names) != 1 {
				t.Errorf("thư mục còn %v, muốn chỉ blocked", names)
			}
		})
	}
}

// Đổi tên hỏng (đích là một thư mục) thì trả lỗi, giữ nguyên đích và dọn tệp tạm.
func TestWrite_RenameFails(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "blocked")
	if err := os.MkdirAll(filepath.Join(path, "con"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := atomicfile.Write(path, []byte("x"), 0o600); err == nil {
		t.Fatal("Write lên một thư mục = nil, muốn lỗi")
	}
	if names := entries(t, dir); len(names) != 1 || names[0] != "blocked" {
		t.Errorf("thư mục còn %v, muốn chỉ blocked", names)
	}
}

// Thư mục chưa có thì lỗi, không tự tạo: người gọi quyết thư mục nào được phép có.
func TestWrite_NoDirectory(t *testing.T) {
	t.Parallel()
	if err := atomicfile.Write(filepath.Join(t.TempDir(), "khong-co", "f"), []byte("x"), 0o600); err == nil {
		t.Fatal("Write vào thư mục chưa có = nil, muốn lỗi")
	}
}

// WriteFrom: fill đọc lại được tệp tạm trước khi đổi tên; fill từ chối thì tệp cũ nguyên vẹn và không còn tệp tạm.
func TestWriteFrom(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "city.mmdb")
	fill := func(content string, verdict error) func(*os.File) error {
		return func(tmp *os.File) error {
			if _, err := tmp.WriteString(content); err != nil {
				return err
			}
			got, err := os.ReadFile(tmp.Name())
			if err != nil || string(got) != content {
				t.Errorf("đọc tệp tạm = %q, %v; muốn %q", got, err, content)
			}
			return verdict
		}
	}
	if err := atomicfile.WriteFrom(path, 0o600, fill("cũ", nil)); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("không đạt")
	if err := atomicfile.WriteFrom(path, 0o600, fill("mới", refused)); !errors.Is(err, refused) {
		t.Fatalf("WriteFrom = %v, muốn lỗi của fill", err)
	}
	got, err := os.ReadFile(path) //nolint:gosec // G304: tệp bài vừa ghi trong thư mục tạm
	if err != nil || string(got) != "cũ" {
		t.Errorf("đọc lại = %q, %v; muốn tệp cũ", got, err)
	}
	if names := entries(t, dir); len(names) != 1 {
		t.Errorf("thư mục còn %v, muốn chỉ city.mmdb", names)
	}
}
