package installer

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// writeFiles ghi các tệp name → nội dung vào dir, tạo thư mục cha.
func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// tree trả đường dẫn và nội dung mọi tệp dưới dir, để bài kiểm rằng một lần từ chối không ghi gì.
func tree(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		body, err := os.ReadFile(path) //nolint:gosec // G304,G122: cây tạm của chính bài
		out = append(out, strings.TrimPrefix(path, dir)+"="+string(body))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// completeInstall là nội dung tối thiểu của một thư mục cài còn đủ khoá.
func completeInstall() map[string]string {
	files := map[string]string{}
	for _, f := range keptFiles() {
		files[f] = "x"
	}
	return files
}

// TestInstall_RefuseLostKey (ca nano 21): còn volume dữ liệu mà thư mục cài mất khoá thì dừng, kể tên từng tệp thiếu
// và hai đường đi, không sinh và không ghi gì.
func TestInstall_RefuseLostKey(t *testing.T) {
	t.Parallel()
	volumes := []string{"siem-go_kafka", "siem-go_clickhouse", "siem-go_postgres"}
	for _, tt := range []struct {
		name    string
		files   func() map[string]string
		volumes []string
		missing []string // rỗng: được đi tiếp
	}{
		{name: "xoá cả thư mục cài", files: func() map[string]string { return nil }, volumes: volumes, missing: keptFiles()},
		{name: "mất khoá bản cài", volumes: volumes, files: func() map[string]string {
			f := completeInstall()
			delete(f, "secrets/SIEM_INSTALL_KEY")
			return f
		}, missing: []string{"secrets/SIEM_INSTALL_KEY"}},
		{name: "tệp mật khẩu rỗng", volumes: volumes[2:], files: func() map[string]string {
			f := completeInstall()
			f["secrets/SINGLE_POSTGRES_PASSWORD"] = ""
			return f
		}, missing: []string{"secrets/SINGLE_POSTGRES_PASSWORD"}},
		{name: "mất CA", volumes: volumes[:1], files: func() map[string]string {
			f := completeInstall()
			delete(f, "certs/public/ca.crt")
			return f
		}, missing: []string{"certs/public/ca.crt"}},
		{name: "đủ khoá", volumes: volumes, files: completeInstall},
		{name: "volume của dự án khác", volumes: []string{"siem-go-single_postgres", "khac_kafka"}, files: func() map[string]string { return nil }},
		{name: "chưa có gì", files: func() map[string]string { return nil }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := filepath.Join(t.TempDir(), "siem-go")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			writeFiles(t, dir, tt.files())
			before := tree(t, dir)
			d := goodDocker()
			d.volumes = tt.volumes
			out, err := run(t, testOptions(dir), goodMachine(), d)
			if after := tree(t, dir); !slices.Equal(before, after) {
				t.Errorf("thư mục cài đổi: %v → %v", before, after)
			}
			if len(tt.missing) == 0 {
				if !errors.Is(err, errRestNotBuilt) {
					t.Fatalf("lỗi = %v, muốn được đi tiếp:\n%s", err, out)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "data volumes exist") {
				t.Fatalf("lỗi = %v, muốn từ chối vì mất khoá:\n%s", err, out)
			}
			for _, f := range tt.missing {
				if !strings.Contains(out, filepath.Join(dir, f)+"\n") {
					t.Errorf("không kể tệp thiếu %s:\n%s", f, out)
				}
			}
			for _, want := range append(slices.Clone(tt.volumes), "Chép các tệp trên", "docker volume rm") {
				if !strings.Contains(out, want) {
					t.Errorf("đầu ra thiếu %q:\n%s", want, out)
				}
			}
		})
	}
}

// TestInstall_RefuseScriptInstall: thư mục do deploy/single/setup.sh sinh giữ bí mật ở dạng khác; đè lên là khoá người
// dùng ở ngoài, nên lệnh từ chối cho tới khi có đường tiếp quản (ticket 48).
func TestInstall_RefuseScriptInstall(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		files  map[string]string
		refuse bool
	}{
		{name: "có secrets.env", files: map[string]string{"secrets.env": "A=1\n"}, refuse: true},
		{name: "compose.env của setup.sh", files: map[string]string{"compose.env": "# Phần của deploy/single/compose.yaml\nSINGLE_PROJECT=siem-go-single\n"}, refuse: true},
		{name: "compose.env rỗng", files: map[string]string{"compose.env": ""}, refuse: true},
		{name: "compose.env của siemctl", files: map[string]string{"compose.env": composeEnvMark + ".\nSINGLE_PROJECT=siem-go\n"}},
		{name: "thư mục trống"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFiles(t, dir, tt.files)
			before := tree(t, dir)
			out, err := run(t, testOptions(dir), goodMachine(), goodDocker())
			if tt.refuse != (err != nil && strings.Contains(err.Error(), "set up by deploy/single/setup.sh")) {
				t.Errorf("lỗi = %v, muốn từ chối = %v:\n%s", err, tt.refuse, out)
			}
			if !slices.Equal(before, tree(t, dir)) {
				t.Error("thư mục cài đã đổi")
			}
		})
	}
}
