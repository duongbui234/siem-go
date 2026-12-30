package installer

import (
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
		// Symlink (current của bản cài script) ghi bằng đích của nó.
		if e.Type()&fs.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			out = append(out, strings.TrimPrefix(path, dir)+"->"+target)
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

// installOnce chạy lệnh cài một lần trên máy và Docker giả vào dir, để bài có một thư mục cài thật.
func installOnce(t *testing.T, dir string) {
	t.Helper()
	if out, err := run(t, testOptions(dir), goodMachine(), goodDocker()); err != nil {
		t.Fatalf("lần cài đầu: %v\n%s", err, out)
	}
}

// TestInstall_RefuseLostKey (ca nano 21): còn volume dữ liệu mà thư mục cài mất khoá thì dừng, kể tên từng tệp thiếu
// và hai đường đi, không sinh và không ghi gì.
func TestInstall_RefuseLostKey(t *testing.T) {
	t.Parallel()
	volumes := []string{"siem-go_kafka", "siem-go_clickhouse", "siem-go_postgres"}
	// remove xoá các tệp khỏi thư mục cài.
	remove := func(files ...string) func(*testing.T, string) {
		return func(t *testing.T, dir string) {
			t.Helper()
			for _, f := range files {
				if err := os.RemoveAll(filepath.Join(dir, f)); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	for _, tt := range []struct {
		name    string
		damage  func(*testing.T, string)
		volumes []string
		missing []string // rỗng: được đi tiếp
	}{
		{name: "xoá cả thư mục cài", damage: remove("."), volumes: volumes, missing: keptFiles()},
		{name: "mất khoá bản cài", damage: remove("secrets/SIEM_INSTALL_KEY"), volumes: volumes, missing: []string{"secrets/SIEM_INSTALL_KEY"}},
		{name: "tệp mật khẩu rỗng", volumes: volumes[2:], damage: func(t *testing.T, dir string) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(dir, "secrets/SINGLE_POSTGRES_PASSWORD"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, missing: []string{"secrets/SINGLE_POSTGRES_PASSWORD"}},
		{name: "mất CA", damage: remove("certs/public/ca.crt"), volumes: volumes[:1], missing: []string{"certs/public/ca.crt"}},
		{name: "đủ khoá", damage: remove(), volumes: volumes},
		{name: "mất chứng chỉ lá, cấp lại được", damage: remove("certs/public/ingest.crt"), volumes: volumes},
		{name: "volume của dự án khác", damage: remove("."), volumes: []string{"siem-go-single_postgres", "khac_kafka"}},
		{name: "chưa có gì", damage: remove(".")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := filepath.Join(t.TempDir(), "siem-go")
			installOnce(t, dir)
			tt.damage(t, dir)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			before := tree(t, dir)
			d := goodDocker()
			d.volumes = slices.Clone(tt.volumes)
			out, err := run(t, testOptions(dir), goodMachine(), d)
			if len(tt.missing) == 0 {
				if err != nil {
					t.Fatalf("lỗi = %v, muốn được đi tiếp:\n%s", err, out)
				}
				return
			}
			if after := tree(t, dir); !slices.Equal(before, after) {
				t.Errorf("thư mục cài đổi: %v → %v", before, after)
			}
			if len(d.calls) != 0 {
				t.Errorf("đã chạy compose %v khi phải dừng", d.commands())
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

// defaultSettings là lựa chọn của một lần cài không cờ nào.
func defaultSettings(t *testing.T) settings {
	t.Helper()
	s, err := resolve(testOptions("/x"), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	return s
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
		{name: "compose.env của siemctl", files: map[string]string{"compose.env": string(defaultSettings(t).record())}},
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
			if tt.refuse && !slices.Equal(before, tree(t, dir)) {
				t.Error("thư mục cài đã đổi")
			}
		})
	}
}
