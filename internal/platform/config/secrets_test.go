package config_test

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// secretDir tạo một thư mục tạm với các tệp cho trước, như Compose đặt ở /run/secrets, và trả đường dẫn.
func secretDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o400); err != nil {
			t.Fatalf("ghi tệp bí mật %s: %v", name, err)
		}
	}
	return dir
}

// TestWithSecretFiles_T11: tệp SIEM_* thành biến cùng tên, bỏ đúng một dấu xuống dòng; tệp khác bị bỏ
// qua; không khai thư mục thì env đi qua nguyên vẹn.
func TestWithSecretFiles_T11(t *testing.T) {
	t.Parallel()
	dir := secretDir(t, map[string]string{ //nolint:gosec // G101: giá trị giả của bài thử
		"SIEM_API_TOKEN":                "abc\n",
		"SIEM_JOBS_CLICKHOUSE_PASSWORD": "co hai xuong dong\n\n",
		"SIEM_POSTGRES_DSN":             "co=dau=bang",
		"SIEM_SINK_CLICKHOUSE_PASSWORD": "crlf\r\n",
		"ingest.key":                    "-----BEGIN…",
	})
	tests := []struct {
		name string
		env  []string
		want []string
	}{
		{name: "không khai thư mục", env: []string{"SIEM_API_TOKEN=x", "HOME=/"}, want: []string{"SIEM_API_TOKEN=x", "HOME=/"}},
		{name: "khai rỗng", env: []string{"SIEM_SECRETS_DIR="}, want: []string{"SIEM_SECRETS_DIR="}},
		{
			name: "đọc mọi tệp SIEM_*",
			env:  []string{"HOME=/", "SIEM_SECRETS_DIR=" + dir},
			want: []string{
				"HOME=/", "SIEM_SECRETS_DIR=" + dir,
				"SIEM_API_TOKEN=abc", "SIEM_JOBS_CLICKHOUSE_PASSWORD=co hai xuong dong\n",
				"SIEM_POSTGRES_DSN=co=dau=bang", "SIEM_SINK_CLICKHOUSE_PASSWORD=crlf",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// Còn chỗ trống sau env: append thẳng vào đó là ghi bí mật vào mảng của người gọi.
			env := slices.Grow(slices.Clone(tt.env), 8)
			got, err := config.WithSecretFiles(env)
			if err != nil {
				t.Fatalf("WithSecretFiles() lỗi = %v, muốn nil", err)
			}
			if spare := env[len(env):cap(env)]; slices.ContainsFunc(spare, func(s string) bool { return s != "" }) {
				t.Error("WithSecretFiles() ghi vào mảng của người gọi, muốn trả một mảng khác")
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("WithSecretFiles() (-muốn +nhận):\n%s", diff)
			}
			if unknown := config.UnknownEnv(got); len(unknown) > 0 {
				t.Errorf("UnknownEnv() = %q, muốn không kể biến nào", unknown)
			}
		})
	}
}

// TestWithSecretFiles_Rejects: mọi chỗ mập mờ là lỗi nêu tên, và không lỗi nào mang giá trị bí mật.
func TestWithSecretFiles_Rejects(t *testing.T) {
	t.Parallel()
	const canary = "gia-tri-bi-mat"
	both := secretDir(t, map[string]string{"SIEM_API_TOKEN": canary, "SIEM_POSTGRES_DSN": canary})
	big := secretDir(t, map[string]string{"SIEM_API_TOKEN": canary + strings.Repeat("a", 16<<10)})
	isDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(isDir, "SIEM_API_TOKEN"), 0o700); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		env  []string
		want []string // mọi đoạn phải có trong lỗi
	}{
		{name: "thư mục không có", env: []string{"SIEM_SECRETS_DIR=/khong/co"}, want: []string{"SIEM_SECRETS_DIR", "/khong/co"}},
		{
			name: "hai biến có ở cả hai nơi, nêu hết một lượt",
			env:  []string{"SIEM_API_TOKEN=" + canary, "SIEM_POSTGRES_DSN=" + canary, "SIEM_SECRETS_DIR=" + both},
			want: []string{"SIEM_API_TOKEN is set both", "SIEM_POSTGRES_DSN is set both"},
		},
		{name: "tệp quá to", env: []string{"SIEM_SECRETS_DIR=" + big}, want: []string{"SIEM_API_TOKEN", "want at most 16384"}},
		{name: "tên là một thư mục", env: []string{"SIEM_SECRETS_DIR=" + isDir}, want: []string{"SIEM_API_TOKEN", "is a directory"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := config.WithSecretFiles(tt.env)
			if err == nil {
				t.Fatalf("WithSecretFiles() = %q, muốn lỗi", got)
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("lỗi %q, muốn nêu %q", err, w)
				}
			}
			if strings.Contains(err.Error(), canary) {
				t.Errorf("lỗi %q mang giá trị bí mật", err)
			}
		})
	}
}

// secretKeys trả khoá koanf của mọi trường logging.Secret nằm trong t, một struct cấu hình, kể cả ở struct
// con; prefix là khoá của t kèm dấu chấm, rỗng ở gốc.
func secretKeys(t reflect.Type, prefix string) []string {
	var keys []string
	for f := range t.Fields() {
		key := prefix + f.Tag.Get("koanf")
		switch {
		case f.Type == reflect.TypeFor[logging.Secret]():
			keys = append(keys, key)
		case f.Type.Kind() == reflect.Struct:
			keys = append(keys, secretKeys(f.Type, key+".")...)
		}
	}
	return keys
}

// TestLoad_PublicSecretsRefused_T11: bản cài không phải lab mà cầm mật khẩu có sẵn trong repo thì không
// khởi động, lỗi nêu mọi khoá sai một lượt; lab thì vẫn chạy bằng chính các giá trị đó.
func TestLoad_PublicSecretsRefused_T11(t *testing.T) {
	t.Parallel()
	lab := []string{
		"SIEM_INSTALL_KEY=" + strings.Repeat("1ab0", 16),
		"SIEM_POSTGRES_DSN=postgres://siem_app:lab-only-postgres@localhost:5433/siem",
		"SIEM_API_POSTGRES_DSN=postgres://siem_app:lab-only-postgres@localhost:5433/siem",
		"SIEM_API_TOKEN=lab-only-alert-api-token-0123456789",
		"SIEM_API_CLICKHOUSE_PASSWORD=lab-only-clickhouse",
		"SIEM_PROBE_TOKEN=lab-only-alert-api-token-0123456789",
		"SIEM_NOTIFY_HEARTBEAT_URL=https://vi-du.test/lab-only-alert-api-token-0123456789",
		"SIEM_SINK_CLICKHOUSE_PASSWORD=lab-only-clickhouse",
		"SIEM_JOBS_CLICKHOUSE_PASSWORD=lab-only-clickhouse",
		"SIEM_JOBS_LOOKUP_CLICKHOUSE_PASSWORD=lab-only-clickhouse",
		"SIEM_JOBS_LOOKUP_SOURCE_PASSWORD=lab-only-clickhouse",
		"SIEM_ARCHIVE_ACCESS_KEY=lab-only-s3-jobs",
		"SIEM_ARCHIVE_SECRET_KEY=lab-only-s3-jobs",
		"SIEM_RECOVERY_ACCESS_KEY=lab-only-s3-recovery",
		"SIEM_RECOVERY_SECRET_KEY=lab-only-s3-recovery",
		"SIEM_RECOVERY_IDENTITY=AGE-SECRET-KEY-13X5SEJ8TG2QPVFN83V9UVZS8P88EY46WDXXK2KJ0TUD58N4NSPEQ8JGJ96",
	}
	// Hỏi chính Config: thêm một trường bí mật mà quên so nó thì bài này đỏ.
	keys := secretKeys(reflect.TypeFor[config.Config](), "")
	if len(keys) != len(lab) {
		t.Fatalf("Config có %d khoá bí mật %q, bài này mới đặt %d: thêm biến của khoá mới vào lab", len(keys), keys, len(lab))
	}
	tests := []struct {
		profile string
		refused bool
	}{{"lab", false}, {"", false}, {"single", true}, {"cluster", true}}
	for _, tt := range tests {
		t.Run("kiểu cài "+tt.profile, func(t *testing.T) {
			t.Parallel()
			_, err := config.Load(append([]string{"SIEM_INSTALL_PROFILE=" + tt.profile, "SIEM_PROBE_URL=https://localhost/ingest"}, lab...), "")
			if !tt.refused {
				if err != nil {
					t.Fatalf("Load() lỗi = %v, muốn nil", err)
				}
				return
			}
			if err == nil {
				t.Fatal("Load() = nil, muốn từ chối bí mật đã công khai")
			}
			for _, k := range keys {
				if !strings.Contains(err.Error(), k+": holds a secret published") {
					t.Errorf("Load() lỗi = %q, muốn nêu %s", err, k)
				}
			}
			if strings.Contains(err.Error(), "lab-only") {
				t.Errorf("Load() lỗi = %q in ra chính bí mật", err)
			}
		})
	}
	if _, err := config.Load([]string{"SIEM_INSTALL_PROFILE=single", "SIEM_API_TOKEN=" + strings.Repeat("ab", 20)}, ""); err != nil {
		t.Errorf("Load() với token riêng lỗi = %v, muốn nil", err)
	}
}
