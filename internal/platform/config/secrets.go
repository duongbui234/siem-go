package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	repoconfig "github.com/duongbui234/siem-go/config"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// EnvSecretsDir trỏ tới thư mục chứa bí mật dạng tệp: tệp SIEM_API_POSTGRES_DSN giữ giá trị của biến
// SIEM_API_POSTGRES_DSN. Trống thì mọi bí mật đi bằng biến môi trường như trước.
const EnvSecretsDir = "SIEM_SECRETS_DIR" //nolint:gosec // G101: tên biến môi trường, không phải bí mật

// maxSecretFile là trần một tệp bí mật, byte. Bí mật thật chỉ vài trăm byte; to hơn nghĩa là trỏ nhầm
// thư mục.
const maxSecretFile = 16 << 10

// WithSecretFiles trả env cộng thêm một dòng "TÊN=giá trị" cho mỗi tệp SIEM_* trong thư mục mà
// SIEM_SECRETS_DIR chỉ tới; biến đó trống thì trả nguyên env. siem-go và siemctl gọi nó một lần, trước
// Load, nên phần còn lại của chương trình không biết bí mật tới từ đâu.
//
// Vì sao cần: `docker inspect` in ra mọi biến môi trường của container, và mọi tiến trình con thừa hưởng
// chúng. Tệp thì chỉ tài khoản chạy tiến trình đọc được (T-11). Tên tệp trùng tên biến, nên một biến là
// đủ cho mọi bí mật, và thư mục bí mật của Docker, Kubernetes hay systemd đều dùng được ngay.
//
// Bỏ một dấu xuống dòng ở cuối tệp, vì trình soạn thảo nào cũng thêm nó. Tệp không mang tên SIEM_* bị bỏ
// qua: thư mục đó còn giữ khoá TLS. Lỗi khi không đọc được, tệp quá to, hay một tên có ở cả hai nơi:
// chọn im lặng một bên là chạy bằng mật khẩu mà người vận hành không ngờ tới. Lỗi nêu tên, không bao giờ
// nêu giá trị.
func WithSecretFiles(env []string) ([]string, error) {
	dir := ""
	inEnv := map[string]bool{}
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		inEnv[name] = true
		if name == EnvSecretsDir {
			dir = value
		}
	}
	if dir == "" {
		return env, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", EnvSecretsDir, err)
	}
	out := append([]string(nil), env...) // không ghi vào mảng của người gọi
	var errs []error
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "SIEM_") {
			continue
		}
		if inEnv[name] {
			errs = append(errs, fmt.Errorf("%s is set both in the environment and in %s", name, dir))
			continue
		}
		value, err := readSecretFile(filepath.Join(dir, name))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, name+"="+value)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return out, nil
}

// readSecretFile đọc một tệp bí mật, tối đa maxSecretFile byte, và bỏ một dấu xuống dòng ở cuối. Hỏi cỡ
// trước khi đọc, để thư mục trỏ nhầm không kéo một tệp lớn vào bộ nhớ.
func readSecretFile(path string) (string, error) {
	info, err := os.Stat(path) // theo liên kết: Kubernetes đặt bí mật dưới dạng liên kết
	if err != nil {
		return "", fmt.Errorf("read secret: %w", err)
	}
	if info.Size() > maxSecretFile {
		return "", fmt.Errorf("read secret %s: %d bytes, want at most %d", path, info.Size(), maxSecretFile)
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: thư mục do người vận hành khai
	if err != nil {
		return "", fmt.Errorf("read secret: %w", err)
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r"), nil
}

// OIDCSecret đọc client secret từ tệp oidc.client_secret_file, bỏ một dấu xuống dòng ở cuối. Chỉ target api gọi nó:
// siemctl đọc cùng tệp cấu hình mà không được đòi bí mật này. Lỗi khi không đọc được, tệp rỗng, hay tệp giữ một giá trị
// công khai trong repo mà kiểu cài không phải lab. Lỗi không bao giờ nêu giá trị.
func (c Config) OIDCSecret() (logging.Secret, error) {
	value, err := readSecretFile(c.OIDC.ClientSecretFile)
	if err != nil {
		return "", fmt.Errorf("oidc.client_secret_file: %w", err)
	}
	if value == "" {
		return "", fmt.Errorf("oidc.client_secret_file %s: empty", c.OIDC.ClientSecretFile)
	}
	if c.Install.Profile != install.Lab && isPublicSecret(value) {
		return "", errors.New("oidc.client_secret_file: holds a secret published in this repository, which only install.profile=lab may use")
	}
	return logging.Secret(value), nil
}

// isPublicSecret cho biết value có chứa một giá trị đã công khai trong repo không. So bằng Contains chứ không bằng dấu
// bằng vì mật khẩu PostgreSQL nằm giữa một DSN.
func isPublicSecret(value string) bool {
	for _, public := range repoconfig.PublicSecrets() {
		if strings.Contains(value, public) {
			return true
		}
	}
	return false
}

// publicSecrets trả một lỗi cho mỗi bí mật của c chứa một giá trị đã công khai trong repo, khi kiểu cài
// không phải lab. Kiểu cài để trống thì chưa biết là bản nào, nên cho qua; MissingInstall chặn ca đó.
//
// Hay gặp nhất: shell còn giữ biến của `make lab-env` rồi dựng bản cài thật trong cùng shell.
func (c Config) publicSecrets() []error {
	if c.Install.Profile == "" || c.Install.Profile == install.Lab {
		return nil
	}
	var errs []error
	for _, s := range []struct {
		key   string
		value logging.Secret
	}{
		{"install.key", c.Install.Key},
		{"postgres.dsn", c.Postgres.DSN},
		{"api.postgres_dsn", c.API.PostgresDSN},
		{"api.token", c.API.Token},
		{"api.clickhouse_password", c.API.ClickHousePassword},
		{"probe.token", c.Probe.Token},
		{"notify.heartbeat_url", c.Notify.HeartbeatURL},
		{"sink.clickhouse_password", c.Sink.ClickHousePassword},
		{"jobs.clickhouse_password", c.Jobs.ClickHousePassword},
		{"jobs.lookup_clickhouse_password", c.Jobs.LookupClickHousePassword},
		{"jobs.lookup_source_password", c.Jobs.LookupSourcePassword},
		{"archive.access_key", c.Archive.AccessKey},
		{"archive.secret_key", c.Archive.SecretKey},
		{"recovery.access_key", c.Recovery.AccessKey},
		{"recovery.secret_key", c.Recovery.SecretKey},
		{"recovery.identity", c.Recovery.Identity},
	} {
		if isPublicSecret(s.value.Reveal()) {
			errs = append(errs, fmt.Errorf("%s: holds a secret published in this repository, which only install.profile=lab may use", s.key))
		}
	}
	return errs
}
