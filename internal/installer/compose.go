package installer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
)

// Đường đi của bí mật tới container (LLD 11b mục 3.7): bộ cài đặt chúng vào môi trường của tiến trình
// `docker compose`, và compose.yaml khai `secrets: {environment: …}` để đưa từng cái vào đúng container dưới dạng
// tệp. Không bí mật nào nằm trên dòng lệnh, trong compose.yaml, compose.env, hay trong `docker inspect`.

// optionalSecrets là những biến compose.yaml đòi nhưng bản cài này chưa dùng: phải có mặt, để trống thì Compose không
// tạo tệp bí mật nào.
var optionalSecrets = []string{
	"SINGLE_PGBACKREST_CONF",
	"SIEM_ARCHIVE_SECRET_KEY",
	"SIEM_NOTIFY_HEARTBEAT_URL",
	"SINGLE_LAPTOP_TOKEN",
	"SINGLE_LAPTOP_SSH_TOKEN",
	"SINGLE_LOGGEN_TOKEN",
}

// smokeTokenName là tệp trong secrets/ giữ token của nguồn smoke. Chưa có thì bản cài chưa có sự kiện thử.
const smokeTokenName = "SINGLE_SMOKE_TOKEN"

// composeEnvironment dựng môi trường của `docker compose` cho bản cài ở dir. Mọi biến SIEM_*, SINGLE_*, COMPOSE_*
// của người chạy bị bỏ trước: Compose cho biến của shell thắng tệp, và một shell đang giữ mật khẩu của lab sẽ lọt
// vào bản cài thật mà không ai thấy. Giữ lại đúng một: SIEM_API_KEY, khoá của người gõ `siemctl query`.
func composeEnvironment(base []string, dir string, s settings) ([]string, error) {
	var env []string
	apiKey, operator, login := "", "", ""
	for _, kv := range base {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch k {
		case "SIEM_API_KEY":
			apiKey = v
		case "SUDO_USER":
			operator = v
		case "USER":
			login = v
		}
		if strings.HasPrefix(k, "SIEM_") || strings.HasPrefix(k, "SINGLE_") || strings.HasPrefix(k, "COMPOSE_") {
			continue
		}
		env = append(env, kv)
	}
	// Kiểm toán ghi ai gõ lệnh. Trong container chỉ có người dùng "nonroot" của image.
	if operator == "" {
		operator = login
	}
	if operator == "" {
		if u, err := user.Current(); err == nil {
			operator = u.Username
		}
	}

	secrets := map[string]string{}
	for _, spec := range secretSpecs {
		v, err := readSecret(dir, spec.name)
		if err != nil {
			return nil, err
		}
		secrets[spec.name] = v
	}
	ingestKey, err := os.ReadFile(filepath.Join(dir, leafKeyFile)) //nolint:gosec // G304: khoá của chính bản cài
	if err != nil {
		return nil, fmt.Errorf("read the server key: %w", err)
	}
	smoke, err := os.ReadFile(filepath.Join(dir, "secrets", smokeTokenName)) //nolint:gosec // G304: như trên
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read the smoke token: %w", err)
	}

	// set thêm một biến vào môi trường.
	set := func(k, v string) { env = append(env, k+"="+v) }
	// dsn soạn địa chỉ PostgreSQL của một role. Mật khẩu chỉ gồm chữ số hex nên không phải mã hoá.
	dsn := func(role, password string) string {
		return fmt.Sprintf("postgres://%s:%s@127.0.0.1:%d/siem?sslmode=disable", role, password, portPostgres+s.offset)
	}
	for _, name := range []string{
		"SIEM_CLICKHOUSE_ADMIN_PASSWORD", "SINGLE_POSTGRES_PASSWORD", "SIEM_INSTALL_KEY",
		"SIEM_PASSWORD_SIEM_WRITER", "SIEM_PASSWORD_SIEM_READER", "SIEM_PASSWORD_SIEM_APP",
		"SIEM_PASSWORD_SIEM_API", "SIEM_PASSWORD_SIEM_SEARCH",
		"SIEM_PASSWORD_SIEM_LOOKUP_SOURCE", "SIEM_PASSWORD_SIEM_LOOKUP_WRITER",
	} {
		set(name, secrets[name])
	}
	// Biến của target là cùng mật khẩu với tài khoản nó dùng, không cất bản thứ hai.
	set("SIEM_JOBS_LOOKUP_CLICKHOUSE_PASSWORD", secrets["SIEM_PASSWORD_SIEM_LOOKUP_WRITER"])
	set("SIEM_JOBS_LOOKUP_SOURCE_PASSWORD", secrets["SIEM_PASSWORD_SIEM_LOOKUP_SOURCE"])
	set("SIEM_SINK_CLICKHOUSE_PASSWORD", secrets["SIEM_PASSWORD_SIEM_WRITER"])
	set("SIEM_JOBS_CLICKHOUSE_PASSWORD", secrets["SIEM_PASSWORD_SIEM_READER"])
	set("SIEM_API_CLICKHOUSE_PASSWORD", secrets["SIEM_PASSWORD_SIEM_SEARCH"])
	set("SIEM_POSTGRES_ADMIN_DSN", dsn("siem_admin", secrets["SINGLE_POSTGRES_PASSWORD"]))
	set("SIEM_POSTGRES_DSN", dsn("siem_app", secrets["SIEM_PASSWORD_SIEM_APP"]))
	set("SIEM_API_POSTGRES_DSN", dsn("siem_api", secrets["SIEM_PASSWORD_SIEM_API"]))
	set("SINGLE_INGEST_KEY", string(ingestKey))
	set(smokeTokenName, strings.TrimSpace(string(smoke)))
	set("SINGLE_API_KEY", apiKey)
	for _, name := range optionalSecrets {
		set(name, "")
	}
	set("SINGLE_ARCHIVE_MODE", "off")
	set("SINGLE_BACKUP_REV", "off")
	set("SINGLE_DIR", dir)
	set("SINGLE_OPERATOR", operator)
	// Mọi giá trị mà compose.yaml có mặc định đều đặt tường minh: mặc định của tệp đó là của bản cài bằng script (tên
	// dự án, dải mạng, cổng), và rơi về đó là đụng vào bản đang chạy hằng ngày.
	set(keyProject, s.project)
	set(keyImage, s.image)
	set(keyPostgresImage, s.postgresImage)
	set(keySubnet, s.subnet)
	set(keyIngestPort, fmt.Sprint(portIngest+s.offset))
	set(keyPostgresPort, fmt.Sprint(portPostgres+s.offset))
	set(keyClickHouseHTTP, fmt.Sprint(portClickHouseHTTP+s.offset))
	set(keyClickHouse, fmt.Sprint(portClickHouse+s.offset))
	return env, nil
}

// composeArgs đặt trước lệnh của người gọi ba thứ chỉ ra đúng bản cài: tên dự án, tệp Compose và compose.env. Tên dự
// án đi tường minh bằng -p, không trông vào biến: thiếu nó thì compose.yaml mặc định tên của bản cài bằng script.
func composeArgs(dir, project string, args ...string) []string {
	return append([]string{
		"-p", project,
		"-f", filepath.Join(dir, "stack", "single", "compose.yaml"),
		"--env-file", filepath.Join(dir, "compose.env"),
	}, args...)
}

// compose chạy một lệnh Compose của bản cài đang dựng; đầu ra của nó đi vào stdout, lời tiến độ và lỗi đi vào out.
// Chặn tới khi lệnh xong hay ctx huỷ.
func (in *Installer) compose(ctx context.Context, stdout io.Writer, args ...string) error {
	return in.composeTo(ctx, stdout, in.out, args...)
}

// composeTo như compose nhưng người gọi chọn cả nơi nhận stderr.
func (in *Installer) composeTo(ctx context.Context, stdout, stderr io.Writer, args ...string) error {
	env, err := composeEnvironment(in.env, in.dir, in.set)
	if err != nil {
		return err
	}
	if err := in.at("compose " + strings.Join(args, " ")); err != nil {
		return err
	}
	return in.docker.Compose(ctx, Call{Args: composeArgs(in.dir, in.set.project, args...), Env: env, Stdout: stdout, Stderr: stderr})
}

// Passthrough là `siemctl compose …`: chạy đúng lệnh Compose người vận hành gõ trên bản cài ở dir, với tệp, biến và
// bí mật của nó. Đó là đường chạy lệnh quản trị: `compose run --rm siemctl …`. Không ghi tệp nào. env là môi trường
// của người gõ; stdin, out, errOut nối thẳng vào docker để lệnh hỏi mật khẩu được.
func Passthrough(ctx context.Context, dir string, args, env []string, docker Docker, stdin io.Reader, out, errOut io.Writer) error {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	rec, err := readRecord(dir)
	if err != nil {
		return err
	}
	if rec == nil {
		return fmt.Errorf("no installation in %s; run siemctl install first, or point -dir at it", dir)
	}
	s, err := resolve(Options{}, rec, false)
	if err != nil {
		return err
	}
	composeEnv, err := composeEnvironment(env, dir, s)
	if err != nil {
		return err
	}
	return docker.Compose(ctx, Call{Args: composeArgs(dir, s.project, args...), Env: composeEnv, Stdin: stdin, Stdout: out, Stderr: errOut})
}
