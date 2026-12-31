package installer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

// optionalSecrets là những biến compose.yaml đòi mà bản cài có thể chưa dùng: phải có mặt, để trống thì Compose không
// tạo tệp bí mật nào. Có tệp cùng tên trong secrets/ (tiếp quản từ bản cài script, hay người vận hành tự khai) thì lấy
// từ đó.
var optionalSecrets = []string{
	"SIEM_ARCHIVE_SECRET_KEY",
	"SIEM_NOTIFY_HEARTBEAT_URL",
	"SINGLE_LAPTOP_TOKEN",
	"SINGLE_LAPTOP_SSH_TOKEN",
	"SINGLE_LOGGEN_TOKEN",
}

// smokeTokenName là tệp trong secrets/ giữ token của nguồn smoke. Chưa có thì bản cài chưa có sự kiện thử. Tệp có mà
// rỗng nghĩa là người vận hành đã tắt sự kiện thử (bản cài script cho phép điều đó).
const smokeTokenName = "SINGLE_SMOKE_TOKEN"

// pgBackRestFile là cấu hình sao lưu PostgreSQL ra ngoài máy. Có nó là bật sao lưu, như deploy/single/compose.sh.
const pgBackRestFile = "pgbackrest.conf"

// optionalFile đọc một tệp mà bản cài có thể chưa có: rỗng khi không có tệp. Lỗi khác "không có" thì trả lỗi, vì đoán
// là rỗng sẽ bật bản cài lên thiếu một bí mật.
func optionalFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: tệp của chính bản cài, tên do mã này đặt
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

// pgBackRestEnv trả ba biến sao lưu mà compose.yaml đọc. Nội dung bỏ dấu xuống dòng cuối như `$(cat …)` của compose.sh,
// còn nhãn SINGLE_BACKUP_REV là 12 ký tự đầu của SHA-256 cả tệp, để bản tiếp quản không bị Compose coi là đổi cấu hình
// sao lưu.
func pgBackRestEnv(dir string) (conf, mode, rev string, err error) {
	data, err := optionalFile(filepath.Join(dir, pgBackRestFile))
	if err != nil {
		return "", "", "", fmt.Errorf("read %s: %w (run as the user who installed)", pgBackRestFile, err)
	}
	if data == nil {
		return "", "off", "off", nil
	}
	sum := sha256.Sum256(data)
	return strings.TrimRight(string(data), "\n"), "on", hex.EncodeToString(sum[:])[:12], nil
}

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
	optional := map[string]string{}
	for _, name := range optionalSecrets {
		v, err := optionalFile(filepath.Join(dir, "secrets", name))
		if err != nil {
			return nil, fmt.Errorf("read secret %s: %w (run as the user who installed)", name, err)
		}
		optional[name] = strings.TrimSpace(string(v))
	}
	conf, archiveMode, backupRev, err := pgBackRestEnv(dir)
	if err != nil {
		return nil, err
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
		return postgresDSN(role, password, s.listen.postgres)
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
	// Bản thật không bao giờ đưa token của loggen cho Compose, kể cả khi secrets/ còn giữ nó từ bản cài bằng script: ai
	// đó bật profile demo bằng tay thì loggen cũng không gửi được gì vào (T-88).
	if !s.demo() {
		optional["SINGLE_LOGGEN_TOKEN"] = ""
	}
	for _, name := range optionalSecrets {
		set(name, optional[name])
	}
	set("SINGLE_PGBACKREST_CONF", conf)
	set("SINGLE_ARCHIVE_MODE", archiveMode)
	set("SINGLE_BACKUP_REV", backupRev)
	set("SINGLE_DIR", dir)
	set("SINGLE_OPERATOR", operator)
	// Mọi giá trị mà compose.yaml có mặc định đều đặt tường minh: mặc định của tệp đó là của bản cài bằng script (tên
	// dự án, dải mạng, cổng), và rơi về đó là đụng vào bản đang chạy hằng ngày.
	set(keyProject, s.project)
	set(keyImage, s.image)
	set(keyPostgresImage, s.postgresImage)
	set(keySubnet, s.subnet)
	set(keyIngestPort, fmt.Sprint(s.listen.ingest))
	set(keyPostgresPort, fmt.Sprint(s.listen.postgres))
	set(keyClickHouseHTTP, fmt.Sprint(s.listen.clickhouseHTTP))
	set(keyClickHouse, fmt.Sprint(s.listen.clickhouse))
	return env, nil
}

// postgresDSN soạn địa chỉ PostgreSQL của một role trên loopback, đúng dạng mà deploy/single/setup.sh ghi: tiếp quản
// so hai chuỗi để biết người vận hành có sửa tay không.
func postgresDSN(role, password string, port int) string {
	return fmt.Sprintf("postgres://%s:%s@127.0.0.1:%d/siem?sslmode=disable", role, password, port)
}

// composeStack là một cách chạy `docker compose` cho một bản cài: tệp nào, biến nào, môi trường nào. Bản cài của
// siemctl dùng stack/, còn tiếp quản phải chạy được cả stack cũ của script để quay lui.
type composeStack struct {
	project  string
	files    []string // -f, theo thứ tự
	envFiles []string // --env-file
	profiles []string // --profile; rỗng thì theo COMPOSE_PROFILES của tệp biến
	env      func() ([]string, error)
}

// args đặt các cờ chỉ ra đúng bản cài trước lệnh của người gọi. Tên dự án đi tường minh bằng -p, không trông vào biến:
// thiếu nó thì compose.yaml mặc định tên của bản cài bằng script.
func (c composeStack) args(args ...string) []string {
	out := []string{"-p", c.project}
	for _, f := range c.files {
		out = append(out, "-f", f)
	}
	for _, f := range c.envFiles {
		out = append(out, "--env-file", f)
	}
	for _, p := range c.profiles {
		out = append(out, "--profile", p)
	}
	return append(out, args...)
}

// composeFile là tệp Compose trong một thư mục stack của bản cài, ví dụ stack hay stack.new.
func composeFile(dir, stack string) string {
	return filepath.Join(dir, stack, "single", "compose.yaml")
}

// ownStack là cách chạy Compose của bản cài do siemctl quản, với lựa chọn s và tệp trong thư mục stack.
func ownStack(base []string, dir string, s settings, stack string) composeStack {
	return composeStack{
		project:  s.project,
		files:    []string{composeFile(dir, stack)},
		envFiles: []string{filepath.Join(dir, "compose.env")},
		env:      func() ([]string, error) { return composeEnvironment(base, dir, s) },
	}
}

// compose chạy một lệnh Compose của bản cài đang dựng; đầu ra của nó đi vào stdout, lời tiến độ và lỗi đi vào out.
// Chặn tới khi lệnh xong hay ctx huỷ.
func (in *Installer) compose(ctx context.Context, stdout io.Writer, args ...string) error {
	return in.composeTo(ctx, stdout, in.out, args...)
}

// composeTo như compose nhưng người gọi chọn cả nơi nhận stderr.
func (in *Installer) composeTo(ctx context.Context, stdout, stderr io.Writer, args ...string) error {
	return in.runCompose(ctx, ownStack(in.env, in.dir, in.set, "stack"), stackCall{stdout: stdout, stderr: stderr}, args...)
}

// stackCall là đường vào, đường ra và biến thêm của một lệnh Compose.
type stackCall struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	// extraEnv thắng mọi biến cùng tên: os/exec lấy lần khai cuối.
	extraEnv []string
}

// runCompose chạy args trên stack c. Môi trường dựng lại từ tệp mỗi lần, nên bí mật vừa sinh đi vào ngay lệnh sau.
func (in *Installer) runCompose(ctx context.Context, c composeStack, call stackCall, args ...string) error {
	env, err := c.env()
	if err != nil {
		return err
	}
	if err := in.at("compose " + strings.Join(args, " ")); err != nil {
		return err
	}
	stderr := call.stderr
	if stderr == nil {
		stderr = in.out
	}
	return in.docker.Compose(ctx, Call{
		Args: c.args(args...), Env: append(env, call.extraEnv...), Stdin: call.stdin, Stdout: call.stdout, Stderr: stderr,
	})
}

// Passthrough là `siemctl compose …`: chạy đúng lệnh Compose người vận hành gõ trên bản cài ở dir, với tệp, biến và
// bí mật của nó. Đó là đường chạy lệnh quản trị: `compose run --rm siemctl …`. Không ghi tệp nào. env là môi trường
// của người gõ; stdin, out, errOut nối thẳng vào docker để lệnh hỏi mật khẩu được.
func Passthrough(ctx context.Context, dir string, args, env []string, docker Docker, stdin io.Reader, out, errOut io.Writer) error {
	dir, s, err := loadInstalled(dir)
	if err != nil {
		return err
	}
	composeEnv, err := composeEnvironment(env, dir, s)
	if err != nil {
		return err
	}
	c := ownStack(env, dir, s, "stack")
	return docker.Compose(ctx, Call{Args: c.args(args...), Env: composeEnv, Stdin: stdin, Stdout: out, Stderr: errOut})
}

// loadInstalled đọc lựa chọn đã ghi của bản cài ở dir, cho các lệnh chạy trên bản cài đang có. Lỗi nói cách sửa khi dir
// chưa là bản cài của siemctl.
func loadInstalled(dir string) (string, settings, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", settings{}, err
	}
	script, err := scriptInstall(dir)
	if err != nil {
		return "", settings{}, err
	}
	if script {
		return "", settings{}, fmt.Errorf("%s was set up by deploy/single/setup.sh; take it over first: siemctl install -dir %s -adopt", dir, dir)
	}
	rec, err := readRecord(dir)
	if err != nil {
		return "", settings{}, err
	}
	if rec == nil {
		return "", settings{}, fmt.Errorf("no installation in %s; run siemctl install first, or point -dir at it", dir)
	}
	s, err := resolve(Options{}, rec, false)
	if err != nil {
		return dir, s, err
	}
	return dir, s, checkDemoMark(dir, s)
}
