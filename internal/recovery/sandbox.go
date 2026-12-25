package recovery

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// SandboxCA là chỗ mà tệp CA của kho đối tượng được gắn vào trong container tạm (VERIFY_CA_FILE).
const SandboxCA = "/etc/pgbackrest/ca.crt"

// Sandbox là chỗ khôi phục thử: một dự án Compose riêng dựng từ deploy/single/verify.compose.yaml. Mọi thứ nó tạo ra mang tên
// dự án đó, nên Clean dọn hết mà không đụng thứ khác.
type Sandbox struct {
	File    string // đường dẫn verify.compose.yaml
	Project string // tên dự án; khác tên của bản đang chạy
	// Run chạy docker, mang sẵn các biến mà tệp Compose đòi: SINGLE_PGBACKREST_CONF, SINGLE_POSTGRES_IMAGE,
	// VERIFY_CLICKHOUSE_PASSWORD.
	Run Command
	// Password là mật khẩu quản trị của ClickHouse tạm, cùng giá trị với VERIFY_CLICKHOUSE_PASSWORD.
	Password logging.Secret
}

// NewPassword sinh mật khẩu cho kho tạm của một lượt.
func NewPassword() logging.Secret { return logging.Secret(rand.Text()) }

// Free trả số byte trống ở nơi Docker giữ volume. Docker phải chạy trên chính máy này.
func (s Sandbox) Free(ctx context.Context) (uint64, error) {
	root, err := s.Run(ctx, "docker", "info", "--format", "{{.DockerRootDir}}")
	if err != nil {
		return 0, err
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(strings.TrimSpace(string(root)), &fs); err != nil {
		return 0, fmt.Errorf("free space of docker: %w", err)
	}
	return fs.Bavail * uint64(fs.Bsize), nil //nolint:gosec // G115: cỡ khối luôn dương
}

// StartClickHouse bật kho sự kiện trống và trả hai địa chỉ của nó trên máy này, native và HTTP. Cổng do Docker chọn.
func (s Sandbox) StartClickHouse(ctx context.Context) (addr, url string, password logging.Secret, err error) {
	if _, err := s.compose(ctx, "up", "--detach", "--wait", "--wait-timeout", "180", "clickhouse"); err != nil {
		return "", "", "", fmt.Errorf("start the temporary clickhouse: %w", err)
	}
	// published hỏi cổng trên máy chủ của một cổng trong container.
	published := func(port string) (string, error) {
		out, err := s.compose(ctx, "port", "clickhouse", port)
		return strings.TrimSpace(string(out)), err
	}
	addr, errNative := published("9000")
	http, errHTTP := published("8123")
	if err := errors.Join(errNative, errHTTP); err != nil {
		return "", "", "", fmt.Errorf("find the port of the temporary clickhouse: %w", err)
	}
	return addr, "http://" + http, s.Password, nil
}

// compose chạy một lệnh docker compose trong dự án tạm.
func (s Sandbox) compose(ctx context.Context, args ...string) ([]byte, error) {
	return s.Run(ctx, "docker", slices.Concat([]string{"compose", "--progress", "quiet", "--file", s.File, "--project-name", s.Project}, args)...)
}

// pgbackrest chạy một lệnh pgbackrest trong container tạm.
func (s Sandbox) pgbackrest(ctx context.Context, args ...string) ([]byte, error) {
	return s.compose(ctx, append([]string{"run", "--rm", "--no-deps", "-T", "pgbackrest"}, args...)...)
}

// Backups hỏi kho sao lưu những bản đang có, bằng cấu hình của chỗ này chứ không phải của bản đang chạy.
func (s Sandbox) Backups(ctx context.Context) ([]Backup, error) {
	raw, err := s.pgbackrest(ctx, "--output=json", "info")
	if err != nil {
		return nil, fmt.Errorf("list postgres backups: %w", err)
	}
	return parseInfo(raw)
}

// RestorePostgres chép bản sao lưu vào một volume trống rồi bật PostgreSQL trên đó, và chờ nó phát lại xong WAL. target là giờ
// phải quay về; zero là tới hết WAL đã ra khỏi máy. Giờ trước lúc bản đầy đủ cũ nhất xong, hay sau đoạn WAL cuối, thì trả lỗi.
func (s Sandbox) RestorePostgres(ctx context.Context, target time.Time) error {
	var args []string
	if !target.IsZero() {
		args = append(args, "--type=time", "--target="+target.UTC().Format("2006-01-02 15:04:05.000000+00"), "--target-action=promote")
	}
	if _, err := s.pgbackrest(ctx, append(args, "restore")...); err != nil {
		return fmt.Errorf("restore postgres: %w", err)
	}
	if _, err := s.compose(ctx, "up", "--detach", "--wait", "--wait-timeout", "900", "postgres"); err != nil {
		log, logErr := s.compose(ctx, "logs", "--no-log-prefix", "--tail", "12", "postgres")
		return fmt.Errorf("start the restored postgres: %w: %s", errors.Join(err, logErr), strings.TrimSpace(string(log)))
	}
	return nil
}

// SQL chạy một câu trong PostgreSQL đã khôi phục và trả kết quả dạng chữ, mỗi dòng một dòng, cột ngăn bằng "|".
func (s Sandbox) SQL(ctx context.Context, sql string) (string, error) {
	out, err := s.compose(ctx, "exec", "-T", "postgres", "psql", "-U", "siem_admin", "-d", "siem", "-AtX", "-v", "ON_ERROR_STOP=1", "-c", sql)
	if err != nil {
		return "", fmt.Errorf("query the restored postgres: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// Clean dọn mọi container, volume và mạng của dự án tạm, kể cả của một lần chết trước. Không có gì để dọn cũng là xong.
func (s Sandbox) Clean(ctx context.Context) error {
	if _, err := s.compose(ctx, "--profile", "*", "down", "--volumes", "--remove-orphans", "--timeout", "5"); err != nil {
		return fmt.Errorf("remove the restore sandbox: %w", err)
	}
	return nil
}
