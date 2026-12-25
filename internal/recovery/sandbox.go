package recovery

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// SandboxCA là chỗ mà tệp CA của kho đối tượng được gắn vào trong container tạm (VERIFY_CA_FILE).
const SandboxCA = "/etc/pgbackrest/ca.crt"

// Sandbox là chỗ khôi phục thử: một dự án Compose riêng dựng từ deploy/single/verify.compose.yaml. Mọi thứ nó tạo ra mang tên
// dự án đó, nên Clean dọn hết mà không đụng thứ khác.
type Sandbox struct {
	File    string // đường dẫn verify.compose.yaml
	Project string // tên dự án; khác tên của bản đang chạy
	// Run chạy docker, mang sẵn các biến mà tệp Compose đòi: SINGLE_PGBACKREST_CONF, SINGLE_POSTGRES_IMAGE.
	Run Command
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
