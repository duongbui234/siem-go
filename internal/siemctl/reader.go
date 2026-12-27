package siemctl

import (
	"fmt"
	"strings"

	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// readerAccount là tài khoản ClickHouse chỉ đọc mà các lệnh xem trạng thái (source health, retention, smoke) dùng: chúng
// không bao giờ đọc kho bằng tài khoản ghi hay quản trị.
const readerAccount = "siem_reader"

// loadReaderConfig đọc địa chỉ ClickHouse từ cấu hình chung và mật khẩu của tài khoản đọc từ biến môi
// trường. Thiếu gì thì liệt kê hết một lần.
func loadReaderConfig(env []string, path string) (chquery.Config, error) {
	shared, err := config.Load(env, path)
	if err != nil {
		return chquery.Config{}, fmt.Errorf("invalid config: %w", err)
	}
	password := envVars(env)[passwordVar(readerAccount)]
	var missing []string
	if len(shared.ClickHouse.Addr) == 0 {
		missing = append(missing, "SIEM_CLICKHOUSE_ADDR")
	}
	if password == "" {
		missing = append(missing, passwordVar(readerAccount))
	}
	if len(missing) > 0 {
		return chquery.Config{}, fmt.Errorf("missing environment variables: %s", strings.Join(missing, ", "))
	}
	return chquery.Config{
		Addr:     shared.ClickHouse.Addr,
		Database: shared.ClickHouse.Database,
		Username: readerAccount,
		Password: logging.Secret(password),
	}, nil
}
