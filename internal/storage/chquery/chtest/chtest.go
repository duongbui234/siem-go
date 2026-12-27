// Package chtest dựng database ClickHouse có đủ lược đồ của sản phẩm cho test integration: chạy
// migration thật lên một database tên ngẫu nhiên, nên test của Event Sink và Detection gặp đúng
// bảng và quyền của sản phẩm. Nằm trong cây chquery vì chỉ siemctl và cây này được
// import chmigrate. Chỉ import từ tệp _test.go (depguard).
package chtest

import (
	"context"
	"log/slog"
	"testing"

	"github.com/ClickHouse/clickhouse-go/v2"

	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chmigrate"
	"github.com/duongbui234/siem-go/migrations"
)

// Password là mật khẩu của mọi tài khoản siem_* trên lab: giá trị công khai, có trong
// config/known-public-secrets.txt.
const Password = logging.Secret("lab-only-clickhouse")

// Database tạo database ngẫu nhiên, áp mọi migration ClickHouse và xoá nó khi test xong.
func Database(t testing.TB) string {
	t.Helper()
	db := testkit.ClickHouseDatabase(t)
	user, pw := testkit.ClickHouseAdmin()
	passwords := map[string]logging.Secret{}
	for _, a := range chmigrate.Accounts {
		passwords[a] = Password
	}
	m, err := chmigrate.New(t.Context(), chquery.Config{Addr: testkit.ClickHouseAddr(), Database: db, Username: user, Password: pw},
		migrations.ClickHouse(), passwords, install.Lab, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("chtest.Database: %v", err)
	}
	defer func() { _ = m.Close() }()
	if _, err := m.Up(t.Context()); err != nil {
		t.Fatalf("chtest.Database: migrate %s: %v", db, err)
	}
	// Như siemctl ở lần cài đầu: event-sink từ chối kho chưa có mã bản cài.
	if err := m.SetInstallID(t.Context(), testkit.InstallID); err != nil {
		t.Fatalf("chtest.Database: %v", err)
	}
	return db
}

// Config trả cấu hình nối tới db trên lab bằng tài khoản user.
func Config(db, user string) chquery.Config {
	return chquery.Config{Addr: testkit.ClickHouseAddr(), Database: db, Username: user, Password: Password}
}

// Throttle gắn vào ctx để mọi câu đọc chạy bằng ctx đó chỉ đọc rowsPerSecond dòng mỗi giây, cho bài cần một câu chạy
// đủ lâu để huỷ hay để chết giữa chừng. Kho tự ngủ giữa các khối, nên thời gian chạy không phụ thuộc máy nhanh chậm.
// Tài khoản đọc (readonly = 2) được tự đặt các setting này.
func Throttle(ctx context.Context, rowsPerSecond int) context.Context {
	return clickhouse.Context(ctx, clickhouse.WithSettings(clickhouse.Settings{
		"max_execution_speed": rowsPerSecond, "timeout_before_checking_execution_speed": 0,
		"max_block_size": 1000, "max_threads": 1,
	}))
}
