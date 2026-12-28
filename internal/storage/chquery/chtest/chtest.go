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
	Apply(t.Context(), t, db, install.Lab)
	return db
}

// Apply áp accounts.sql, các migration còn thiếu và mã bản cài lên database db, với trần của tài khoản tìm theo kiểu cài
// p. Tách khỏi Database cho bộ đo (test/benchsearch): nó giữ database của mình qua các lượt và cần trần của kiểu một máy.
// Tài khoản thuộc cả máy chủ, nên ai đổi trần thì trả lại install.Lab khi xong. ctx đi riêng vì lúc trả lại là trong
// Cleanup, khi context của test đã huỷ.
func Apply(ctx context.Context, t testing.TB, db string, p install.Profile) {
	t.Helper()
	user, pw := testkit.ClickHouseAdmin()
	passwords := map[string]logging.Secret{}
	for _, a := range chmigrate.Accounts {
		passwords[a] = Password
	}
	m, err := chmigrate.New(ctx, chquery.Config{Addr: testkit.ClickHouseAddr(), Database: db, Username: user, Password: pw},
		migrations.ClickHouse(), passwords, p, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("chtest.Apply: %v", err)
	}
	defer func() { _ = m.Close() }()
	if _, err := m.Up(ctx); err != nil {
		t.Fatalf("chtest.Apply: migrate %s: %v", db, err)
	}
	// Như siemctl ở lần cài đầu: event-sink từ chối kho chưa có mã bản cài.
	if err := m.SetInstallID(ctx, testkit.InstallID); err != nil {
		t.Fatalf("chtest.Apply: %v", err)
	}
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

// MemoryCap gắn vào ctx một trần bộ nhớ byte cho mọi câu đọc chạy bằng ctx đó, cho bài đòi một câu không được giữ cả
// bảng trong bộ nhớ mà không phải dựng bảng hàng chục triệu dòng. Trần đi theo context nên câu tự đặt trong SETTINGS thì
// thắng nó.
func MemoryCap(ctx context.Context, byteLimit int) context.Context {
	return clickhouse.Context(ctx, clickhouse.WithSettings(clickhouse.Settings{"max_memory_usage": byteLimit, "max_threads": 4}))
}
