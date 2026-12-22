// Package chtest dựng database ClickHouse có đủ lược đồ của sản phẩm cho test integration: chạy
// migration thật lên một database tên ngẫu nhiên, nên test của Event Sink và Detection gặp đúng
// bảng, quyền và row policy của sản phẩm. Nằm trong cây chquery vì chỉ siemctl và cây này được
// import chmigrate. Chỉ import từ tệp _test.go (depguard).
package chtest

import (
	"log/slog"
	"testing"

	"github.com/duongbui234/mini-siem/internal/platform/logging"
	"github.com/duongbui234/mini-siem/internal/platform/testkit"
	"github.com/duongbui234/mini-siem/internal/storage/chquery"
	"github.com/duongbui234/mini-siem/internal/storage/chquery/chmigrate"
	"github.com/duongbui234/mini-siem/migrations"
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
	for _, a := range []string{"siem_sink", "siem_search", "siem_detect", "siem_archive", "siem_monitor"} {
		passwords[a] = Password
	}
	m, err := chmigrate.New(t.Context(), chquery.Config{Addr: testkit.ClickHouseAddr(), Database: db, Username: user, Password: pw},
		migrations.ClickHouse(), passwords, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("chtest.Database: %v", err)
	}
	defer func() { _ = m.Close() }()
	if _, err := m.Up(t.Context()); err != nil {
		t.Fatalf("chtest.Database: migrate %s: %v", db, err)
	}
	return db
}

// Config trả cấu hình nối tới db trên lab bằng tài khoản user.
func Config(db, user string) chquery.Config {
	return chquery.Config{Addr: testkit.ClickHouseAddr(), Database: db, Username: user, Password: Password}
}
