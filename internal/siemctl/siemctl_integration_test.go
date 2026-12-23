//go:build integration

package siemctl_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/siemctl"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Seam: siemctl.Run(migrate up) trên ClickHouse và PostgreSQL thật của lab (LLD 02 mục 3.3), mỗi bài
// một database riêng ở cả hai phía.

const (
	idA = "6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10"
	idB = "0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516"
)

// migrateEnv trả biến môi trường đủ để `migrate up` chạy trên hai database cho trước; extra đứng sau
// nên đè được giá trị trước. Mật khẩu là giá trị công khai của lab.
func migrateEnv(chDB string, pg logging.Secret, extra ...string) []string {
	user, password := testkit.ClickHouseAdmin()
	env := []string{
		"SIEM_INSTALL_PROFILE=lab", "SIEM_INSTALL_DESIGN_EPS=5", "SIEM_INSTALL_DESIGN_LOG_BYTES=310",
		"SIEM_CLICKHOUSE_ADDR=" + strings.Join(testkit.ClickHouseAddr(), ","),
		"SIEM_CLICKHOUSE_DATABASE=" + chDB,
		"SIEM_CLICKHOUSE_ADMIN_USER=" + user,
		"SIEM_CLICKHOUSE_ADMIN_PASSWORD=" + password.Reveal(),
		"SIEM_POSTGRES_ADMIN_DSN=" + pg.Reveal(),
		"SIEM_PASSWORD_SIEM_APP=" + testkit.PostgresServicePassword.Reveal(),
	}
	for _, account := range []string{"SINK", "SEARCH", "DETECT", "ARCHIVE", "MONITOR"} {
		env = append(env, "SIEM_PASSWORD_SIEM_"+account+"="+chtest.Password.Reveal())
	}
	return append(env, extra...)
}

// migrate chạy `siemctl migrate up` và trả đầu ra cùng lỗi. Giữ khoá role vì bootstrap ALTER ROLE
// đụng nhau giữa các gói test chạy song song.
func migrate(t *testing.T, env []string, args ...string) (string, error) {
	t.Helper()
	defer testkit.LockPostgresRoles(t)()
	var out bytes.Buffer
	err := siemctl.Run(t.Context(), append([]string{"migrate", "up"}, args...), env, &out)
	return out.String(), err
}

// storeID đọc mã bản cài trong ClickHouse; "" khi database hay bảng chưa có.
func storeID(t *testing.T, db string) string {
	t.Helper()
	n := testkit.ClickHouseExec(t, "SELECT count() FROM system.tables WHERE database = '"+db+"' AND name = 'install'")
	if strings.TrimSpace(n) == "0" {
		return ""
	}
	return strings.TrimSpace(testkit.ClickHouseExec(t, "SELECT install_id FROM "+db+".install"))
}

// postgresIdentity đọc dòng duy nhất của siem.install bằng tài khoản quản trị.
func postgresIdentity(t *testing.T, pg logging.Secret) (id, profile string) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), pg.Reveal())
	if err != nil {
		t.Fatalf("kết nối: %v", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	if err := conn.QueryRow(t.Context(), "SELECT install_id::text, profile FROM siem.install").Scan(&id, &profile); err != nil {
		t.Fatalf("đọc siem.install: %v", err)
	}
	return id, profile
}

// TestMigrate_InstallID_Lifecycle đi một vòng đời: cài mới với mã cho sẵn, chạy lại, đổi kho sang
// database trống (bị chặn, rồi -new-store), sai kiểu cài và sai mã. Mỗi lần bị chặn thì không gì
// được tạo hay sửa.
func TestMigrate_InstallID_Lifecycle(t *testing.T) {
	t.Parallel()
	pg, _ := testkit.PostgresDatabase(t)
	ch := testkit.ClickHouseDatabase(t)

	out, err := migrate(t, migrateEnv(ch, pg, "SIEM_INSTALL_ID="+idA))
	if err != nil {
		t.Fatalf("cài mới: %v\n%s", err, out)
	}
	if strings.Contains(out, "SIEM_INSTALL_ID=") {
		t.Errorf("cấu hình đã có mã mà vẫn in dòng phải chép:\n%s", out)
	}
	if got := storeID(t, ch); got != idA {
		t.Errorf("mã trong kho = %q, muốn %s", got, idA)
	}
	if id, profile := postgresIdentity(t, pg); id != idA || profile != "lab" {
		t.Errorf("siem.install = %s %s, muốn %s lab", id, profile, idA)
	}
	if out, err = migrate(t, migrateEnv(ch, pg, "SIEM_INSTALL_ID="+idA)); err != nil {
		t.Fatalf("chạy lại: %v\n%s", err, out)
	}
	if got := storeID(t, ch); got != idA {
		t.Errorf("mã trong kho sau khi chạy lại = %q, muốn một dòng %s", got, idA)
	}

	empty := testkit.ClickHouseDatabase(t)
	refused := []struct {
		name string
		env  []string
		want []string
	}{
		{name: "kho trống", env: migrateEnv(empty, pg, "SIEM_INSTALL_ID="+idA), want: []string{"-new-store", idA}},
		{name: "kiểu cài khác", env: migrateEnv(ch, pg, "SIEM_INSTALL_ID="+idA, "SIEM_INSTALL_PROFILE=cluster"), want: []string{`"cluster"`, `"lab"`}},
		{name: "mã khác", env: migrateEnv(ch, pg, "SIEM_INSTALL_ID="+idB), want: []string{idA, idB}},
	}
	for _, tt := range refused {
		out, err := migrate(t, tt.env)
		if err == nil || siemctl.ExitCode(err) != 1 {
			t.Fatalf("%s: lỗi = %v, muốn từ chối với mã 1\n%s", tt.name, err, out)
		}
		for _, w := range tt.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: lỗi %q không nêu %s", tt.name, err, w)
			}
		}
	}
	if got := testkit.ClickHouseExec(t, "SELECT count() FROM system.databases WHERE name = '"+empty+"'"); strings.TrimSpace(got) != "0" {
		t.Errorf("database %s đã được tạo dù migrate bị từ chối", empty)
	}

	if out, err = migrate(t, migrateEnv(empty, pg, "SIEM_INSTALL_ID="+idA), "-new-store"); err != nil {
		t.Fatalf("-new-store: %v\n%s", err, out)
	}
	if got := storeID(t, empty); got != idA {
		t.Errorf("mã trong kho mới = %q, muốn %s", got, idA)
	}
}

// TestMigrate_GeneratesInstallID: không khai mã thì sinh một mã, ghi vào cả hai kho và in dòng phải
// chép; chép xong chạy lại thì khớp. Cấu hình đọc từ tệp YAML như siem-go đọc.
func TestMigrate_GeneratesInstallID(t *testing.T) {
	t.Parallel()
	pg, _ := testkit.PostgresDatabase(t)
	ch := testkit.ClickHouseDatabase(t)
	path := filepath.Join(t.TempDir(), "siem.yaml")
	yaml := "install:\n  profile: single\n  design_eps: 100\n  design_log_bytes: 500\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	// Bỏ ba biến install.* của migrateEnv để tệp quyết định.
	env := migrateEnv(ch, pg)[3:]

	out, err := migrate(t, env, "-config", path)
	if err != nil {
		t.Fatalf("migrate: %v\n%s", err, out)
	}
	m := regexp.MustCompile(`SIEM_INSTALL_ID=([0-9a-f-]{36})`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("không in dòng phải chép:\n%s", out)
	}
	if got := storeID(t, ch); got != m[1] {
		t.Errorf("mã trong kho = %q, muốn %s", got, m[1])
	}
	if id, profile := postgresIdentity(t, pg); id != m[1] || profile != "single" {
		t.Errorf("siem.install = %s %s, muốn %s single", id, profile, m[1])
	}
	if out, err = migrate(t, append(env, "SIEM_INSTALL_ID="+m[1]), "-config", path); err != nil {
		t.Fatalf("chạy lại với mã đã chép: %v\n%s", err, out)
	}
}
