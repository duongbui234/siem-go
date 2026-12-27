//go:build integration

package siemctl_test

import (
	"bytes"
	"testing"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/siemctl"
)

// TestSiemctl_InstallTimezone: khai, đổi, và -if-unset (lệnh mà up.sh chạy) không đè giá trị đã có. Tên sai là lỗi
// dùng lệnh và không đổi gì; chưa migrate thì nói phải làm gì.
func TestSiemctl_InstallTimezone(t *testing.T) {
	t.Parallel()
	pg := testkit.MigratedPostgres(t)
	testkit.InstallPostgres(t, pg)
	conn := connectPostgres(t, pg)
	env := append(sourceEnv(pg), "SIEM_OPERATOR=test-op")
	stored := func() string {
		t.Helper()
		var zone string
		if err := conn.QueryRow(t.Context(), "SELECT coalesce(time_zone, '') FROM siem.install").Scan(&zone); err != nil {
			t.Fatal(err)
		}
		return zone
	}
	for _, tt := range []struct {
		args []string
		want string
		code int
	}{
		{args: []string{"Asia/Sai_Gon_Moi"}, want: "", code: 2},
		{args: []string{"Local"}, want: "", code: 2},
		{args: []string{""}, want: "", code: 2},
		{args: nil, want: "", code: 2},
		{args: []string{"Asia/Ho_Chi_Minh", "-if-unset"}, want: "Asia/Ho_Chi_Minh"},
		{args: []string{"UTC", "-if-unset"}, want: "Asia/Ho_Chi_Minh"},
		{args: []string{"Europe/Paris"}, want: "Europe/Paris"},
		{args: []string{"Europe/Paris"}, want: "Europe/Paris"},
	} {
		var out bytes.Buffer
		err := siemctl.Run(t.Context(), append([]string{"install", "timezone"}, tt.args...), env, siemctl.Stdin{}, &out, &out)
		if got := siemctl.ExitCode(err); got != tt.code || stored() != tt.want {
			t.Errorf("install timezone %q: mã %d (%v), bảng giữ %q; muốn %d, %q\n%s", tt.args, got, err, stored(), tt.code, tt.want, &out)
		}
	}
	rows := auditRows(t, conn)
	if len(rows) != 2 {
		t.Errorf("kiểm toán = %q, muốn đúng hai lần đổi", rows)
	}

	bare, _ := testkit.PostgresDatabase(t)
	var out bytes.Buffer
	if err := siemctl.Run(t.Context(), []string{"install", "timezone", "UTC"}, sourceEnv(bare), siemctl.Stdin{}, &out, &out); err == nil {
		t.Error("database chưa migrate mà lệnh báo được")
	}
}
