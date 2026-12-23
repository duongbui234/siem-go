package siemctl

import (
	"bytes"
	"strings"
	"testing"
)

// TestRunUsageErrors: mọi cách dùng sai thoát mã 2 và lỗi nói thiếu hay sai gì, trước khi mở
// kết nối nào.
func TestRunUsageErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		args []string
		env  []string
		want string // một đoạn của thông điệp lỗi
	}{
		{name: "không lệnh", args: nil, want: "usage"},
		{name: "lệnh lạ", args: []string{"migrate", "sideways"}, want: "usage"},
		{name: "cờ lạ", args: []string{"migrate", "up", "-force"}, want: "-force"},
		{name: "-new-store chỉ cho up", args: []string{"migrate", "down", "-new-store"}, want: "new-store"},
		{name: "thừa đối số", args: []string{"migrate", "up", "now"}, want: `"now"`},
		{name: "tệp cấu hình không có", args: []string{"migrate", "up", "-config", "/khong/co.yaml"}, want: "/khong/co.yaml"},
		{
			name: "cấu hình sai dạng", args: []string{"migrate", "up"}, env: []string{"SIEM_INSTALL_PROFILE=prod"},
			want: "install.profile",
		},
		{
			name: "thiếu mọi biến khi up", args: []string{"migrate", "up"},
			want: "SIEM_CLICKHOUSE_ADDR, SIEM_CLICKHOUSE_ADMIN_USER, SIEM_CLICKHOUSE_ADMIN_PASSWORD, SIEM_POSTGRES_ADMIN_DSN, " +
				"SIEM_PASSWORD_SIEM_SINK, SIEM_PASSWORD_SIEM_SEARCH, SIEM_PASSWORD_SIEM_DETECT, SIEM_PASSWORD_SIEM_ARCHIVE, " +
				"SIEM_PASSWORD_SIEM_MONITOR, SIEM_PASSWORD_SIEM_APP",
		},
		{
			name: "thiếu mục install thì báo cùng lượt, không đòi mã", args: []string{"migrate", "up"},
			want: "install.profile (SIEM_INSTALL_PROFILE) is not set",
		},
		{
			name: "down không cần mật khẩu dịch vụ", args: []string{"migrate", "down"},
			env:  []string{"SIEM_CLICKHOUSE_ADDR=x:1", "SIEM_CLICKHOUSE_ADMIN_USER=u", "SIEM_CLICKHOUSE_ADMIN_PASSWORD=p"},
			want: "missing environment variables: SIEM_POSTGRES_ADMIN_DSN",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := Run(t.Context(), tt.args, tt.env, &bytes.Buffer{})
			if code := ExitCode(err); code != 2 {
				t.Errorf("ExitCode = %d, muốn 2 (lỗi %v)", code, err)
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Run() lỗi = %v, muốn chứa %q", err, tt.want)
			}
			if tt.name == "thiếu mục install thì báo cùng lượt, không đòi mã" && strings.Contains(err.Error(), "SIEM_INSTALL_ID") {
				t.Errorf("siemctl không được đòi install.id: %v", err)
			}
		})
	}
}
