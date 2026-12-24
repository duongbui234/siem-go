package siemctl

import (
	"bytes"
	"context"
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
			want: "SIEM_CLICKHOUSE_ADDR, SIEM_KAFKA_BROKERS, SIEM_CLICKHOUSE_ADMIN_USER, SIEM_CLICKHOUSE_ADMIN_PASSWORD, " +
				"SIEM_POSTGRES_ADMIN_DSN, " +
				"SIEM_PASSWORD_SIEM_WRITER, SIEM_PASSWORD_SIEM_READER, SIEM_PASSWORD_SIEM_APP",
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

// Dung lượng Kafka tính từ tải thiết kế và độ dài log. Hai số không có mặc định: thiếu một trong hai
// thì `migrate up` là dùng sai và nêu đúng mục thiếu, thay vì dựng topic theo một số không ai chọn.
func TestRetentionBytes_MissingLoad(t *testing.T) {
	t.Parallel()
	for set, want := range map[string]string{
		"SIEM_INSTALL_DESIGN_EPS=5":         "install.design_log_bytes",
		"SIEM_INSTALL_DESIGN_LOG_BYTES=310": "install.design_eps",
	} {
		err := Run(t.Context(), []string{"migrate", "up"}, []string{"SIEM_INSTALL_PROFILE=lab", set}, &bytes.Buffer{})
		if ExitCode(err) != 2 || !strings.Contains(err.Error(), want) {
			t.Errorf("chỉ có %s: lỗi = %v, muốn mã 2 nêu %s", set, err, want)
		}
	}
}

// TestRun_UnknownEnvWarns: siemctl cũng nêu tên biến SIEM_* lạ. Gõ sai SIEM_KAFKA_TOPIC_PREFIX mà
// không ai nói thì `migrate up` tạo topic không tiền tố. ctx đã huỷ sẵn để lệnh dừng ở bước nối kho,
// sau khi đã cảnh báo.
func TestRun_UnknownEnvWarns(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	out := &bytes.Buffer{}
	err := Run(ctx, []string{"migrate", "down"}, []string{
		"SIEM_CLICKHOUSE_ADDR=127.0.0.1:1", "SIEM_CLICKHOUSE_ADMIN_USER=u", "SIEM_CLICKHOUSE_ADMIN_PASSWORD=p",
		"SIEM_POSTGRES_ADMIN_DSN=postgres://u:p@127.0.0.1:1/db", "SIEM_KAFKA_TOPIC_PREFX=gia-tri-bi-mat",
	}, out)
	if ExitCode(err) != 1 {
		t.Fatalf("Run = %v, muốn lỗi nối kho (mã 1)", err)
	}
	if !strings.Contains(out.String(), "level=WARN") || !strings.Contains(out.String(), "SIEM_KAFKA_TOPIC_PREFX") {
		t.Errorf("đầu ra không cảnh báo biến lạ:\n%s", out)
	}
	if strings.Contains(out.String(), "gia-tri-bi-mat") {
		t.Errorf("giá trị của biến lạ vào đầu ra:\n%s", out)
	}
}
