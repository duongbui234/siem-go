package siemctl

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRunUsageErrors: mọi cách dùng sai thoát mã 2 và lỗi nói thiếu hay sai gì, trước khi mở
// kết nối nào.
func TestRunUsageErrors(t *testing.T) {
	t.Parallel()
	// Một tệp trong SIEM_SECRETS_DIR phải tới được cấu hình: đặt vào đó một giá trị mà cấu hình từ chối.
	secrets := t.TempDir()
	if err := os.WriteFile(filepath.Join(secrets, "SIEM_INSTALL_PROFILE"), []byte("prod\n"), 0o400); err != nil {
		t.Fatal(err)
	}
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
			name: "thư mục bí mật không đọc được", args: []string{"migrate", "up"}, env: []string{"SIEM_SECRETS_DIR=/khong/co"},
			want: "read SIEM_SECRETS_DIR",
		},
		{
			name: "giá trị sai trong tệp bí mật", args: []string{"migrate", "up"}, env: []string{"SIEM_SECRETS_DIR=" + secrets},
			want: `install.profile "prod"`,
		},
		{
			name: "cấu hình sai dạng", args: []string{"migrate", "up"}, env: []string{"SIEM_INSTALL_PROFILE=prod"},
			want: "install.profile",
		},
		{
			name: "thiếu mọi biến khi up", args: []string{"migrate", "up"},
			want: "SIEM_CLICKHOUSE_ADDR, SIEM_KAFKA_BROKERS, SIEM_CLICKHOUSE_ADMIN_USER, SIEM_CLICKHOUSE_ADMIN_PASSWORD, " +
				"SIEM_POSTGRES_ADMIN_DSN, " +
				"SIEM_PASSWORD_SIEM_WRITER, SIEM_PASSWORD_SIEM_READER, SIEM_PASSWORD_SIEM_SEARCH, SIEM_PASSWORD_SIEM_LOOKUP_SOURCE, SIEM_PASSWORD_SIEM_LOOKUP_WRITER, SIEM_PASSWORD_SIEM_APP, SIEM_PASSWORD_SIEM_API",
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
		// Lỗi của lệnh source được trả trước khi mở kết nối: các ca này chạy không cần PostgreSQL.
		{name: "source không có lệnh con", args: []string{"source"}, want: "usage"},
		{name: "lệnh con lạ", args: []string{"source", "delete", "web"}, want: "usage"},
		{name: "create thiếu tên", args: []string{"source", "create"}, want: "needs a source name"},
		{name: "cờ đứng trước tên", args: []string{"source", "create", "-parser", "sshd", "web"}, want: "needs a source name"},
		{name: "create thiếu -parser", args: []string{"source", "create", "web"}, want: "needs -parser"},
		{name: "update không đổi gì", args: []string{"source", "update", "web"}, want: "nothing to change"},
		{name: "cờ lạ của source", args: []string{"source", "create", "web", "-kind", "http"}, want: "-kind"},
		{name: "lớp không phải số", args: []string{"source", "create", "web", "-parser", "sshd", "-class", "hot"}, want: `"hot"`},
		{name: "thừa đối số sau cờ", args: []string{"source", "create", "web", "-parser", "sshd", "now"}, want: `"now"`},
		{name: "list thừa đối số", args: []string{"source", "list", "web"}, want: `"web"`},
		{name: "confirm thừa đối số", args: []string{"source", "confirm", "812"}, want: `"812"`},
		{
			name: "source thiếu DSN quản trị", args: []string{"source", "list"},
			want: "missing environment variables: SIEM_POSTGRES_ADMIN_DSN",
		},
		{name: "token không có lệnh con", args: []string{"token"}, want: "usage"},
		{name: "token lệnh lạ", args: []string{"token", "delete", "web"}, want: "usage"},
		{name: "token add là lệnh của cert", args: []string{"token", "add", "web"}, want: "usage"},
		{name: "token create thiếu nguồn", args: []string{"token", "create"}, want: "needs a source name"},
		{name: "token create thừa đối số", args: []string{"token", "create", "web", "now"}, want: `"now"`},
		{name: "token revoke thiếu mã", args: []string{"token", "revoke"}, want: "needs an id"},
		{name: "token revoke hai mã", args: []string{"token", "revoke", "a", "b"}, want: `"b"`},
		{name: "token list thừa đối số", args: []string{"token", "list", "web"}, want: `"web"`},
		{
			name: "token thiếu DSN quản trị", args: []string{"token", "list"},
			want: "missing environment variables: SIEM_POSTGRES_ADMIN_DSN",
		},
		{name: "cert không có lệnh con", args: []string{"source", "cert"}, want: "usage"},
		{name: "cert add thiếu nguồn", args: []string{"source", "cert", "add", "-file", "x.crt"}, want: "needs a source name"},
		{name: "cert add thiếu -file", args: []string{"source", "cert", "add", "web"}, want: "needs -file"},
		{name: "cert add cờ lạ", args: []string{"source", "cert", "add", "web", "-key", "x"}, want: "-key"},
		{name: "cert add thừa đối số", args: []string{"source", "cert", "add", "web", "-file", "x.crt", "now"}, want: `"now"`},
		// Lỗi của lệnh query được trả trước khi mở kết nối.
		{name: "query thiếu câu", args: []string{"query", "-from", "-15m"}, want: "needs exactly one query"},
		{name: "query hai đối số", args: []string{"query", "-from", "-15m", "status_id=2", "class_uid=1"}, want: "needs exactly one query"},
		{name: "query cờ đứng sau câu", args: []string{"query", "-from", "-15m", "*", "-to", "-1m"}, want: "flags go before"},
		{name: "query thiếu -from", args: []string{"query", "*"}, want: "needs -from"},
		{name: "-from không phải giờ", args: []string{"query", "-from", "hôm qua", "*"}, want: `invalid -from "hôm qua"`},
		{name: "-from tương đối phải âm", args: []string{"query", "-from", "15m", "*"}, want: `invalid -from "15m"`},
		{name: "-to sai", args: []string{"query", "-from", "-15m", "-to", "now", "*"}, want: `invalid -to "now"`},
		{name: "khoảng rỗng", args: []string{"query", "-from", "-1m", "-to", "-2m", "*"}, want: "-from must be before -to"},
		{
			name: "query thiếu biến", args: []string{"query", "-from", "-15m", "*"},
			want: "missing environment variables: SIEM_API_KEY",
		},
		{name: "tệp chứng chỉ được đọc trước khi nối", args: []string{"source", "cert", "add", "web", "-file", "/khong/co.pem"}, want: "read certificate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := Run(t.Context(), tt.args, tt.env, Stdin{}, &bytes.Buffer{}, &bytes.Buffer{})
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
		err := Run(t.Context(), []string{"migrate", "up"}, []string{"SIEM_INSTALL_PROFILE=lab", set}, Stdin{}, &bytes.Buffer{}, &bytes.Buffer{})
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
	out, errOut := &bytes.Buffer{}, &bytes.Buffer{}
	err := Run(ctx, []string{"migrate", "down"}, []string{
		"SIEM_CLICKHOUSE_ADDR=127.0.0.1:1", "SIEM_CLICKHOUSE_ADMIN_USER=u", "SIEM_CLICKHOUSE_ADMIN_PASSWORD=p",
		"SIEM_POSTGRES_ADMIN_DSN=postgres://u:p@127.0.0.1:1/db", "SIEM_KAFKA_TOPIC_PREFX=gia-tri-bi-mat",
	}, Stdin{}, out, errOut)
	if ExitCode(err) != 1 {
		t.Fatalf("Run = %v, muốn lỗi nối kho (mã 1)", err)
	}
	if !strings.Contains(errOut.String(), "level=WARN") || !strings.Contains(errOut.String(), "SIEM_KAFKA_TOPIC_PREFX") {
		t.Errorf("stderr không cảnh báo biến lạ:\n%s", errOut)
	}
	if strings.Contains(errOut.String(), "gia-tri-bi-mat") || out.Len() != 0 {
		t.Errorf("stdout = %q, stderr = %q; muốn stdout trống và không nêu giá trị biến", out, errOut)
	}
}

// Câu sai thì lỗi nói chỗ sai bằng dấu ^ thẳng cột với câu, kể cả khi trước đó có chữ nhiều byte, và
// câu in lại đã thoát ký tự điều khiển (T-42).
func TestSiemctlQuery_SyntaxErrorCaret(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ src, want string }{
		{
			`user.name="đặng" clss_uid=1`,
			`at byte 20: unknown field "clss_uid" (did you mean class_uid?)
  user.name="đặng" clss_uid=1
                   ^`,
		},
		{
			"user.name=\"a\x1b\" clss_uid=1",
			`at byte 15: unknown field "clss_uid" (did you mean class_uid?)
  user.name="a\x1b" clss_uid=1
                    ^`,
		},
	} {
		var out, errOut bytes.Buffer
		err := Run(context.Background(), []string{"query", "-from", "-15m", tc.src}, nil, Stdin{}, &out, &errOut)
		if err == nil || ExitCode(err) != 2 || err.Error() != tc.want || out.Len() != 0 {
			t.Errorf("query %q: mã %d, lỗi:\n%v\nmuốn:\n%s", tc.src, ExitCode(err), err, tc.want)
		}
	}
}
