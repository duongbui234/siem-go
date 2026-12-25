package siemctl

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Chặn khẩn chạy khi PostgreSQL đã chết: không bài nào ở đây đặt DSN. state_dir đến từ biến môi trường
// hay từ cùng tệp cấu hình mà tiến trình đọc.

// blockRun chạy một lệnh siemctl và trả stderr cùng lỗi.
func blockRun(t *testing.T, env []string, args ...string) (string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	err := Run(t.Context(), args, env, Stdin{}, &out, &errOut)
	if out.Len() != 0 {
		t.Errorf("siemctl %v ghi ra stdout: %q", args, out.String())
	}
	return errOut.String(), err
}

// Chặn rồi bỏ chặn, cả token lẫn chứng chỉ, ghi vào <state_dir>/blocked và nói rõ việc còn lại.
func TestBlockLocal_T31(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		cmd  []string // phần đứng trước "block" hay "unblock"
		line string   // dòng mong có trong tệp
		use  string   // lệnh thu hồi mà lời báo phải nhắc
	}{
		{name: "token", cmd: []string{"token"}, line: "token 9f2c31ab04de\n", use: "siemctl token revoke 9f2c31ab04de"},
		{name: "chứng chỉ", cmd: []string{"source", "cert"}, line: "cert 9f2c31ab04de\n", use: "siemctl source cert revoke 9f2c31ab04de"},
	} {
		for _, from := range []string{"biến môi trường", "tệp cấu hình"} {
			t.Run(tt.name+", state_dir từ "+from, func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				env, flags := []string{"SIEM_STATE_DIR=" + dir}, []string{"--local"}
				if from == "tệp cấu hình" {
					path := filepath.Join(t.TempDir(), "siem.yaml")
					if err := os.WriteFile(path, []byte("state_dir: "+dir+"\n"), 0o600); err != nil {
						t.Fatal(err)
					}
					env, flags = nil, []string{"--local", "-config", path}
				}
				run := func(verb string) (string, error) {
					args := append(append(append([]string{}, tt.cmd...), verb, "9F2C31AB04DE"), flags...)
					return blockRun(t, env, args...)
				}
				file := func() string {
					data, err := os.ReadFile(filepath.Join(dir, "blocked")) //nolint:gosec // G304: thư mục tạm của bài
					if err != nil {
						t.Fatal(err)
					}
					return string(data)
				}

				msg, err := run("block")
				if err != nil {
					t.Fatalf("block: %v", err)
				}
				for _, want := range []string{"blocked on this machine", "every ingest machine", tt.use} {
					if !strings.Contains(msg, want) {
						t.Errorf("lời báo %q thiếu %q", msg, want)
					}
				}
				if !strings.HasSuffix(file(), tt.line) {
					t.Errorf("tệp = %q, muốn kết thúc bằng %q", file(), tt.line)
				}
				if msg, err := run("block"); err != nil || !strings.Contains(msg, "already blocked") {
					t.Errorf("block lần hai = %q, %v; muốn nói đã chặn rồi", msg, err)
				}

				if msg, err := run("unblock"); err != nil || !strings.Contains(msg, "no longer blocked") {
					t.Fatalf("unblock = %q, %v", msg, err)
				}
				if strings.Contains(file(), tt.line) {
					t.Errorf("tệp sau unblock = %q", file())
				}
				if _, err := run("unblock"); ExitCode(err) != 1 || !strings.Contains(err.Error(), "not blocked") {
					t.Errorf("unblock lần hai = %v, muốn mã 1 \"not blocked\"", err)
				}
			})
		}
	}
}

// Dùng sai thì mã 2 và không tạo tệp nào. Thiếu --local là quan trọng nhất: người gõ phải biết lệnh
// này chỉ chặn một máy, không thu hồi gì.
func TestBlockLocal_UsageErrors_T31(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := []string{"SIEM_STATE_DIR=" + dir}
	for _, tt := range []struct {
		name string
		args []string
		env  []string
		want string
	}{
		{name: "thiếu --local", args: []string{"token", "block", "9f2c31ab04de"}, env: env, want: "token revoke"},
		{name: "thiếu --local của cert", args: []string{"source", "cert", "unblock", "9f2c31ab04de"}, env: env, want: "--local"},
		{name: "thiếu mã", args: []string{"token", "block", "--local"}, env: env, want: "needs an id"},
		{name: "hai mã", args: []string{"token", "block", "9f2c31ab04de", "--local", "abc"}, env: env, want: `"abc"`},
		{name: "mã sai dạng", args: []string{"token", "block", "9f2c", "--local"}, env: env, want: "12 to 64"},
		{name: "chưa khai state_dir", args: []string{"token", "block", "9f2c31ab04de", "--local"}, want: "SIEM_STATE_DIR"},
		{
			name: "tệp cấu hình không có", args: []string{"token", "block", "9f2c31ab04de", "--local", "-config", "/khong/co.yaml"},
			want: "/khong/co.yaml",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := blockRun(t, tt.env, tt.args...)
			if ExitCode(err) != 2 || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("lỗi = %v (mã %d), muốn mã 2 chứa %q", err, ExitCode(err), tt.want)
			}
			if _, err := os.Stat(filepath.Join(dir, "blocked")); !os.IsNotExist(err) {
				t.Errorf("dùng sai mà vẫn tạo tệp: %v", err)
			}
		})
	}
}

// state_dir không có (gõ nhầm) là lỗi, không phải "đã chặn".
func TestBlockLocal_WrongStateDir_T31(t *testing.T) {
	t.Parallel()
	msg, err := blockRun(t, []string{"SIEM_STATE_DIR=" + filepath.Join(t.TempDir(), "go-nham")},
		"token", "block", "9f2c31ab04de", "--local")
	if ExitCode(err) != 1 || strings.Contains(msg, "blocked on this machine") {
		t.Errorf("= %q, %v; muốn lỗi mã 1", msg, err)
	}
}
