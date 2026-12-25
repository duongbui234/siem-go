package siemctl_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/recovery"
	"github.com/duongbui234/siem-go/internal/siemctl"
)

// Năm khoá của phiếu trong các bài ở đây. Chuỗi dễ nhận ra để đi tìm chúng ở chỗ không được có.
const (
	kitAccess = "KHOA-TAI-VE-MA"
	kitSecret = "KHOA-TAI-VE-BI-MAT"                                                         //nolint:gosec // G101: chuỗi mồi
	kitKey    = "AGE-SECRET-KEY-13X5SEJ8TG2QPVFN83V9UVZS8P88EY46WDXXK2KJ0TUD58N4NSPEQ8JGJ96" // khoá công khai trong repo, của lab
	kitCipher = "KHOA-MA-HOA-SAO-LUU"
	// kitInstall là khoá bản cài, dạng hex nên không đọc thành chữ được.
	kitInstall = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00"
)

// kitEnv là môi trường mà deploy/single/siemctl.sh dựng cho các lệnh chạy trên máy chủ.
func kitEnv() []string {
	return []string{
		"SIEM_INSTALL_ID=7a1e4c52-3b9d-4f6a-9c0e-5d2b8f1a6e34", "SIEM_INSTALL_PROFILE=lab", "SIEM_INSTALL_KEY=" + kitInstall,
		"SIEM_ARCHIVE_ENDPOINT=127.0.0.1:1", "SIEM_ARCHIVE_REGION=r", "SIEM_ARCHIVE_BUCKET=kho-su-kien",
		"SIEM_ARCHIVE_ACCESS_KEY=khoa-cua-jobs", "SIEM_ARCHIVE_SECRET_KEY=bi-mat-cua-jobs",
		"SIEM_ARCHIVE_RECIPIENT=age10wqf89jg9twrddxkjzkkq5ckq7p0k605sd32x5w7y3cn8qwdte7q54lzjj",
		"SIEM_RECOVERY_ACCESS_KEY=" + kitAccess, "SIEM_RECOVERY_SECRET_KEY=" + kitSecret, "SIEM_RECOVERY_IDENTITY=" + kitKey,
		"SINGLE_PGBACKREST_CONF=[global]\nrepo1-s3-bucket=kho-postgres\nrepo1-cipher-pass=" + kitCipher + "\n",
		"SINGLE_VERIFY_FILE=/khong/co/verify.compose.yaml",
	}
}

// kit chạy `siemctl backup kit <args>` và trả stdout, stderr, lỗi.
func kit(t *testing.T, env []string, in siemctl.Stdin, args ...string) (out, errOut string, err error) {
	t.Helper()
	var o, e bytes.Buffer
	err = siemctl.Run(t.Context(), append([]string{"backup", "kit"}, args...), env, in, &o, &e)
	return o.String(), e.String(), err
}

// hasKey cho biết s có chứa khoá nào của phiếu không.
func hasKey(s string) bool {
	return slices.ContainsFunc([]string{kitAccess, kitSecret, kitKey, kitCipher, kitInstall}, func(k string) bool { return strings.Contains(s, k) })
}

// TestKit_NeverLogged_T11: đầu ra không phải terminal thì từ chối, và không câu nào của lệnh chứa khoá. -force thì in đủ bảy mục, vẫn chỉ
// ở stdout. Phiếu thiếu một mục thì không in ra như thể đủ.
func TestKit_NeverLogged_T11(t *testing.T) {
	t.Parallel()
	out, errOut, err := kit(t, kitEnv(), siemctl.Stdin{})
	if siemctl.ExitCode(err) != 2 || out != "" || hasKey(errOut) || hasKey(err.Error()) {
		t.Errorf("đầu ra là ống dẫn: mã %d, stdout %q, stderr %q, lỗi %v; muốn từ chối, không lộ khoá", siemctl.ExitCode(err), out, errOut, err)
	}
	out, errOut, err = kit(t, kitEnv(), siemctl.Stdin{}, "-force")
	if err != nil || hasKey(errOut) {
		t.Fatalf("-force: %v, stderr %q", err, errOut)
	}
	for _, want := range []string{
		"7a1e4c52-3b9d-4f6a-9c0e-5d2b8f1a6e34", "127.0.0.1:1", "kho-su-kien", "kho-postgres", kitAccess, kitSecret, kitKey, kitCipher, kitInstall, "backup kit check",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("phiếu thiếu %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "bi-mat-cua-jobs") {
		t.Error("phiếu in khoá ghi của jobs: chỉ khoá đọc mới được ở đó")
	}

	for _, gone := range []string{"SIEM_RECOVERY_IDENTITY=", "SINGLE_PGBACKREST_CONF=", "SIEM_RECOVERY_SECRET_KEY=", "SIEM_INSTALL_KEY="} {
		env := slices.DeleteFunc(kitEnv(), func(kv string) bool { return strings.HasPrefix(kv, gone) })
		if gone == "SIEM_RECOVERY_SECRET_KEY=" {
			env = slices.DeleteFunc(env, func(kv string) bool { return strings.HasPrefix(kv, "SIEM_RECOVERY_ACCESS_KEY=") })
		}
		if out, _, err := kit(t, env, siemctl.Stdin{}, "-force"); siemctl.ExitCode(err) != 2 || out != "" || !strings.Contains(err.Error(), "incomplete") {
			t.Errorf("thiếu %s: mã %d, in %q, lỗi %v", gone, siemctl.ExitCode(err), out, err)
		}
	}
}

// typing là một người gõ lần lượt các câu trả lời.
func typing(answers ...string) siemctl.Stdin {
	n := 0
	return siemctl.Stdin{Terminal: true, Secret: func(context.Context) (logging.Secret, error) {
		if n++; n > len(answers) {
			return "", os.ErrClosed
		}
		return logging.Secret(answers[n-1]), nil
	}}
}

// TestKitCheck_Input: không có terminal thì không hỏi; bỏ trống một câu hay Ctrl-C giữa chừng thì phiếu coi như chưa kiểm. Không câu lỗi
// nào chép lại thứ đã gõ.
func TestKitCheck_Input(t *testing.T) {
	t.Parallel()
	canceled := siemctl.Stdin{Terminal: true, Secret: func(context.Context) (logging.Secret, error) { return "", context.Canceled }}
	for _, tt := range []struct {
		name string
		in   siemctl.Stdin
		code int
		want string
	}{
		{"không có terminal", siemctl.Stdin{Reader: strings.NewReader(kitAccess)}, 2, "typed from the kit at a terminal"},
		{"bỏ trống câu thứ hai", typing(kitAccess, ""), 1, "an answer was empty"},
		{"Ctrl-C", canceled, 1, "context canceled"},
		{"đủ năm câu, chưa có PostgreSQL", typing(kitAccess, kitSecret, kitKey, kitCipher, kitInstall), 2, "SIEM_POSTGRES_ADMIN_DSN"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			out, errOut, err := kit(t, kitEnv(), tt.in, "check")
			if siemctl.ExitCode(err) != tt.code || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("mã %d, lỗi %v; muốn mã %d có %q", siemctl.ExitCode(err), err, tt.code, tt.want)
			}
			if hasKey(out + errOut + err.Error()) {
				t.Errorf("lộ khoá: %q %q %v", out, errOut, err)
			}
		})
	}
	if _, _, err := kit(t, kitEnv(), siemctl.Stdin{}, "kiem"); siemctl.ExitCode(err) != 2 {
		t.Errorf("lệnh con lạ: %v", err)
	}
}

// TestKeygen: mỗi loại ra một cặp khoá mới, đúng tiền tố, hai dòng TÊN=giá trị mà storage.sh đọc được.
func TestKeygen(t *testing.T) {
	t.Parallel()
	for flag, prefix := range map[string]string{"": "age1pq1", "-classic": "age1"} {
		seen := map[string]bool{}
		for range 2 {
			var out bytes.Buffer
			args := slices.DeleteFunc([]string{"backup", "keygen", flag}, func(s string) bool { return s == "" })
			if err := siemctl.Run(t.Context(), args, nil, siemctl.Stdin{}, &out, &bytes.Buffer{}); err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(out.String()), "\n")
			if len(lines) != 2 || !strings.HasPrefix(lines[0], "SIEM_RECOVERY_IDENTITY=AGE-SECRET-KEY-") || !strings.HasPrefix(lines[1], "SIEM_ARCHIVE_RECIPIENT="+prefix) || seen[lines[0]] {
				t.Errorf("keygen %q ra %d dòng, hay trùng lần trước", flag, len(lines))
			}
			seen[lines[0]] = true
		}
	}
}

// errNoPTY là lý do bỏ qua bài cần một terminal thật.
var errNoPTY = errors.New("máy này không mở được terminal giả")

// TestRestoreVerify_Refuses_T11: thiếu một mục thì `restore verify` dừng trước khi chạm vào Docker hay PostgreSQL, nói đúng thứ thiếu, và
// không chép lại khoá nào. "Không chạy" có mã thoát riêng.
func TestRestoreVerify_Refuses_T11(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, drop, set, want string
	}{
		{name: "thiếu khoá đọc sự kiện", drop: "SIEM_RECOVERY_IDENTITY", want: "SIEM_RECOVERY_IDENTITY"},
		{name: "thiếu khoá tải về", drop: "SIEM_RECOVERY_SECRET_KEY", want: "SIEM_RECOVERY_SECRET_KEY"},
		{name: "chưa khai sao lưu PostgreSQL", drop: "SINGLE_PGBACKREST_CONF", want: "repo1-s3-bucket (pgbackrest.conf), repo1-cipher-pass"},
		{name: "gọi thẳng, không qua thư mục cài", drop: "SINGLE_VERIFY_FILE", want: "SINGLE_VERIFY_FILE"},
		{name: "khoá đọc sai dạng", drop: "SIEM_RECOVERY_IDENTITY", set: "AGE-SECRET-KEY-1SAIDANG", want: "SIEM_RECOVERY_IDENTITY"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env := slices.DeleteFunc(kitEnv(), func(kv string) bool { return strings.HasPrefix(kv, tt.drop+"=") })
			if tt.set != "" {
				env = append(env, tt.drop+"="+tt.set)
			}
			var out, errOut bytes.Buffer
			err := siemctl.Run(t.Context(), []string{"restore", "verify"}, env, siemctl.Stdin{}, &out, &errOut)
			if siemctl.ExitCode(err) != 2 || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("lỗi %v, muốn mã 2 và có %q", err, tt.want)
			}
			for _, secret := range []string{kitSecret, kitKey, kitCipher, "SAIDANG"} {
				if strings.Contains(out.String()+errOut.String()+err.Error(), secret) {
					t.Errorf("chép lại %s", secret)
				}
			}
		})
	}
	if got := siemctl.ExitCode(fmt.Errorf("%w: đĩa đầy", recovery.ErrNotRun)); got != 3 {
		t.Errorf("không chạy thoát mã %d, muốn 3", got)
	}
}
