package installer

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
)

// firstPasswordOfFake là mật khẩu đầu tiên mà Docker giả cấp.
const firstPasswordOfFake = "MATKHAUDAUTIEN000001" //nolint:gosec // G101: chuỗi mồi của bài thử

// notInstalled đòi một lần chạy hỏng đã không ghi installed mà vẫn đưa mật khẩu cho người cài đúng một lần: thiếu nó
// thì không ai đăng nhập được vào thứ vừa dựng.
func notInstalled(t *testing.T, dir, out string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(dir, installedFile)); err == nil {
		t.Error("báo đã cài xong dù có bước hỏng")
	}
	if strings.Contains(out, "Đã cài xong") {
		t.Errorf("đầu ra nói đã cài xong:\n%s", out)
	}
	if n := strings.Count(out, firstPasswordOfFake); n != 1 {
		t.Errorf("mật khẩu đầu in %d lần, muốn một:\n%s", n, out)
	}
}

// TestInstall_VerifyRunningVersion (ca nano 20): lệnh `up` thoát 0 không nói được cái gì đang chạy. Container cũ còn
// đó, cổng quản trị do tiến trình khác trả lời, hay siem-go không chạy thật thì lệnh cài báo hỏng.
func TestInstall_VerifyRunningVersion(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		damage func(*fakeMachine, *fakeDocker)
		want   string
	}{
		{"container cũ còn chạy", func(_ *fakeMachine, d *fakeDocker) { d.stale = "sha256:ban-cu" }, "an old container is still up"},
		{"cổng quản trị trả bản khác", func(m *fakeMachine, _ *fakeDocker) {
			m.metrics = `siem_build_info{target="all",version="v0.9.0"} 1` + "\n"
		}, `version="v0.9.0"`},
		{"cổng quản trị là của target khác", func(m *fakeMachine, _ *fakeDocker) {
			m.metrics = `siem_build_info{target="jobs",version="` + testVersion + `"} 1` + "\n"
		}, `target="jobs"`},
		{"không phải siem-go", func(m *fakeMachine, _ *fakeDocker) { m.metrics = "up 1\n" }, "no siem_build_info line"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			m, d := goodMachine(), goodDocker()
			tt.damage(m, d)
			out, err := attempt(t, testOptions(dir), m, d, nil)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("lỗi = %v, muốn %q\n%s", err, tt.want, out)
			}
			notInstalled(t, dir, out)
			if slices.ContainsFunc(d.commands(), func(c string) bool { return strings.Contains(c, "-no-notify") }) {
				t.Error("vẫn gửi sự kiện thử cho một bản chưa biết là bản nào")
			}
		})
	}
}

// TestInstall_NotReady: /readyz không lên 200 thì lệnh chờ đủ hạn rồi dừng, mang theo câu trả lời cuối để người cài
// biết hệ nào chưa được; cổng không mở thì nói lỗi nối.
func TestInstall_NotReady(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		ready int
		want  string
	}{
		{"trả 503", 503, `HTTP 503: {"status":"thu","clickhouse":"down"}`},
		{"không nối được", 0, "connection refused"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				dir := t.TempDir()
				m := goodMachine()
				m.ready = tt.ready
				out, err := attempt(t, testOptions(dir), m, goodDocker(), nil)
				if err == nil || !strings.Contains(err.Error(), "not ready after 2m0s") || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("lỗi = %v, muốn %q\n%s", err, tt.want, out)
				}
				if n := len(m.asked); n < 100 || n > 121 {
					t.Errorf("đã hỏi /readyz %d lần trong 120 giây", n)
				}
				notInstalled(t, dir, out)
			})
		})
	}
}

// TestInstall_SmokeFail: sự kiện thử không đi hết đường thì không báo xong. Chạy lại sau khi hết hỏng thì cấp mật
// khẩu mới (lần trước chưa xong), không xin thêm token thử, và ghi installed.
func TestInstall_SmokeFail(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	m, d := goodMachine(), goodDocker()
	d.fail = func(args []string) error {
		if slices.Contains(args, "-no-notify") {
			return errors.New("exit status 1")
		}
		return nil
	}
	out, err := attempt(t, testOptions(dir), m, d, nil)
	if err == nil || !strings.Contains(err.Error(), "test event did not make it through") {
		t.Fatalf("lỗi = %v\n%s", err, out)
	}
	notInstalled(t, dir, out)

	d.fail = nil
	out, err = attempt(t, testOptions(dir), m, d, nil)
	if err != nil {
		t.Fatalf("chạy lại: %v\n%s", err, out)
	}
	if !strings.Contains(out, "MATKHAUDAUTIEN000002") || !strings.Contains(out, "Đã cài xong") {
		t.Errorf("chạy lại không đưa mật khẩu mới:\n%s", out)
	}
	if d.tokens != 1 {
		t.Errorf("đã xin %d token thử, muốn một", d.tokens)
	}
}

// TestInstall_Interrupted: bấm Ctrl-C lúc sự kiện thử đang đi thì lỗi nói là bị ngắt và cách đi tiếp, mật khẩu đã đặt
// vẫn được in, và không ghi installed.
func TestInstall_Interrupted(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	out, err := attempt(t, testOptions(dir), goodMachine(), goodDocker(), func(step string) error {
		if strings.HasSuffix(step, "-no-notify") {
			return errKilled
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) || !errors.Is(err, errKilled) || !strings.Contains(err.Error(), "run siemctl install again") {
		t.Errorf("lỗi = %v\n%s", err, out)
	}
	notInstalled(t, dir, out)
}

// TestInstall_SummaryAndRerunWhenDone: lần cài xong nói địa chỉ web, việc tiếp theo và hai điều bản cài chưa làm được.
// Chạy lại trên bản đã xong thì không cấp lại mật khẩu, không ép tạo lại container, không đổi tệp nào, nhưng vẫn thử
// lại đường đi của sự kiện.
func TestInstall_SummaryAndRerunWhenDone(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	o := testOptions(dir)
	o.Names, o.IPs = []string{"may-nha"}, []string{"fd00::5"}
	m, d := goodMachine(), goodDocker()
	out, err := attempt(t, o, m, d, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{
		"https://may-nha:8086", "https://[fd00::5]:8086", "không chịu được mất máy", "CHƯA có sao lưu",
		"source create <tên> -parser sshd -tz Asia/Ho_Chi_Minh", firstPasswordOfFake,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("đầu ra thiếu %q:\n%s", want, out)
		}
	}
	installed := readFile(t, dir, installedFile)
	if !strings.HasPrefix(installed, testVersion+"\n") {
		t.Errorf("installed = %q", installed)
	}
	before := tree(t, dir)

	d.calls = nil
	out, err = attempt(t, testOptions(dir), m, d, nil)
	if err != nil {
		t.Fatalf("chạy lại: %v\n%s", err, out)
	}
	if strings.Contains(out, "MATKHAUDAUTIEN") || d.passwords != 1 {
		t.Errorf("bản đã xong mà vẫn cấp mật khẩu (%d lần):\n%s", d.passwords, out)
	}
	for _, c := range d.commands() {
		if strings.Contains(c, "-reissue") || strings.Contains(c, "--force-recreate") {
			t.Errorf("lệnh %q không được chạy trên bản đã xong", c)
		}
	}
	if !slices.ContainsFunc(d.commands(), func(c string) bool { return strings.Contains(c, "-no-notify") }) {
		t.Error("không thử lại đường đi của sự kiện")
	}
	if !slices.Equal(before, tree(t, dir)) {
		t.Error("chạy lại đã đổi thư mục cài")
	}
}

// TestInstall_UnexpectedSecretOutput: hai lệnh trả bí mật mà in ra thứ khác dạng (một cảnh báo lọt vào stdout) thì
// lệnh cài dừng, không in thứ đó như mật khẩu và không cất nó như token.
func TestInstall_UnexpectedSecretOutput(t *testing.T) {
	t.Parallel()
	const noise = "WARNING: something went to stdout\n"
	for _, tt := range []struct {
		command string
		want    string
	}{
		{"first-admin", "not a password"},
		{"setup", "printed no token"},
	} {
		t.Run(tt.command, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			d := goodDocker()
			d.noise = map[string]string{tt.command: noise}
			out, err := attempt(t, testOptions(dir), goodMachine(), d, nil)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("lỗi = %v, muốn %q\n%s", err, tt.want, out)
			}
			if strings.Contains(out, "WARNING") {
				t.Errorf("thứ lạ trên stdout lọt ra đầu ra:\n%s", out)
			}
			if tt.command == "setup" {
				if _, err := os.Stat(filepath.Join(dir, "secrets", smokeTokenName)); err == nil {
					t.Error("đã cất thứ không phải token")
				}
			}
		})
	}
}

// TestHost_HTTPGet: trả đúng mã và thân, và không đi theo chuyển hướng: câu trả lời phải đến từ đúng cổng đã hỏi.
func TestHost_HTTPGet(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/di" {
			http.Redirect(w, r, "/den", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("chua"))
	}))
	t.Cleanup(server.Close)
	status, body, err := Host{}.HTTPGet(t.Context(), server.URL+"/readyz")
	if err != nil || status != http.StatusServiceUnavailable || string(body) != "chua" {
		t.Errorf("= %d, %q, %v", status, body, err)
	}
	if status, _, err := (Host{}).HTTPGet(t.Context(), server.URL+"/di"); err != nil || status != http.StatusFound {
		t.Errorf("chuyển hướng = %d, %v; muốn 302 nguyên vẹn", status, err)
	}
}
