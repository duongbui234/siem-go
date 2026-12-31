package installer

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	platforminstall "github.com/duongbui234/siem-go/internal/platform/install"
)

// Bản thử (LLD 13 mục 3.10, T-88): dựng riêng, có loggen; không bao giờ đè bản thật và bản thật không bao giờ cấp token
// cho loggen.

// demoOptions là một lần gõ `siemctl install -demo -dir dir`.
func demoOptions(dir string) Options { return Options{Dir: dir, Version: testVersion, Demo: true} }

// demoMachine là máy và Docker giả có thêm image loggen cùng phiên bản.
func demoMachine() (*fakeMachine, *fakeDocker) {
	m, d := goodMachine(), goodDocker()
	d.images["siem-go-loggen:"+testVersion] = testVersion
	return m, d
}

// TestInstall_Demo: bản thử mặc định tách tên dự án, dải mạng, cổng; có nguồn gia-lap, token và loggen; không có unit
// systemd để không đè unit của bản thật; chạy lại không tạo nguồn hay token thứ hai.
func TestInstall_Demo(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "siem-go-demo")
	m, d := demoMachine()
	out, err := run(t, demoOptions(dir), m, d)
	if err != nil {
		t.Fatalf("cài bản thử: %v\n%s", err, out)
	}
	env := readFile(t, dir, "compose.env")
	for _, want := range []string{
		"SINGLE_PROJECT=siem-go-demo\n", "SINGLE_NET=10.91.85\n", "SINGLE_INGEST_PORT=8544\n",
		"COMPOSE_PROFILES=demo\n", "SINGLE_LOGGEN_IMAGE=siem-go-loggen:" + testVersion + "\n",
	} {
		if !strings.Contains(env, want) {
			t.Errorf("compose.env thiếu %q:\n%s", want, env)
		}
	}
	if mark := readFile(t, dir, installedFile); !strings.HasSuffix(mark, "\ndemo\n") {
		t.Errorf("tệp installed = %q, muốn ghi demo", mark)
	}
	if !slices.Equal(d.sources, []string{platforminstall.DemoSource}) || readFile(t, dir, "secrets/SINGLE_LOGGEN_TOKEN") == "" {
		t.Errorf("nguồn = %v, muốn gia-lap có token", d.sources)
	}
	if !slices.Contains(d.running, serviceLoggen) {
		t.Errorf("loggen không chạy: %v", d.running)
	}
	if _, err := os.Stat(filepath.Join(dir, "siem-go.service")); err == nil {
		t.Error("bản thử không được sinh unit systemd: tên trùng unit của bản thật")
	}
	if !strings.Contains(out, "log GIẢ") || strings.Contains(out, "storage.sh") {
		t.Errorf("bảng tổng kết của bản thử phải nói là log giả và không nhắc sao lưu:\n%s", out)
	}

	tokens := d.tokens
	if out, err := run(t, demoOptions(dir), m, d); err != nil {
		t.Fatalf("chạy lại: %v\n%s", err, out)
	}
	if len(d.sources) != 1 || d.tokens != tokens {
		t.Errorf("chạy lại sinh thêm: %d nguồn, %d token (trước %d)", len(d.sources), d.tokens, tokens)
	}
}

// TestInstall_DemoNeedsLoggenImage: chưa dựng image loggen thì dừng ở bước kiểm máy, nói cách dựng.
func TestInstall_DemoNeedsLoggenImage(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "demo")
	out, err := run(t, demoOptions(dir), goodMachine(), goodDocker())
	if err == nil || !strings.Contains(out, "make image-loggen LOGGEN_IMAGE=siem-go-loggen:"+testVersion) {
		t.Fatalf("cài = %v, muốn đòi image loggen:\n%s", err, out)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("kiểm máy hỏng mà đã tạo thư mục cài")
	}
}

// TestInstall_DemoNeverOnReal_T88: -demo trên bản thật, lệnh cài thường trên bản thử, và -demo trên bản cài script đều bị
// từ chối mà không đổi gì; bản thật không đưa token loggen cho Compose; thêm profile demo bằng tay thì lệnh nào cũng dừng.
func TestInstall_DemoNeverOnReal_T88(t *testing.T) {
	t.Parallel()

	t.Run("-demo trên bản thật", func(t *testing.T) {
		t.Parallel()
		dir, m, d := installedFixture(t)
		d.images["siem-go-loggen:"+testVersion] = testVersion
		before := readFile(t, dir, "compose.env")
		out, err := run(t, demoOptions(dir), m, d)
		if err == nil || !strings.Contains(err.Error(), "holds a real installation") {
			t.Fatalf("cài = %v, muốn từ chối:\n%s", err, out)
		}
		if len(d.calls) != 0 || len(d.sources) != 0 || readFile(t, dir, "compose.env") != before {
			t.Errorf("bị từ chối mà vẫn đụng: %d lệnh compose, nguồn %v", len(d.calls), d.sources)
		}
	})

	t.Run("cài thường trên bản thử", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(t.TempDir(), "demo")
		m, d := demoMachine()
		if out, err := run(t, demoOptions(dir), m, d); err != nil {
			t.Fatalf("cài bản thử: %v\n%s", err, out)
		}
		d.calls = nil
		out, err := run(t, testOptions(dir), m, d)
		if err == nil || !strings.Contains(err.Error(), "holds a demo installation") || len(d.calls) != 0 {
			t.Fatalf("cài = %v (%d lệnh), muốn từ chối:\n%s", err, len(d.calls), out)
		}
	})

	t.Run("-demo trên bản cài script", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		writeFiles(t, dir, map[string]string{"secrets.env": "SIEM_INSTALL_KEY=x\n"}) //nolint:gosec // G101: khoá giả của bài
		m, d := demoMachine()
		out, err := run(t, demoOptions(dir), m, d)
		if err == nil || !strings.Contains(err.Error(), "holds a real installation") || len(d.calls) != 0 {
			t.Fatalf("cài = %v (%d lệnh), muốn từ chối:\n%s", err, len(d.calls), out)
		}
	})

	t.Run("bản thật không cấp token loggen", func(t *testing.T) {
		t.Parallel()
		dir, _, d := installedFixture(t)
		// Tiếp quản bản cài script để lại token này trong secrets/.
		writeFiles(t, dir, map[string]string{"secrets/SINGLE_LOGGEN_TOKEN": "sgt_token-cu"}) //nolint:gosec // G101: token giả của bài
		if err := Passthrough(t.Context(), dir, []string{"--profile", "demo", "up", "-d"}, testEnv(), d, nil, io.Discard, io.Discard); err != nil {
			t.Fatal(err)
		}
		if got := setting(d.calls[len(d.calls)-1], "SINGLE_LOGGEN_TOKEN"); got != "" {
			t.Errorf("token loggen đưa cho Compose = %q, muốn rỗng", got)
		}
	})

	t.Run("thêm profile demo bằng tay", func(t *testing.T) {
		t.Parallel()
		dir, _, d := installedFixture(t)
		env := readFile(t, dir, "compose.env")
		writeFiles(t, dir, map[string]string{"compose.env": env + "COMPOSE_PROFILES=demo\n"})
		err := Passthrough(t.Context(), dir, []string{"up", "-d"}, testEnv(), d, nil, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "disagree on whether this is a demo") || len(d.calls) != 0 {
			t.Errorf("Passthrough = %v (%d lệnh), muốn từ chối", err, len(d.calls))
		}
	})
}

// TestUpgrade_KeepsDemoMark: nâng cấp bản thử vẫn là bản thử, không bị coi là sửa tay.
func TestUpgrade_KeepsDemoMark(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "demo")
	m, d := demoMachine()
	if out, err := run(t, demoOptions(dir), m, d); err != nil {
		t.Fatalf("cài bản thử: %v\n%s", err, out)
	}
	d.images["siem-go:"+nextVersion] = nextVersion
	m.follows = d
	if out, err := upgrade(t, upgradeOptions(t, dir), m, d, nil); err != nil {
		t.Fatalf("nâng cấp: %v\n%s", err, out)
	}
	if mark := readFile(t, dir, installedFile); !strings.HasPrefix(mark, nextVersion+"\n") || !strings.HasSuffix(mark, "\ndemo\n") {
		t.Errorf("tệp installed = %q", mark)
	}
}

// TestOptions_DemoNotAdopt: -demo đi với -adopt là lỗi của người gõ.
func TestOptions_DemoNotAdopt(t *testing.T) {
	t.Parallel()
	o := demoOptions("/tmp/x")
	o.Adopt = true
	if err := o.Validate(); err == nil || !strings.Contains(err.Error(), "-demo, -adopt") {
		t.Errorf("Validate = %v", err)
	}
}
