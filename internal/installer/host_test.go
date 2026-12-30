package installer

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// TestMemTotal: đọc đúng dòng MemTotal tính bằng kB, và báo lỗi thay vì trả 0 khi không thấy nó.
func TestMemTotal(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, meminfo string
		want          uint64
		fails         bool
	}{
		{name: "thường", meminfo: "MemTotal:       16238412 kB\nMemFree:  1 kB\n", want: 16238412 * 1024},
		{name: "không có dòng đó", meminfo: "MemFree: 1 kB\n", fails: true},
		{name: "đơn vị lạ", meminfo: "MemTotal: 16 GB\n", fails: true},
		{name: "không phải số", meminfo: "MemTotal: nhieu kB\n", fails: true},
		{name: "rỗng", fails: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := memTotal([]byte(tt.meminfo))
			if (err != nil) != tt.fails || got != tt.want {
				t.Errorf("memTotal = %d, %v; muốn %d, lỗi %v", got, err, tt.want, tt.fails)
			}
		})
	}
}

// TestHost: các phép đo thật trên máy đang chạy test trả giá trị có nghĩa, và một cổng đang có người nghe bị nhận ra
// là bận.
func TestHost(t *testing.T) {
	t.Parallel()
	h := Host{}
	if h.CPUs() < 1 {
		t.Error("CPUs < 1")
	}
	if total, err := h.Memory(); err != nil || total < 1<<20 {
		t.Errorf("Memory = %d, %v", total, err)
	}
	if free, total, err := h.Disk(t.TempDir()); err != nil || free == 0 || total < free {
		t.Errorf("Disk = %d, %d, %v", free, total, err)
	}
	if _, _, err := h.Disk(filepath.Join(t.TempDir(), "khong-co")); err == nil {
		t.Error("Disk trên thư mục không có = nil, muốn lỗi")
	}
	if maxError, _, err := h.Clock(); err != nil || maxError < 0 {
		t.Errorf("Clock = %v, %v", maxError, err)
	}
	if name, err := h.Hostname(); err != nil || name == "" {
		t.Errorf("Hostname = %q, %v", name, err)
	}
	t.Log("múi giờ của máy chạy test:", h.TimeZone())
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	busy := l.Addr().String()
	_, port, err := net.SplitHostPort(busy)
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{busy, ":" + port} {
		if err := h.CanListen(addr); err == nil {
			t.Errorf("CanListen(%s) = nil khi cổng đang bận", addr)
		}
	}
}

// fakeDockerCLI viết một chương trình "docker" bằng sh vào thư mục tạm và trả CLI gọi nó. script nhận đối số trong
// "$*".
func fakeDockerCLI(t *testing.T, script string) CLI {
	t.Helper()
	path := filepath.Join(t.TempDir(), "docker")
	// Giữ ForkLock để không bài song song nào fork trong lúc fd ghi còn mở: tiến trình con sẽ giữ fd đó tới khi nó exec,
	// và chạy script đúng lúc ấy thì Linux trả "text file busy" (golang/go#22315).
	syscall.ForkLock.RLock()
	err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o700) //nolint:gosec // G306: tệp chạy được của bài
	syscall.ForkLock.RUnlock()
	if err != nil {
		t.Fatal(err)
	}
	return CLI{Path: path, Env: []string{"PATH=/usr/bin:/bin"}}
}

// TestCLI: mỗi câu hỏi gọi đúng lệnh docker và đọc đúng câu trả lời; image không có là found = false chứ không phải
// lỗi; lệnh hỏng thì lỗi mang lời của Docker.
func TestCLI(t *testing.T) {
	t.Parallel()
	cli := fakeDockerCLI(t, `case "$*" in
  "version --format {{.Server.Version}}") echo 29.10.2 ;;
  "compose version --short") echo 5.8.1 ;;
  "context inspect --format {{.Endpoints.docker.Host}}") echo unix:///var/run/docker.sock ;;
  "info --format {{.DockerRootDir}}") echo /var/lib/docker ;;
  "volume ls --format {{.Name}}") printf 'a_kafka\nb_postgres\n' ;;
  "ps --filter label=com.docker.compose.project=p --format "*) printf 'postgres\nsiem-go\n' ;;
  *" -- co:nhan") echo v1.0.0 ;;
  *" -- khong:nhan") echo '<no value>' ;;
  *" -- khong:co") echo 'Error response from daemon: No such image: khong:co' >&2; exit 1 ;;
  *) echo 'dong dau' >&2; echo 'daemon hong' >&2; exit 1 ;;
esac
`)
	ctx := t.Context()
	// same kiểm một câu hỏi trả chuỗi.
	same := func(what, got string, err error, want string) {
		t.Helper()
		if err != nil || got != want {
			t.Errorf("%s = %q, %v; muốn %q", what, got, err, want)
		}
	}
	v, err := cli.ServerVersion(ctx)
	same("ServerVersion", v, err, "29.10.2")
	v, err = cli.ComposeVersion(ctx)
	same("ComposeVersion", v, err, "5.8.1")
	v, err = cli.Endpoint(ctx)
	same("Endpoint", v, err, "unix:///var/run/docker.sock")
	v, err = cli.DataDir(ctx)
	same("DataDir", v, err, "/var/lib/docker")
	if got, err := cli.Volumes(ctx); err != nil || !slices.Equal(got, []string{"a_kafka", "b_postgres"}) {
		t.Errorf("Volumes = %v, %v", got, err)
	}
	if got, err := cli.RunningServices(ctx, "p"); err != nil || !slices.Equal(got, []string{"postgres", "siem-go"}) {
		t.Errorf("RunningServices = %v, %v", got, err)
	}
	for image, want := range map[string]struct {
		version string
		found   bool
	}{"co:nhan": {"v1.0.0", true}, "khong:nhan": {"", true}, "khong:co": {"", false}} {
		if got, found, err := cli.ImageVersion(ctx, image); err != nil || got != want.version || found != want.found {
			t.Errorf("ImageVersion(%s) = %q, %v, %v; muốn %q, %v", image, got, found, err, want.version, want.found)
		}
	}
	if _, _, err := cli.ImageVersion(ctx, "hong:han"); err == nil || !strings.Contains(err.Error(), "dong dau; daemon hong") {
		t.Errorf("lỗi = %v, muốn mang lời của Docker", err)
	}
	remote := cli
	remote.Env = append(slices.Clone(cli.Env), "DOCKER_HOST=tcp://10.0.0.5:2375")
	v, err = remote.Endpoint(ctx)
	same("Endpoint với DOCKER_HOST", v, err, "tcp://10.0.0.5:2375")

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := cli.ServerVersion(cancelled); err == nil {
		t.Error("ctx đã huỷ mà vẫn chạy được lệnh")
	}
}

// TestZoneName: chỉ lấy tên múi giờ khi đường dẫn có đúng dạng của tzdata, và chỉ những chữ được phép.
func TestZoneName(t *testing.T) {
	t.Parallel()
	for path, want := range map[string]string{
		"/usr/share/zoneinfo/Asia/Ho_Chi_Minh": "Asia/Ho_Chi_Minh",
		"/usr/share/zoneinfo/Etc/GMT+7":        "Etc/GMT+7",
		"/etc/localtime":                       "",
		"/usr/share/zoneinfo/a b":              "",
		"/usr/share/zoneinfo/":                 "",
	} {
		if got := zoneName(path); got != want {
			t.Errorf("zoneName(%q) = %q, muốn %q", path, got, want)
		}
	}
}

// TestCLI_Compose: lệnh Compose nhận đúng đối số, đúng môi trường được đưa (không phải của tiến trình test), đầu vào
// và đầu ra; thoát khác 0 là lỗi; huỷ context thì tiến trình bị báo dừng.
func TestCLI_Compose(t *testing.T) {
	t.Parallel()
	cli := fakeDockerCLI(t, `case "$*" in
  "compose up") echo "$BI_MAT"; cat; echo loi >&2 ;;
  "compose hong") exit 3 ;;
  "compose cho") trap 'echo dung; exit 0' TERM; echo san; while :; do sleep 0.05; done ;;
esac
`)
	env := []string{"PATH=/usr/bin:/bin", "BI_MAT=chi-trong-moi-truong"}
	var out, errOut bytes.Buffer
	call := Call{Args: []string{"up"}, Env: env, Stdin: strings.NewReader("tu-stdin\n"), Stdout: &out, Stderr: &errOut}
	if err := cli.Compose(t.Context(), call); err != nil {
		t.Fatal(err)
	}
	if out.String() != "chi-trong-moi-truong\ntu-stdin\n" || errOut.String() != "loi\n" {
		t.Errorf("stdout %q, stderr %q", out.String(), errOut.String())
	}
	err := cli.Compose(t.Context(), Call{Args: []string{"hong"}, Env: env})
	if exit, ok := errors.AsType[*exec.ExitError](err); !ok || exit.ExitCode() != 3 {
		t.Errorf("lỗi = %v, muốn mã thoát 3", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ready, w := io.Pipe()
	var said bytes.Buffer
	done := make(chan error, 1)
	go func() {
		err := cli.Compose(ctx, Call{Args: []string{"cho"}, Env: env, Stdout: w})
		_ = w.Close()
		done <- err
	}()
	lines := bufio.NewScanner(ready)
	for lines.Scan() {
		said.WriteString(lines.Text() + " ")
		cancel() // đã nghe "san": script đã đặt bẫy
	}
	// os/exec coi context đã huỷ là lỗi kể cả khi tiến trình con thoát 0.
	if err := <-done; !errors.Is(err, context.Canceled) || said.String() != "san dung " {
		t.Errorf("lỗi = %v, script nói %q; muốn nó được báo dừng", err, said.String())
	}
}

// TestCLI_Images: mã image hỏi theo tên; image đang chạy hỏi qua container của đúng dự án và service, bỏ container
// chạy một lần và container không ở trạng thái running; không có container nào thì rỗng, không phải lỗi.
func TestCLI_Images(t *testing.T) {
	t.Parallel()
	cli := fakeDockerCLI(t, `case "$*" in
  "image inspect --format {{.Id}} -- siem-go:v1") echo sha256:moi ;;
  "ps --quiet --no-trunc --filter label=com.docker.compose.project=thu --filter label=com.docker.compose.service=siem-go --filter label=com.docker.compose.oneoff=False --filter status=running") echo abc123 ;;
  "inspect --type container --format {{.Image}} -- abc123") echo sha256:moi ;;
  ps*) ;;
  *) echo "lệnh lạ: $*" >&2; exit 1 ;;
esac
`)
	if id, err := cli.ImageID(t.Context(), "siem-go:v1"); err != nil || id != "sha256:moi" {
		t.Errorf("ImageID = %q, %v", id, err)
	}
	if id, err := cli.RunningImage(t.Context(), "thu", serviceSIEM); err != nil || id != "sha256:moi" {
		t.Errorf("RunningImage = %q, %v", id, err)
	}
	if id, err := cli.RunningImage(t.Context(), "khac", serviceSIEM); err != nil || id != "" {
		t.Errorf("không có container = %q, %v", id, err)
	}
}
