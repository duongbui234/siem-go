package installer

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
	if free, err := h.FreeDisk(t.TempDir()); err != nil || free == 0 {
		t.Errorf("FreeDisk = %d, %v", free, err)
	}
	if _, err := h.FreeDisk(filepath.Join(t.TempDir(), "khong-co")); err == nil {
		t.Error("FreeDisk trên thư mục không có = nil, muốn lỗi")
	}
	if maxError, _, err := h.Clock(); err != nil || maxError < 0 {
		t.Errorf("Clock = %v, %v", maxError, err)
	}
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
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o700); err != nil { //nolint:gosec // G306: tệp chạy được của bài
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
