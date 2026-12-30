package installer

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Docker là những câu hỏi và việc mà bộ cài làm với Docker. CLI là bản thật; test đưa vào bản giả.
type Docker interface {
	// Endpoint trả địa chỉ của máy chủ Docker mà lệnh sẽ nói chuyện, ví dụ unix:///var/run/docker.sock.
	Endpoint(ctx context.Context) (string, error)
	// ServerVersion trả phiên bản Docker Engine.
	ServerVersion(ctx context.Context) (string, error)
	// ComposeVersion trả phiên bản plugin Compose.
	ComposeVersion(ctx context.Context) (string, error)
	// DataDir trả thư mục Docker để image và volume.
	DataDir(ctx context.Context) (string, error)
	// ImageVersion trả nhãn org.opencontainers.image.version của image; found = false khi máy không có image đó.
	ImageVersion(ctx context.Context, image string) (version string, found bool, err error)
	// ImageID trả mã của image đang có trên máy.
	ImageID(ctx context.Context, image string) (string, error)
	// RunningImage trả mã image của container đang chạy của service trong dự án, rỗng khi không có container nào chạy.
	RunningImage(ctx context.Context, project, service string) (string, error)
	// Volumes trả tên mọi volume.
	Volumes(ctx context.Context) ([]string, error)
	// RunningServices trả tên các service của dự án Compose project đang có container chạy.
	RunningServices(ctx context.Context, project string) ([]string, error)
	// ComposeFiles trả các tệp Compose mà container đang chạy của service được dựng từ đó, đọc từ nhãn của nó.
	ComposeFiles(ctx context.Context, project, service string) ([]string, error)
	// Containers trả mọi container của dự án, kể cả cái đã dừng, trừ container `compose run` chạy một lần.
	Containers(ctx context.Context, project string) ([]Container, error)
	// Compose chạy `docker compose` với đúng đối số và môi trường của call, chặn tới khi nó thoát.
	Compose(ctx context.Context, call Call) error
}

// Container là trạng thái một container mà `siemctl doctor` xem.
type Container struct {
	Service string
	// State là trạng thái của Docker: running, restarting, exited, …
	State string
	// Health là kết quả healthcheck: healthy, unhealthy, starting; rỗng khi service không khai healthcheck.
	Health string
	// Restarts là số lần Docker tự khởi động lại từ lúc container được tạo.
	Restarts  int
	StartedAt time.Time
	Image     string // mã image
}

// Call là một lần chạy `docker compose`. Env là toàn bộ môi trường của tiến trình, và là đường duy nhất bí mật đi
// vào; không đưa bí mật vào Args. Stdin nil là không có đầu vào.
type Call struct {
	Args   []string
	Env    []string
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// queryTimeout là hạn của một câu hỏi ngắn tới Docker, để một daemon treo không giữ lệnh cài đứng im.
const queryTimeout = 30 * time.Second

// CLI gọi chương trình docker. Dùng chương trình thay vì thư viện của Docker: người vận hành chạy lại được đúng lệnh
// đó bằng tay khi có lỗi, và không kéo cây phụ thuộc lớn vào siemctl. Giá trị zero dùng được.
type CLI struct {
	Path string   // chương trình docker; rỗng là "docker" trong PATH
	Env  []string // môi trường của tiến trình docker; nil là môi trường của tiến trình này
}

// output chạy `docker args…` và trả stdout đã cắt khoảng trắng hai đầu. Lỗi mang mã thoát và vài dòng cuối của
// stderr, chỗ Docker nói vì sao; không mang đối số hay môi trường. ctx huỷ thì tiến trình bị giết.
func (c CLI) output(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, cmp.Or(c.Path, "docker"), args...) //nolint:gosec // G204: đối số do mã này soạn, không đi qua shell
	cmd.Env = c.Env
	// Tiến trình con của docker còn giữ ống sau khi nó bị giết thì Wait không được treo theo.
	cmd.WaitDelay = 5 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", &commandError{command: args[0], stderr: lastLines(stderr.String(), 5), err: err}
	}
	return strings.TrimSpace(stdout.String()), nil
}

// commandError là một lệnh docker thất bại.
type commandError struct {
	command string // từ đầu tiên sau "docker"
	stderr  string
	err     error
}

// Error ghép tên lệnh, mã thoát và lời của Docker.
func (e *commandError) Error() string {
	if e.stderr == "" {
		return fmt.Sprintf("docker %s: %v", e.command, e.err)
	}
	return fmt.Sprintf("docker %s: %v: %s", e.command, e.err, e.stderr)
}

// Unwrap cho errors.Is và errors.As nhìn tới lỗi của os/exec hay context.
func (e *commandError) Unwrap() error { return e.err }

// lastLines trả tối đa n dòng cuối, không rỗng, của s.
func lastLines(s string, n int) string {
	var lines []string
	for l := range strings.SplitSeq(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	return strings.Join(lines[max(0, len(lines)-n):], "; ")
}

// Endpoint đọc DOCKER_HOST trước, vì nó thắng context; không có thì hỏi context đang chọn.
func (c CLI) Endpoint(ctx context.Context) (string, error) {
	if host := c.getenv("DOCKER_HOST"); host != "" {
		return host, nil
	}
	return c.output(ctx, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
}

// getenv đọc một biến từ đúng môi trường sẽ đưa cho docker.
func (c CLI) getenv(name string) string {
	if c.Env == nil {
		return os.Getenv(name)
	}
	value := ""
	for _, kv := range c.Env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == name {
			value = v // biến khai hai lần thì lần sau thắng, như os/exec
		}
	}
	return value
}

// ServerVersion hỏi daemon, nên cũng là phép thử "nối được Docker không".
func (c CLI) ServerVersion(ctx context.Context) (string, error) {
	return c.output(ctx, "version", "--format", "{{.Server.Version}}")
}

// ComposeVersion hỏi plugin Compose; thiếu plugin là lỗi.
func (c CLI) ComposeVersion(ctx context.Context) (string, error) {
	return c.output(ctx, "compose", "version", "--short")
}

// DataDir trả DockerRootDir của daemon.
func (c CLI) DataDir(ctx context.Context) (string, error) {
	return c.output(ctx, "info", "--format", "{{.DockerRootDir}}")
}

// ImageVersion đọc nhãn phiên bản mà Dockerfile gắn. Image không có thì found = false, không phải lỗi.
func (c CLI) ImageVersion(ctx context.Context, image string) (string, bool, error) {
	// "--" để một tên image bắt đầu bằng "-" không bị đọc thành cờ.
	out, err := c.output(ctx, "image", "inspect", "--format", `{{index .Config.Labels "org.opencontainers.image.version"}}`, "--", image)
	if failed, ok := errors.AsType[*commandError](err); ok && strings.Contains(failed.stderr, "No such image") {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if out == "<no value>" {
		out = ""
	}
	return out, true, nil
}

// ImageID đọc mã image, thứ đổi theo nội dung chứ không theo tên.
func (c CLI) ImageID(ctx context.Context, image string) (string, error) {
	return c.output(ctx, "image", "inspect", "--format", "{{.Id}}", "--", image)
}

// RunningImage tìm container đang chạy của service (bỏ container `compose run` chạy một lần) rồi hỏi nó dùng image
// nào. Container đang bật lại vì hỏng không tính là đang chạy.
func (c CLI) RunningImage(ctx context.Context, project, service string) (string, error) {
	out, err := c.output(ctx, "ps", "--quiet", "--no-trunc",
		"--filter", "label=com.docker.compose.project="+project,
		"--filter", "label=com.docker.compose.service="+service,
		"--filter", "label=com.docker.compose.oneoff=False",
		"--filter", "status=running")
	if err != nil {
		return "", err
	}
	ids := strings.Fields(out)
	if len(ids) == 0 {
		return "", nil
	}
	return c.output(ctx, "inspect", "--type", "container", "--format", "{{.Image}}", "--", ids[0])
}

// ComposeFiles đọc nhãn config_files mà Compose gắn lên container: đó là tệp thật đã dựng ra nó, kể cả khi symlink
// current đã trỏ sang bản khác.
func (c CLI) ComposeFiles(ctx context.Context, project, service string) ([]string, error) {
	out, err := c.output(ctx, "ps", "--filter", "label=com.docker.compose.project="+project,
		"--filter", "label=com.docker.compose.service="+service,
		"--filter", "label=com.docker.compose.oneoff=False",
		"--format", `{{.Label "com.docker.compose.project.config_files"}}`)
	if err != nil {
		return nil, err
	}
	first, _, _ := strings.Cut(out, "\n")
	return splitList(strings.TrimSpace(first)), nil
}

// Volumes liệt kê theo tên chứ không lọc nhãn của Compose: volume chép về từ bản sao không mang nhãn.
func (c CLI) Volumes(ctx context.Context) ([]string, error) {
	out, err := c.output(ctx, "volume", "ls", "--format", "{{.Name}}")
	if err != nil {
		return nil, err
	}
	return strings.Fields(out), nil
}

// RunningServices đọc nhãn mà Compose gắn lên container của nó.
func (c CLI) RunningServices(ctx context.Context, project string) ([]string, error) {
	out, err := c.output(ctx, "ps", "--filter", "label=com.docker.compose.project="+project,
		"--format", `{{.Label "com.docker.compose.service"}}`)
	if err != nil {
		return nil, err
	}
	return strings.Fields(out), nil
}

// containerFormat in đúng những trường cần, mỗi container một dòng. Không in cả `{{json .}}`: bản đó mang biến môi
// trường của container.
const containerFormat = `{{index .Config.Labels "com.docker.compose.service"}}|{{.State.Status}}|` +
	`{{if .State.Health}}{{.State.Health.Status}}{{end}}|{{.RestartCount}}|{{.State.StartedAt}}|{{.Image}}`

// Containers liệt kê container theo nhãn của Compose rồi hỏi từng cái. Một lần `inspect` cho cả danh sách.
func (c CLI) Containers(ctx context.Context, project string) ([]Container, error) {
	out, err := c.output(ctx, "ps", "--all", "--quiet", "--no-trunc",
		"--filter", "label=com.docker.compose.project="+project,
		"--filter", "label=com.docker.compose.oneoff=False")
	if err != nil {
		return nil, err
	}
	ids := strings.Fields(out)
	if len(ids) == 0 {
		return nil, nil
	}
	out, err = c.output(ctx, append([]string{"inspect", "--type", "container", "--format", containerFormat, "--"}, ids...)...)
	if err != nil {
		return nil, err
	}
	return parseContainers(out)
}

// parseContainers đọc đầu ra theo containerFormat. Dòng sai dạng là lỗi: đoán thì có thể báo xanh cho container hỏng.
func parseContainers(out string) ([]Container, error) {
	var list []Container
	for line := range strings.Lines(out) {
		fields := strings.Split(strings.TrimSpace(line), "|")
		if len(fields) != 6 {
			return nil, fmt.Errorf("docker inspect: unexpected line %q", line)
		}
		restarts, err := strconv.Atoi(fields[3])
		if err != nil {
			return nil, fmt.Errorf("docker inspect: restart count %q: %w", fields[3], err)
		}
		started, err := time.Parse(time.RFC3339Nano, fields[4])
		if err != nil {
			return nil, fmt.Errorf("docker inspect: start time %q: %w", fields[4], err)
		}
		list = append(list, Container{Service: fields[0], State: fields[1], Health: fields[2], Restarts: restarts, StartedAt: started, Image: fields[5]})
	}
	return list, nil
}

// composeStopDelay là lúc chờ Compose tự dừng sau khi được báo, trước khi bị giết.
const composeStopDelay = 30 * time.Second

// Compose không có hạn riêng: tải image lần đầu và `up --wait` có hạn của chúng. ctx huỷ thì gửi SIGTERM để Compose
// dừng container nó đang chạy, thay vì giết ngang và để lại chúng.
func (c CLI) Compose(ctx context.Context, call Call) error {
	cmd := exec.CommandContext(ctx, cmp.Or(c.Path, "docker"), append([]string{"compose"}, call.Args...)...) //nolint:gosec // G204: đối số do mã này soạn hay do chính người chạy gõ, không đi qua shell
	cmd.Env = call.Env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = call.Stdin, call.Stdout, call.Stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = composeStopDelay
	if err := cmd.Run(); err != nil {
		return &commandError{command: "compose", err: err}
	}
	return nil
}
