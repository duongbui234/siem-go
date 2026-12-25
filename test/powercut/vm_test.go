//go:build powercut

package powercut

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// vm là một máy ảo đang chạy.
type vm struct {
	machine
	key    string // khoá riêng SSH của root
	cmd    *exec.Cmd
	output bytes.Buffer  // stdout và stderr của QEMU; chỉ đọc sau khi exited đóng
	exited chan struct{} // đóng khi tiến trình QEMU đã được thu dọn
}

// boot bật máy ảo từ ổ disk và chờ SSH trả lời, tối đa ba phút. Màn hình nối tiếp ghi vào disk + ".log".
// Máy ảo bị giết khi bài kết thúc, dù bài hỏng ở đâu.
func boot(ctx context.Context, t *testing.T, disk, key, seed string) *vm {
	t.Helper()
	v := &vm{
		machine: machine{disk: disk, console: disk + ".log", ssh: freePort(t), ingest: freePort(t), seed: seed},
		key:     key, exited: make(chan struct{}),
	}
	// Không dùng CommandContext: nó cũng gửi SIGKILL khi ctx hết hạn, và lần chết đó không phân biệt được với
	// cú cắt điện của bài.
	v.cmd = exec.Command("qemu-system-x86_64", v.args()...) //nolint:gosec,noctx // G204: tham số do bài dựng
	v.cmd.Stdout, v.cmd.Stderr = &v.output, &v.output
	v.cmd.SysProcAttr = &syscall.SysProcAttr{
		// Nhóm riêng: Ctrl-C ở terminal gửi SIGINT cho cả nhóm đang đứng trước, tức gồm QEMU, và QEMU thoát êm
		// khi nhận nó. Máy ảo chỉ được chết theo cách bài đã chọn.
		Setpgid: true,
		// Bài chết đột ngột thì kernel giết QEMU theo: không còn máy ảo 4 GB nào chạy mà không ai biết.
		Pdeathsig: syscall.SIGKILL,
	}
	if err := v.cmd.Start(); err != nil {
		t.Fatalf("bật QEMU: %v", err)
	}
	go func() {
		_ = v.cmd.Wait() // cut đọc ProcessState, nên lỗi ở đây không cần
		close(v.exited)
	}()
	t.Cleanup(v.kill)

	if err := checkArgs(v.commandLine(ctx, t)); err != nil {
		t.Fatalf("KHÔNG CHẠY: %v", err)
	}
	v.wait(ctx, t, "SSH trả lời", 3*time.Minute, time.Second, func(ctx context.Context) (bool, string) {
		_, err := v.ssh(ctx, nil, "true")
		return err == nil, fmt.Sprint(err)
	})
	return v
}

// commandLine đọc tham số thật của tiến trình QEMU, bỏ tên chương trình. Start về ngay khi exec thành công, mà lúc đó kernel có
// khi chưa đặt xong tham số và /proc còn trống, nên phải đọc lại tới khi có.
func (v *vm) commandLine(ctx context.Context, t *testing.T) []string {
	t.Helper()
	for range 100 {
		line, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", v.cmd.Process.Pid))
		if err != nil {
			t.Fatalf("đọc dòng lệnh của QEMU: %v", err)
		}
		if len(line) > 0 {
			return strings.Split(strings.TrimRight(string(line), "\x00"), "\x00")[1:]
		}
		sleep(ctx, t, 20*time.Millisecond)
	}
	t.Fatalf("QEMU không có dòng lệnh nào trong /proc: %s", v.output.String())
	return nil
}

// kill giết QEMU và chờ nó được thu dọn. Gọi nhiều lần được.
func (v *vm) kill() {
	_ = v.cmd.Process.Kill() // đã chết thì trả lỗi, đúng thứ ta muốn
	<-v.exited
}

// cut cắt điện: SIGKILL tiến trình QEMU, và chắc rằng nó chết vì đúng tín hiệu đó. QEMU đã tự thoát từ trước
// thì vòng này không đo gì, nên là lỗi.
func (v *vm) cut(t *testing.T) {
	t.Helper()
	select {
	case <-v.exited:
		t.Fatalf("QEMU đã tự thoát trước lúc cắt điện: %v\n%s", v.cmd.ProcessState, v.output.String())
	default:
	}
	v.kill()
	if st, ok := v.cmd.ProcessState.Sys().(syscall.WaitStatus); !ok || st.Signal() != syscall.SIGKILL {
		t.Fatalf("QEMU chết vì %v, muốn SIGKILL", v.cmd.ProcessState)
	}
}

// poweroff tắt máy ảo êm và chờ QEMU thoát, tối đa một phút.
func (v *vm) poweroff(ctx context.Context, t *testing.T) {
	t.Helper()
	_, _ = v.ssh(ctx, nil, "systemctl poweroff") // kết nối đứt giữa chừng là bình thường
	select {
	case <-v.exited:
	case <-time.After(time.Minute):
		t.Fatal("máy ảo không tự tắt sau một phút")
	case <-ctx.Done():
		t.Fatal(context.Cause(ctx))
	}
	if !v.cmd.ProcessState.Success() {
		t.Fatalf("QEMU thoát %v: %s", v.cmd.ProcessState, v.output.String())
	}
}

// ssh chạy script bằng sh trong máy ảo, với quyền root, và trả stdout. Lỗi mang phần cuối của stderr.
func (v *vm) ssh(ctx context.Context, stdin io.Reader, script string) (string, error) {
	cmd := exec.CommandContext(ctx, "ssh", "-q", "-i", v.key, "-p", strconv.Itoa(v.machine.ssh), //nolint:gosec // G204: script là hằng của bài
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes",
		"-o", "ConnectTimeout=5", "-o", "ServerAliveInterval=5", "root@127.0.0.1", script)
	var stdout, stderr bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("%w: %s", err, tail(stderr.String()))
	}
	return stdout.String(), nil
}

// must như ssh, nhưng lỗi thì dừng bài. what nói đang làm gì, cho người đọc kết quả.
func (v *vm) must(ctx context.Context, t *testing.T, what string, stdin io.Reader, script string) string {
	t.Helper()
	out, err := v.ssh(ctx, stdin, script)
	if err != nil {
		t.Fatalf("%s: %v\n%s", what, err, tail(out))
	}
	return strings.TrimSpace(out)
}

// callLimit là hạn của một lệnh trong máy ảo. Lệnh nặng nhất là công cụ của Kafka, một JVM mới mỗi lần: 3 giây lúc máy yên,
// quá 20 giây khi máy chủ có hàng chục tiến trình tranh CPU.
const callLimit = time.Minute

// wait gọi check mỗi every tới khi nó báo xong. Quá limit thì dừng bài, kèm trạng thái cuối cùng check thấy và
// phần cuối màn hình của máy ảo. Mỗi lần gọi check có tối đa callLimit, để một lệnh treo không ăn hết hạn.
func (v *vm) wait(ctx context.Context, t *testing.T, what string, limit, every time.Duration, check func(context.Context) (bool, string)) {
	t.Helper()
	ctx, cancel := context.WithTimeoutCause(ctx, limit, fmt.Errorf("quá %v", limit))
	defer cancel()
	state := "chưa hỏi được lần nào"
	for {
		one, done := context.WithTimeout(ctx, callLimit)
		ok, now := check(one)
		done()
		if ok {
			return
		}
		if ctx.Err() == nil {
			state = now
		}
		select {
		case <-time.After(every):
		case <-v.exited:
			t.Fatalf("chờ %s: QEMU đã thoát: %v\n%s", what, v.cmd.ProcessState, v.output.String())
		case <-ctx.Done():
			console, _ := os.ReadFile(v.console)
			t.Fatalf("chờ %s: %v; lần hỏi cuối: %s\nmàn hình máy ảo:\n%s", what, context.Cause(ctx), state, tail(string(console)))
		}
	}
}

// residentMiB đọc phần RAM mà tiến trình QEMU đang giữ thật trên máy chủ.
func (v *vm) residentMiB() int {
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", v.cmd.Process.Pid))
	if err != nil {
		return 0
	}
	_, rest, _ := strings.Cut(string(status), "VmRSS:")
	kib, _ := strconv.Atoi(strings.TrimSpace(strings.SplitN(rest, "kB", 2)[0]))
	return kib / 1024
}

// overlay tạo ổ phủ mới trên base, ở path. Ổ nền chỉ được đọc, nên nhiều máy ảo dùng chung được.
func overlay(ctx context.Context, t *testing.T, base, path string) {
	t.Helper()
	run(ctx, t, nil, "qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", base, path)
}

// run chạy một lệnh trên máy chủ và trả stdout; lỗi thì dừng bài.
func run(ctx context.Context, t *testing.T, env []string, name string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: lệnh là hằng của bài
	cmd.Env = append(os.Environ(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, tail(stderr.String()))
	}
	return strings.TrimSpace(stdout.String())
}

// freePort trả một cổng loopback đang trống. Giữa lúc trả và lúc QEMU mở, chương trình khác vẫn lấy được nó;
// khi đó QEMU thoát ngay và bài nói rõ.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	addr, ok := l.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("cổng vừa mở không phải TCP")
	}
	return addr.Port
}

// tail trả 1.500 byte cuối của s: đủ để thấy lỗi, không ngập đầu ra.
func tail(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 1500 {
		return "…" + s[len(s)-1500:]
	}
	return s
}
