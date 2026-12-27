package siemctl_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"

	"github.com/duongbui234/siem-go/internal/siemctl"
)

// openPTY mở một terminal giả: master là phía bàn phím và màn hình, slave là thứ chương trình coi là stdin.
func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("%v: %v", errNoPTY, err)
	}
	t.Cleanup(func() { _ = master.Close() })
	fd := int(master.Fd())
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Skipf("%v: %v", errNoPTY, err)
	}
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Skipf("%v: %v", errNoPTY, err)
	}
	slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0) //nolint:gosec // G304: số do kernel cấp
	if err != nil {
		t.Skipf("%v: %v", errNoPTY, err)
	}
	t.Cleanup(func() { _ = slave.Close() })
	return master, slave
}

// echo cho biết terminal f có đang hiện chữ gõ không.
func echo(t *testing.T, f *os.File) bool {
	t.Helper()
	st, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	return st.Lflag&unix.ECHO != 0
}

// TestSecret_NoEcho_T11: trên một terminal thật, chữ gõ không hiện ra, câu trả lời vẫn tới đủ, và terminal trở lại như trước, kể cả khi bị
// Ctrl-C giữa lúc gõ. Quên ca sau thì shell của người dùng không hiện chữ nào nữa sau khi lệnh thoát.
func TestSecret_NoEcho_T11(t *testing.T) {
	t.Parallel()
	master, slave := openPTY(t)
	in := siemctl.OpenStdin(slave)
	if in.Secret == nil || in.Password == nil || !term.IsTerminal(int(slave.Fd())) || !echo(t, slave) {
		t.Fatal("terminal giả không giống terminal")
	}

	// Đọc màn hình trên goroutine riêng: Read của terminal giả không có hạn. Nó thoát khi Cleanup đóng master.
	var screen struct {
		sync.Mutex
		strings.Builder
	}
	go func() {
		buf := make([]byte, 256)
		for {
			n, err := master.Read(buf)
			if err != nil {
				return
			}
			screen.Lock()
			_, _ = screen.Write(buf[:n])
			screen.Unlock()
		}
	}()

	type answer struct {
		text string
		err  error
	}
	got := make(chan answer, 1)
	ask := func(ctx context.Context) {
		s, err := in.Secret(ctx)
		got <- answer{s.Reveal(), err}
	}
	// hidden chờ tới khi terminal thôi hiện chữ, tức là lệnh đã sẵn sàng nghe.
	hidden := func() {
		t.Helper()
		for range 200 {
			if !echo(t, slave) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("terminal vẫn hiện chữ sau hai giây")
	}
	go ask(t.Context())
	hidden()
	if _, err := master.WriteString("khoa cua toi\n"); err != nil {
		t.Fatal(err)
	}
	if a := <-got; a.err != nil || a.text != "khoa cua toi" {
		t.Errorf("đọc được %q, %v", a.text, a.err)
	}
	if !echo(t, slave) {
		t.Error("đọc xong mà terminal chưa hiện chữ lại")
	}

	// Password giữ nguyên khoảng trắng, khác Secret: nó là một phần của mật khẩu.
	go func() {
		s, err := in.Password(t.Context())
		got <- answer{s.Reveal(), err}
	}()
	hidden()
	if _, err := master.WriteString("  khoa hai dau  \n"); err != nil {
		t.Fatal(err)
	}
	if a := <-got; a.err != nil || a.text != "  khoa hai dau  " {
		t.Errorf("Password đọc được %q, %v", a.text, a.err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	go ask(ctx)
	hidden()
	cancel()
	if a := <-got; !errors.Is(a.err, context.Canceled) {
		t.Errorf("Ctrl-C: %v", a.err)
	}
	if !echo(t, slave) {
		t.Error("Ctrl-C giữa lúc gõ làm terminal hỏng: chữ không hiện lại")
	}

	// Màn hình chỉ được nhận xuống dòng, không được nhận chữ đã gõ.
	time.Sleep(100 * time.Millisecond)
	screen.Lock()
	defer screen.Unlock()
	if strings.Contains(screen.String(), "khoa") {
		t.Errorf("chữ đã gõ hiện lên màn hình: %q", screen.String())
	}
}
