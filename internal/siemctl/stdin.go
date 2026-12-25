package siemctl

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Stdin là đường vào của một lệnh: chữ người vận hành gõ, và có ai đang ngồi gõ không. Giá trị zero là
// "không có ai", đúng cho script và cho mọi lệnh không hỏi gì.
type Stdin struct {
	Reader   io.Reader
	Terminal bool // đầu bên kia là terminal; false thì không lệnh nào được hỏi
	// Secret đọc một dòng mà không hiện chữ gõ ra; nil khi không có terminal. Khác line, gọi được nhiều lần.
	Secret func(ctx context.Context) (logging.Secret, error)
}

// OpenStdin nhìn f xem nó có phải terminal không. main gọi nó với os.Stdin.
//
// Thiết bị ký tự là đủ để phân biệt terminal với tệp và ống dẫn mà không cần thư viện ngoài. /dev/null
// cũng là thiết bị ký tự, nên bị coi là terminal; vô hại, vì đọc nó ra ngay EOF, tức một câu trả lời sai.
func OpenStdin(f *os.File) Stdin {
	in := Stdin{Reader: f, Terminal: isTerminal(f)}
	if in.Terminal {
		in.Secret = func(ctx context.Context) (logging.Secret, error) { return readSecret(ctx, int(f.Fd())) }
	}
	return in
}

// isTerminal cho biết w là màn hình hay bàn phím của một người, chứ không phải tệp hay ống dẫn. Thứ không phải *os.File, như bộ đệm
// của bài thử, thì không phải.
func isTerminal(w any) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// readSecret tắt việc hiện chữ của terminal fd, đọc một dòng, rồi bật lại. Chữ không hiện để người đứng sau lưng, và phần cuộn lại
// của cửa sổ terminal, không giữ khoá.
//
// Ctrl-C giữa lúc gõ: term.ReadPassword chỉ bật chữ lại khi nó về, mà nó đang kẹt trong Read. Bỏ goroutine đó lại như ở line thì tiến
// trình thoát và shell của người dùng không hiện chữ nào nữa. Nên phải tự trả terminal về như trước.
func readSecret(ctx context.Context, fd int) (logging.Secret, error) {
	before, err := term.GetState(fd)
	if err != nil {
		return "", fmt.Errorf("read from the terminal: %w", err)
	}
	type answer struct {
		text []byte
		err  error
	}
	done := make(chan answer, 1)
	go func() {
		text, err := term.ReadPassword(fd)
		done <- answer{text, err}
	}()
	select {
	case <-ctx.Done():
		return "", errors.Join(ctx.Err(), term.Restore(fd, before))
	case a := <-done:
		if a.err != nil {
			return "", fmt.Errorf("read from the terminal: %w", a.err)
		}
		return logging.Secret(strings.TrimSpace(string(a.text))), nil
	}
}

// maxAnswer là số byte tối đa đọc cho một câu trả lời; dài hơn thì chắc chắn không phải câu trả lời.
const maxAnswer = 256

// line đọc một dòng, bỏ khoảng trắng hai đầu. Hết đầu vào mà chưa có xuống dòng thì phần đã đọc là câu
// trả lời; chưa có gì thì trả io.EOF. Chỉ gọi một lần cho mỗi Stdin: phần đọc thừa sau dòng đầu bị bỏ.
//
// Đọc trên goroutine riêng, vì Read của terminal không nhìn ctx: main bắt Ctrl-C bằng NotifyContext nên
// phím đó không còn giết tiến trình, và đọc thẳng thì lệnh treo tới khi có người gõ Enter. ctx huỷ thì
// goroutine đó bị bỏ lại, kẹt trong Read; chấp nhận được vì lệnh kết thúc và tiến trình thoát ngay sau.
func (s Stdin) line(ctx context.Context) (string, error) {
	type answer struct {
		text string
		err  error
	}
	done := make(chan answer, 1) // có chỗ sẵn để goroutine thoát được khi không còn ai nhận
	go func() {
		text, err := bufio.NewReader(io.LimitReader(s.Reader, maxAnswer)).ReadString('\n')
		if errors.Is(err, io.EOF) && text != "" {
			err = nil
		}
		done <- answer{strings.TrimSpace(text), err}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case a := <-done:
		return a.text, a.err
	}
}
