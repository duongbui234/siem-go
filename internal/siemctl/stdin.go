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
	// Secret đọc một dòng mà không hiện chữ gõ ra, bỏ khoảng trắng hai đầu: khoá và token dán từ chỗ khác hay dính
	// khoảng trắng. nil khi không có terminal. Khác line, gọi được nhiều lần.
	Secret func(ctx context.Context) (logging.Secret, error)
	// Password như Secret nhưng giữ nguyên mọi ký tự: khoảng trắng là một phần của mật khẩu, và cắt ở đây mà không
	// cắt ở trang đăng nhập thì người ta không vào được bằng đúng mật khẩu vừa đặt. nil khi không có terminal.
	Password func(ctx context.Context) (logging.Secret, error)
}

// OpenStdin nhìn f xem nó có phải terminal không. main gọi nó với os.Stdin.
//
// Thiết bị ký tự là đủ để phân biệt terminal với tệp và ống dẫn mà không cần thư viện ngoài. /dev/null
// cũng là thiết bị ký tự, nên bị coi là terminal; vô hại, vì đọc nó ra ngay EOF, tức một câu trả lời sai.
func OpenStdin(f *os.File) Stdin {
	in := Stdin{Reader: f, Terminal: isTerminal(f)}
	if in.Terminal {
		fd := int(f.Fd())
		in.Password = func(ctx context.Context) (logging.Secret, error) { return readHidden(ctx, fd) }
		in.Secret = func(ctx context.Context) (logging.Secret, error) {
			text, err := readHidden(ctx, fd)
			return logging.Secret(strings.TrimSpace(text.Reveal())), err
		}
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

// readHidden tắt việc hiện chữ của terminal fd, đọc một dòng (không kèm ký tự xuống dòng), rồi bật lại. Chữ không hiện để người đứng sau lưng, và phần cuộn lại
// của cửa sổ terminal, không giữ khoá.
//
// Ctrl-C giữa lúc gõ: term.ReadPassword chỉ bật chữ lại khi nó về, mà nó đang kẹt trong Read. Bỏ goroutine đó lại như ở line thì tiến
// trình thoát và shell của người dùng không hiện chữ nào nữa. Nên phải tự trả terminal về như trước.
func readHidden(ctx context.Context, fd int) (logging.Secret, error) {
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
		return logging.Secret(a.text), nil
	}
}

// maxAnswer là số byte tối đa đọc cho một câu trả lời; dài hơn thì chắc chắn không phải câu trả lời.
const maxAnswer = 256

// line đọc một dòng ngắn, bỏ khoảng trắng hai đầu. Hết đầu vào mà chưa có xuống dòng thì phần đã đọc là câu trả
// lời; chưa có gì thì trả io.EOF. Chỉ gọi một lần cho mỗi Stdin: phần đọc thừa sau dòng đầu bị bỏ.
func (s Stdin) line(ctx context.Context) (string, error) {
	text, err := s.readLine(ctx, maxAnswer)
	return strings.TrimSpace(text), err
}

// readLine đọc một dòng dài tối đa limit byte, bỏ ký tự xuống dòng và giữ nguyên phần còn lại; phần vượt limit bị
// cắt, nên người gọi phải chọn limit dài hơn câu trả lời hợp lệ dài nhất và kiểm độ dài. Cùng cách xử lý EOF và luật
// "một lần cho mỗi Stdin" như line.
//
// Đọc trên goroutine riêng, vì Read của terminal không nhìn ctx: main bắt Ctrl-C bằng NotifyContext nên phím đó không
// còn giết tiến trình, và đọc thẳng thì lệnh treo tới khi có người gõ Enter. ctx huỷ thì goroutine đó bị bỏ lại, kẹt
// trong Read; chấp nhận được vì lệnh kết thúc và tiến trình thoát ngay sau.
func (s Stdin) readLine(ctx context.Context, limit int64) (string, error) {
	type answer struct {
		text string
		err  error
	}
	done := make(chan answer, 1) // có chỗ sẵn để goroutine thoát được khi không còn ai nhận
	go func() {
		text, err := bufio.NewReader(io.LimitReader(s.Reader, limit)).ReadString('\n')
		if errors.Is(err, io.EOF) && text != "" {
			err = nil
		}
		done <- answer{strings.TrimSuffix(strings.TrimSuffix(text, "\n"), "\r"), err}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case a := <-done:
		return a.text, a.err
	}
}
