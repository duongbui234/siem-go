package siemctl

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"strings"
)

// Stdin là đường vào của một lệnh: chữ người vận hành gõ, và có ai đang ngồi gõ không. Giá trị zero là
// "không có ai", đúng cho script và cho mọi lệnh không hỏi gì.
type Stdin struct {
	Reader   io.Reader
	Terminal bool // đầu bên kia là terminal; false thì không lệnh nào được hỏi
}

// OpenStdin nhìn f xem nó có phải terminal không. main gọi nó với os.Stdin.
//
// Thiết bị ký tự là đủ để phân biệt terminal với tệp và ống dẫn mà không cần thư viện ngoài. /dev/null
// cũng là thiết bị ký tự, nên bị coi là terminal; vô hại, vì đọc nó ra ngay EOF, tức một câu trả lời sai.
func OpenStdin(f *os.File) Stdin {
	info, err := f.Stat()
	return Stdin{Reader: f, Terminal: err == nil && info.Mode()&os.ModeCharDevice != 0}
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
