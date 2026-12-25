package siemctl

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

// TestStdin_Line: câu trả lời là dòng đầu, bỏ khoảng trắng; hết đầu vào mà chưa gõ gì là io.EOF; dòng
// dài bất thường bị cắt thay vì đọc hết vào bộ nhớ.
func TestStdin_Line(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, input, want string
		err               error
	}{
		{name: "gõ rồi Enter", input: "30\n", want: "30"},
		{name: "khoảng trắng và CRLF", input: "  30 \r\n", want: "30"},
		{name: "chỉ lấy dòng đầu", input: "30\n40\n", want: "30"},
		{name: "Ctrl-D sau khi gõ", input: "30", want: "30"},
		{name: "chỉ gõ Enter", input: "\n", want: ""},
		{name: "Ctrl-D ngay", input: "", err: io.EOF},
		{name: "dòng quá dài", input: strings.Repeat("3", 1<<20), want: strings.Repeat("3", maxAnswer)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Stdin{Reader: strings.NewReader(tt.input)}.line(t.Context())
			if got != tt.want || !errors.Is(err, tt.err) {
				t.Errorf("line() = %q, %v; muốn %q, %v", got, err, tt.want, tt.err)
			}
		})
	}
}

// TestStdin_CtrlCWhileWaiting: đang chờ gõ mà ctx bị huỷ thì line về ngay. main đã giành SIGINT, nên
// thiếu điều này là lệnh đứng tới khi có người gõ Enter.
func TestStdin_CtrlCWhileWaiting(t *testing.T) {
	t.Parallel()
	never, w := io.Pipe() // không ai ghi: Read chặn mãi như terminal không ai gõ
	defer func() { _ = w.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (Stdin{Reader: never}).line(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("line() = %v, muốn context.Canceled", err)
	}
}

// TestOpenStdin_NotTerminal: tệp và ống dẫn không phải terminal, nên lệnh cần hỏi sẽ đòi cờ thay vì đọc
// chúng. /dev/null bị coi là terminal nhưng đọc ra EOF ngay, tức không bao giờ xác nhận được gì.
func TestOpenStdin_NotTerminal(t *testing.T) {
	t.Parallel()
	file, err := os.Create(t.TempDir() + "/stdin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	pipe, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = pipe.Close(), w.Close() }()
	for name, f := range map[string]*os.File{"tệp": file, "ống dẫn": pipe} {
		if OpenStdin(f).Terminal {
			t.Errorf("%s bị coi là terminal", name)
		}
	}

	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = null.Close() }()
	if _, err := OpenStdin(null).line(t.Context()); !errors.Is(err, io.EOF) {
		t.Errorf("đọc /dev/null: %v, muốn io.EOF", err)
	}
}
