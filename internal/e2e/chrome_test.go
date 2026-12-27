//go:build integration

package e2e_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"
)

// Điều khiển một Chrome thật, không giao diện, bằng Chrome DevTools Protocol qua --remote-debugging-pipe: Chrome đọc
// lệnh ở mô tả tệp 3, viết trả lời ở mô tả tệp 4, mỗi thông điệp là một đối tượng JSON kết thúc bằng byte 0. Nhờ ống
// này không cần WebSocket hay thư viện ngoài. Chỉ đủ cho bài đi hết đường: mở trang, chạy một biểu thức JavaScript, và
// chờ tới khi nó đúng.

// chromeBinary tìm Chrome: biến SIEM_CHROME, không thì các tên thường gặp. Không có thì bỏ qua bài ở máy người làm,
// nhưng hỏng ở CI (biến CI=true), để một lượt CI không thử gì không hiện màu xanh.
func chromeBinary(t *testing.T) string {
	t.Helper()
	names := []string{os.Getenv("SIEM_CHROME"), "google-chrome", "google-chrome-stable", "chromium", "chromium-browser"}
	for _, name := range names {
		if name == "" {
			continue
		}
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	if os.Getenv("CI") != "" {
		t.Fatalf("không có Chrome trên máy CI (đã tìm %v)", names[1:])
	}
	t.Skip("không có Chrome; đặt SIEM_CHROME để chạy bài trình duyệt")
	return ""
}

// browser là một tab của một Chrome do bài dựng. Mọi phương thức gọi tuần tự từ goroutine của bài.
type browser struct {
	t       *testing.T
	in      io.WriteCloser // lệnh gửi cho Chrome (mô tả tệp 3 của nó)
	session string         // phiên CDP gắn với tab

	mu      sync.Mutex
	last    int
	waiting map[int]chan reply
	closed  error // lỗi đã làm ống đọc dừng; mọi lệnh sau đó hỏng
}

// reply là câu trả lời của một lệnh CDP.
type reply struct {
	ID     int             `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// startChrome dựng Chrome với hồ sơ tạm, mở một tab trống và gắn vào nó. Lúc bài xong Chrome bị đóng.
func startChrome(t *testing.T) *browser {
	t.Helper()
	path := chromeBinary(t)
	toChromeR, toChromeW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	fromChromeR, fromChromeW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--headless=new", "--remote-debugging-pipe", "--user-data-dir=" + t.TempDir(),
		"--no-first-run", "--no-default-browser-check", "--disable-gpu", "--disable-extensions",
		"--disable-background-networking", "--disable-sync", "--disable-component-update",
		"--password-store=basic", "--use-mock-keychain",
	}
	if os.Geteuid() == 0 {
		args = append(args, "--no-sandbox") // Chrome từ chối chạy root nếu còn sandbox
	}
	// Không dùng t.Context(): nó bị huỷ ngay trước Cleanup, sẽ giết Chrome trước khi kịp bảo nó tự đóng.
	cmd := exec.CommandContext(context.Background(), path, args...) //nolint:gosec // G204: đường dẫn do người chạy bài đặt
	cmd.ExtraFiles = []*os.File{toChromeR, fromChromeW}             // thành mô tả tệp 3 và 4 của Chrome
	stderr := &syncBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("chạy Chrome: %v", err)
	}
	// Đầu của Chrome đóng ở phía ta: Chrome chết thì ống đọc gặp EOF thay vì treo.
	_ = toChromeR.Close()
	_ = fromChromeW.Close()
	b := &browser{t: t, in: toChromeW, waiting: map[int]chan reply{}}
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		b.read(fromChromeR)
		_ = cmd.Wait()
	}()
	t.Cleanup(func() {
		_ = b.send("Browser.close", nil, "", nil)
		_ = b.in.Close()
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			<-exited
		}
		if t.Failed() {
			t.Logf("stderr của Chrome:\n%s", stderr.String())
		}
	})

	var created struct {
		TargetID string `json:"targetId"`
	}
	b.call("Target.createTarget", map[string]any{"url": "about:blank"}, "", &created)
	var attached struct {
		SessionID string `json:"sessionId"`
	}
	b.call("Target.attachToTarget", map[string]any{"targetId": created.TargetID, "flatten": true}, "", &attached)
	b.session = attached.SessionID
	return b
}

// read đọc mọi thông điệp của Chrome và đưa câu trả lời tới người đang chờ. Sự kiện (không có id) bị bỏ: bài hỏi trạng
// thái trang bằng JavaScript thay vì nghe sự kiện, nên không có chuỗi sự kiện nào phải theo đúng thứ tự.
func (b *browser) read(r io.ReadCloser) {
	defer func() { _ = r.Close() }()
	br := bufio.NewReader(r)
	for {
		msg, err := br.ReadBytes(0)
		if err != nil {
			b.mu.Lock()
			b.closed = fmt.Errorf("đọc từ Chrome: %w", err)
			for _, ch := range b.waiting {
				close(ch)
			}
			b.waiting = nil
			b.mu.Unlock()
			return
		}
		var got reply
		if json.Unmarshal(msg[:len(msg)-1], &got) != nil || got.ID == 0 {
			continue
		}
		b.mu.Lock()
		ch, ok := b.waiting[got.ID]
		delete(b.waiting, got.ID)
		b.mu.Unlock()
		if ok {
			ch <- got
		}
	}
}

// send gửi lệnh method với params trên phiên session (rỗng: lệnh của cả trình duyệt), chờ tối đa 30 giây rồi giải
// kết quả vào out (nil: bỏ).
func (b *browser) send(method string, params map[string]any, session string, out any) error {
	b.mu.Lock()
	if b.closed != nil {
		b.mu.Unlock()
		return b.closed
	}
	b.last++
	id := b.last
	ch := make(chan reply, 1)
	b.waiting[id] = ch
	b.mu.Unlock()

	msg := map[string]any{"id": id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	if session != "" {
		msg["sessionId"] = session
	}
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if _, err := b.in.Write(append(data, 0)); err != nil {
		return err
	}
	select {
	case got, ok := <-ch:
		switch {
		case !ok:
			return errors.New("Chrome đã đóng")
		case got.Error != nil:
			return fmt.Errorf("%s: %s", method, got.Error.Message)
		case out != nil:
			return json.Unmarshal(got.Result, out)
		}
		return nil
	case <-time.After(30 * time.Second):
		return fmt.Errorf("%s: Chrome không trả lời", method)
	}
}

// call là send, hỏng bài khi lỗi.
func (b *browser) call(method string, params map[string]any, session string, out any) {
	b.t.Helper()
	if err := b.send(method, params, session, out); err != nil {
		b.t.Fatal(err)
	}
}

// eval chạy biểu thức js trong tab và trả giá trị của nó dạng JSON. Lỗi khi trang đang chuyển (ngữ cảnh bị huỷ) hay
// biểu thức ném ngoại lệ.
func (b *browser) eval(js string) (json.RawMessage, error) {
	var got struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		Exception *struct {
			Text string `json:"text"`
		} `json:"exceptionDetails"`
	}
	if err := b.send("Runtime.evaluate", map[string]any{"expression": js, "returnByValue": true}, b.session, &got); err != nil {
		return nil, err
	}
	if got.Exception != nil {
		return nil, fmt.Errorf("%s: %s", js, got.Exception.Text)
	}
	return got.Result.Value, nil
}

// goTo mở địa chỉ url và chờ trang tải xong.
func (b *browser) goTo(url string) {
	b.t.Helper()
	b.call("Page.navigate", map[string]any{"url": url}, b.session, nil)
	b.waitFor("location.href === " + jsString(url) + " && document.readyState === 'complete'")
}

// waitFor chờ tới khi biểu thức js trả true, tối đa 60 giây. Trang đang chuyển thì hỏi lại. Hết hạn thì hỏng bài kèm
// địa chỉ và chữ của trang đang mở, để biết nó kẹt ở đâu.
func (b *browser) waitFor(js string) {
	b.t.Helper()
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if v, err := b.eval(js); err == nil && string(v) == "true" {
			return
		}
	}
	at, _ := b.eval("location.href")
	text, _ := b.eval("document.body ? document.body.innerText : ''")
	b.t.Fatalf("chờ %s quá 1 phút; đang ở %s:\n%s", js, at, text)
}

// waitPath chờ tới khi đường dẫn của trang khớp biểu thức chính quy pattern và trang tải xong.
func (b *browser) waitPath(pattern string) {
	b.t.Helper()
	b.waitFor("new RegExp(" + jsString(pattern) + ").test(location.pathname) && document.readyState === 'complete'")
}

// fill đặt giá trị của ô selector, như người gõ.
func (b *browser) fill(selector, value string) {
	b.t.Helper()
	b.waitFor("(() => { const e = document.querySelector(" + jsString(selector) + "); if (!e) return false; e.value = " +
		jsString(value) + "; return true })()")
}

// click bấm phần tử selector: liên kết thì đi theo, nút thì gửi form, đúng như trình duyệt làm khi người bấm.
func (b *browser) click(selector string) {
	b.t.Helper()
	b.waitFor("(() => { const e = document.querySelector(" + jsString(selector) + "); if (!e) return false; e.click(); return true })()")
}

// text trả chữ đang hiện của phần tử đầu tiên khớp selector.
func (b *browser) text(selector string) string {
	b.t.Helper()
	v, err := b.eval("document.querySelector(" + jsString(selector) + ").innerText")
	if err != nil {
		b.t.Fatal(err)
	}
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		b.t.Fatal(err)
	}
	return s
}

// count đếm phần tử khớp selector.
func (b *browser) count(selector string) int {
	b.t.Helper()
	v, err := b.eval("document.querySelectorAll(" + jsString(selector) + ").length")
	if err != nil {
		b.t.Fatal(err)
	}
	var n int
	if err := json.Unmarshal(v, &n); err != nil {
		b.t.Fatal(err)
	}
	return n
}

// jsString viết s thành một hằng chuỗi JavaScript an toàn: JSON là tập con của JavaScript.
func jsString(s string) string {
	data, _ := json.Marshal(s) // chuỗi luôn mã hoá được
	return string(data)
}
