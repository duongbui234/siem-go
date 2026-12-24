package testkit_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Đường mạng giả phải làm đúng ba việc mà các bài thử khác dựa vào: nghẽn thì không byte nào đi qua
// nhưng kết nối còn sống và byte bị giữ đi tiếp khi khôi phục; cắt thì kết nối đang mở đứt và kết nối
// mới đứt ngay; khôi phục thì nối lại được. Chạy với một máy chủ dội lại, nên không cần lab.
func TestProxy_StallCutRestore(t *testing.T) {
	t.Parallel()
	p := testkit.NewProxy(t, startEcho(t))

	conn := dial(t, nil, p.Addr())
	roundTrip(t, conn, "một")

	p.Stall()
	if _, err := conn.Write([]byte("hai")); err != nil {
		t.Fatalf("ghi lúc nghẽn: %v", err)
	}
	wantSilence(t, conn)
	p.Restore()
	wantRead(t, conn, "hai") // byte bị giữ lúc nghẽn đi tiếp, không mất

	p.Cut()
	wantClosed(t, conn)
	wantClosed(t, dial(t, nil, p.Addr())) // kết nối mới cũng bị đóng

	p.Restore()
	roundTrip(t, dial(t, nil, p.Addr()), "ba")
}

// Dialer là cùng công tắc đó cho client tự quay số (Kafka nối thẳng tới địa chỉ broker quảng bá nên
// một proxy đứng ở một địa chỉ không chen vào được).
func TestDialer_StallAllAddresses(t *testing.T) {
	t.Parallel()
	d := testkit.NewDialer(t)
	a := dial(t, d.Dial, startEcho(t))
	b := dial(t, d.Dial, startEcho(t))
	roundTrip(t, a, "a")
	roundTrip(t, b, "b")

	d.Stall()
	for _, c := range []net.Conn{a, b} {
		if _, err := c.Write([]byte("x")); err != nil {
			t.Fatalf("ghi lúc nghẽn: %v", err)
		}
		wantSilence(t, c)
	}
	d.Restore()
	wantRead(t, a, "x")
	wantRead(t, b, "x")
}

// CutAt cắt đường đúng lúc client gửi một chuỗi: deliver quyết định dịch vụ có nhận được khúc đó
// không. Câu trả lời thì không bao giờ về tới client. Bẫy chỉ nổ một lần.
func TestProxy_CutAt(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		deliver bool
		want    string // mọi byte máy chủ nhận được
	}{
		{name: "không giao", want: "một"},
		{name: "giao rồi cắt", deliver: true, want: "mộtcommit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			addr, received := startRecorder(t)
			p := testkit.NewProxy(t, addr)
			conn := dial(t, nil, p.Addr())
			p.CutAt("commit", tc.deliver)
			roundTrip(t, conn, "một")
			if _, err := conn.Write([]byte("commit")); err != nil {
				t.Fatal(err)
			}
			wantClosed(t, conn)
			if got := received(); got != tc.want {
				t.Errorf("máy chủ nhận %q, muốn %q", got, tc.want)
			}
			roundTrip(t, dial(t, nil, p.Addr()), "commit") // bẫy đã nổ, đường lại thông
		})
	}
}

// CutReplyAfter cắt đường giữa một câu trả lời dài: client nhận một phần, rồi kết nối đứt. Chỉ
// chiều về được đếm, và kết nối mới sau đó thông lại khi Restore.
func TestProxy_CutReplyAfter(t *testing.T) {
	t.Parallel()
	p := testkit.NewProxy(t, startEcho(t))
	conn := dial(t, nil, p.Addr())
	roundTrip(t, conn, "trước khi đặt bẫy, không tính")

	p.CutReplyAfter(4)
	roundTrip(t, conn, "abcd") // đúng bằng ngưỡng thì còn đi qua
	if _, err := conn.Write([]byte("e")); err != nil {
		t.Fatalf("ghi: %v", err)
	}
	wantClosed(t, conn)
	wantClosed(t, dial(t, nil, p.Addr())) // cắt là cắt cả đường, như dịch vụ chết

	p.Restore()
	roundTrip(t, dial(t, nil, p.Addr()), "sau khi khôi phục, không còn ngưỡng")
}

// startRecorder là máy chủ dội lại cho một kết nối, ghi nhớ mọi byte nhận được từ kết nối ĐẦU TIÊN.
// received chờ kết nối đó đóng rồi trả các byte.
func startRecorder(t *testing.T) (addr string, received func() string) {
	t.Helper()
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var (
		wg    sync.WaitGroup
		first []byte
		once  sync.Once
		done  = make(chan struct{})
	)
	serve := func(c net.Conn, record bool) {
		defer func() { _ = c.Close() }()
		buf := make([]byte, 1024)
		for {
			n, err := c.Read(buf)
			if record {
				first = append(first, buf[:n]...)
			}
			if n > 0 {
				_, _ = c.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}
	wg.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			record := false
			once.Do(func() { record = true })
			wg.Go(func() {
				serve(c, record)
				if record {
					close(done)
				}
			})
		}
	})
	t.Cleanup(func() {
		_ = l.Close()
		wg.Wait()
	})
	return l.Addr().String(), func() string {
		select {
		case <-done:
			return string(first)
		case <-time.After(5 * time.Second):
			t.Fatal("kết nối tới máy chủ không đóng")
			return ""
		}
	}
}

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// dial nối tới addr bằng f (nil: net.Dialer), đóng khi test xong.
func dial(t *testing.T, f dialFunc, addr string) net.Conn {
	t.Helper()
	if f == nil {
		var d net.Dialer
		f = d.DialContext
	}
	c, err := f(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatalf("nối %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// roundTrip ghi msg và đọc lại đúng msg.
func roundTrip(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatalf("ghi %q: %v", msg, err)
	}
	wantRead(t, c, msg)
}

// wantRead đọc đúng len(want) byte trong 5 s và so với want.
func wantRead(t *testing.T, c net.Conn, want string) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != want {
		t.Fatalf("đọc = %q, %v; muốn %q", got, err, want)
	}
}

// wantSilence kiểm trong 200 ms không byte nào tới và kết nối chưa đứt.
func wantSilence(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	n, err := c.Read(make([]byte, 1))
	if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("đọc lúc nghẽn = %d byte, %v; muốn hết hạn đọc", n, err)
	}
}

// wantClosed kiểm kết nối đã bị phía kia đóng (EOF hoặc reset), không phải chỉ im lặng.
func wantClosed(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := c.Read(make([]byte, 1))
	if n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("đọc sau khi cắt = %d byte, %v; muốn kết nối đã đóng", n, err)
	}
}

// startEcho chạy một máy chủ dội lại mọi byte, trả địa chỉ; dừng khi test xong.
func startEcho(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		_ = l.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	wg.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			wg.Go(func() {
				_, _ = io.Copy(c, c)
				_ = c.Close()
			})
		}
	})
	return l.Addr().String()
}
