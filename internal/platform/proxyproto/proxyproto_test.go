package proxyproto

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// Hai địa chỉ của các bài: lb là máy cân bằng tải đã khai, stranger là một máy bất kỳ.
var (
	lb       = net.TCPAddrFromAddrPort(netip.MustParseAddrPort("172.31.86.11:39518"))
	stranger = net.TCPAddrFromAddrPort(netip.MustParseAddrPort("203.0.113.9:50000"))
)

// Hai header thật do HAProxy 3.4.11 gửi (LLD 15c mục 3.0): 192.0.2.7 và 2001:db8::7, cổng gửi 40001, tới cổng 6514.
var (
	headerIPv4 = signature + "\x21\x11\x00\x0c" + "\xc0\x00\x02\x07" + "\xac\x1f\x56\x15" + "\x9c\x41" + "\x19\x72"
	headerIPv6 = signature + "\x21\x21\x00\x24" +
		"\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x07" +
		"\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x15" + "\x9c\x41" + "\x19\x72"
	headerLocal = signature + "\x20\x00\x00\x00"
	// headerMapped là người gửi IPv4 nhìn từ một cổng IPv6 của proxy: ::ffff:192.0.2.7.
	headerMapped = signature + "\x21\x21\x00\x24" + "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xc0\x00\x02\x07" +
		strings.Repeat("\x00", 16) + "\x9c\x41" + "\x19\x72"
)

// tcp4 dựng một header PROXY TCP/IPv4 với họ family và khối sau dài size byte: 12 byte địa chỉ rồi TLV toàn byte 0. size
// nhỏ hơn 12 thì khối bị cắt, để thử header sai.
func tcp4(family byte, size int) string {
	block := make([]byte, max(size, blockTCP4))
	copy(block, "\xc0\x00\x02\x07\xac\x1f\x56\x15\x9c\x41\x19\x72")
	length := binary.BigEndian.AppendUint16(nil, uint16(size)) //nolint:gosec // G115: size là hằng số nhỏ trong test
	return signature + "\x21" + string(family) + string(length) + string(block[:size])
}

// memListener là cổng nghe trong bộ nhớ: synctest chỉ lái được đồng hồ khi không goroutine nào chờ mạng thật.
type memListener struct {
	net.Listener
	conns chan net.Conn
}

// Accept trả kết nối kế tiếp mà bài đưa vào bằng open.
func (l *memListener) Accept() (net.Conn, error) { return <-l.conns, nil }

// socket là đầu phía máy chủ của một kết nối trong bộ nhớ, có địa chỉ gửi giả và đếm byte đã đọc.
type socket struct {
	net.Conn
	peer net.Addr
	mu   sync.Mutex
	read int
	// halfClosed là số lần CloseWrite được gọi.
	halfClosed int
}

// RemoteAddr trả địa chỉ gửi mà bài đã chọn.
func (s *socket) RemoteAddr() net.Addr { return s.peer }

// Read đọc và đếm.
func (s *socket) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	s.mu.Lock()
	s.read += n
	s.mu.Unlock()
	return n, err
}

// CloseWrite ghi lại là đã được gọi.
func (s *socket) CloseWrite() error {
	s.halfClosed++
	return nil
}

// taken trả số byte đã đọc khỏi socket.
func (s *socket) taken() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read
}

// rejection là một lần OnReject được gọi.
type rejection struct{ from, reason string }

// door là cửa của bài: Listener thật trên cổng trong bộ nhớ, cùng các lần từ chối nó báo.
type door struct {
	*Listener
	mem *memListener
	mu  sync.Mutex
	got []rejection
}

// newDoor dựng cửa tin đúng lb, hạn header 5 giây.
func newDoor() *door {
	d := &door{mem: &memListener{conns: make(chan net.Conn, 4)}}
	d.Listener = &Listener{
		Listener: d.mem, Trusted: []netip.Prefix{netip.MustParsePrefix("172.31.86.11/32")}, HeaderTimeout: 5 * time.Second,
		OnReject: func(from net.Addr, reason string) {
			d.mu.Lock()
			defer d.mu.Unlock()
			d.got = append(d.got, rejection{from.String(), reason})
		},
	}
	return d
}

// open nối một kết nối từ peer: trả đầu client, *Conn mà Accept trả, và socket bên dưới nó.
func (d *door) open(t *testing.T, peer net.Addr) (client net.Conn, conn *Conn, under *socket) {
	t.Helper()
	server, client := net.Pipe()
	under = &socket{Conn: server, peer: peer}
	d.mem.conns <- under
	c, err := d.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	t.Cleanup(func() { _ = client.Close(); _ = c.Close() })
	return client, c.(*Conn), under
}

// rejected trả các lần từ chối tới lúc này.
func (d *door) rejected() []rejection {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]rejection(nil), d.got...)
}

// wantRejected so các lần từ chối với đúng một lần mong đợi; reason rỗng là không lần nào.
func (d *door) wantRejected(t *testing.T, from net.Addr, reason string) {
	t.Helper()
	got := d.rejected()
	switch {
	case reason == "" && len(got) != 0:
		t.Errorf("OnReject = %v, muốn không gọi", got)
	case reason != "" && (len(got) != 1 || got[0] != rejection{from.String(), reason}):
		t.Errorf("OnReject = %v, muốn một lần {%s %s}", got, from, reason)
	}
}

// write ghi s vào c ở goroutine riêng: net.Pipe chặn tới khi đầu kia đọc hết.
func write(c net.Conn, s string) {
	go func() { _, _ = io.WriteString(c, s) }()
}

// bubble chạy f trong một bong bóng synctest: hạn 5 giây trôi ngay, và đo được đúng từng giây.
func bubble(t *testing.T, name string, f func(*testing.T)) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, f)
	})
}

// Máy đã khai gửi header đúng: địa chỉ người gửi là địa chỉ trong header, byte ngay sau header còn nguyên dù tới cùng
// một gói, và không byte nào bị đọc trước khi có người hỏi.
func TestListener_TrustedHeader(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, header, want string }{
		{"IPv4", headerIPv4, "192.0.2.7:40001"},
		{"IPv6", headerIPv6, "[2001:db8::7]:40001"},
		{"IPv4 gói trong IPv6", headerMapped, "192.0.2.7:40001"},
		{"có TLV", tcp4(familyTCP4, blockTCP4+30), "192.0.2.7:40001"},
		{"dài đúng trần", tcp4(familyTCP4, maxHeaderBytes-fixedBytes), "192.0.2.7:40001"},
	}
	for _, tt := range tests {
		bubble(t, tt.name, func(t *testing.T) {
			d := newDoor()
			client, c, under := d.open(t, lb)
			write(client, tt.header+"\x16\x03\x01")
			synctest.Wait()
			if n := under.taken(); n != 0 {
				t.Errorf("Accept đã đọc %d byte, muốn 0", n)
			}
			if err := c.ReadHeader(t.Context()); err != nil {
				t.Fatalf("ReadHeader: %v", err)
			}
			if n := under.taken(); n != len(tt.header) {
				t.Errorf("ReadHeader đọc %d byte, muốn đúng %d", n, len(tt.header))
			}
			if got := c.RemoteAddr().String(); got != tt.want {
				t.Errorf("RemoteAddr = %s, muốn %s", got, tt.want)
			}
			buf := make([]byte, 3)
			if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "\x16\x03\x01" {
				t.Errorf("đọc sau header = %q, %v, muốn đúng ba byte của client", buf, err)
			}
			d.wantRejected(t, lb, "")
		})
	}
}

// Quên gọi ReadHeader thì địa chỉ vẫn đúng: RemoteAddr tự đọc header, và Read cũng vậy.
func TestListener_HeaderReadWithoutAsking(t *testing.T) {
	t.Parallel()
	bubble(t, "RemoteAddr trước", func(t *testing.T) {
		d := newDoor()
		client, c, _ := d.open(t, lb)
		write(client, headerIPv4)
		if got := c.RemoteAddr().String(); got != "192.0.2.7:40001" {
			t.Errorf("RemoteAddr = %s, muốn địa chỉ trong header", got)
		}
	})
	bubble(t, "Read trước", func(t *testing.T) {
		d := newDoor()
		client, c, _ := d.open(t, lb)
		write(client, headerIPv4+"<13>thu")
		buf := make([]byte, 7)
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "<13>thu" {
			t.Errorf("Read = %q, %v, muốn byte sau header", buf, err)
		}
		if got := c.RemoteAddr().String(); got != "192.0.2.7:40001" {
			t.Errorf("RemoteAddr = %s, muốn địa chỉ trong header", got)
		}
	})
}

// Lệnh LOCAL là kết nối của chính HAProxy: giữ địa chỉ thật, bỏ qua khối địa chỉ dù nó có, và không tính là hỏng.
func TestListener_LocalCommand(t *testing.T) {
	t.Parallel()
	for name, header := range map[string]string{
		"không có khối địa chỉ": headerLocal,
		"có khối địa chỉ":       strings.Replace(headerIPv4, "\x21\x11", "\x20\x11", 1),
	} {
		bubble(t, name, func(t *testing.T) {
			d := newDoor()
			client, c, _ := d.open(t, lb)
			write(client, header+"x")
			if err := c.ReadHeader(t.Context()); err != nil {
				t.Fatalf("ReadHeader: %v", err)
			}
			if got := c.RemoteAddr(); got != lb {
				t.Errorf("RemoteAddr = %v, muốn địa chỉ của HAProxy %v", got, lb)
			}
			buf := make([]byte, 8)
			if n, err := c.Read(buf); err != nil || string(buf[:n]) != "x" {
				t.Errorf("Read = %q, %v, muốn x", buf[:n], err)
			}
			d.wantRejected(t, lb, "")
		})
	}
}

// Máy đã khai gửi header không nhận được: kết nối đóng, báo đúng một lần với đúng lý do, mọi lần đọc sau trả cùng lỗi, và
// địa chỉ còn lại là của proxy chứ không phải thứ nào đó trong header hỏng.
func TestListener_BadHeaderClosed(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, send, reason string }{
		{"không có header", "<13>1 2027-01-02T10:00:00Z web-01 thu\n", ReasonMalformed},
		{"ngắn hơn chữ ký, khác ngay", "<13>", ReasonMalformed},
		{"bản 1 dạng chữ", "PROXY TCP4 192.0.2.7 172.31.86.21 40001 6514\r\n", ReasonMalformed},
		{"bản 3", signature + "\x31\x11\x00\x0c" + strings.Repeat("\x00", 12), ReasonMalformed},
		{"lệnh lạ", signature + "\x22\x11\x00\x0c" + strings.Repeat("\x00", 12), ReasonMalformed},
		{"UDP", tcp4(0x12, blockTCP4), ReasonFamily},
		{"UNIX", tcp4(0x31, 216), ReasonFamily},
		{"không rõ họ", tcp4(0x00, 0), ReasonFamily},
		{"khối IPv4 thiếu một byte", tcp4(familyTCP4, blockTCP4-1), ReasonMalformed},
		{"khối IPv6 thiếu một byte", tcp4(familyTCP6, blockTCP6-1), ReasonMalformed},
		{"quá trần một byte", tcp4(familyTCP4, maxHeaderBytes-fixedBytes+1), ReasonTooLong},
		{"LOCAL quá trần", signature + "\x20\x00\xff\xff", ReasonTooLong},
	}
	for _, tt := range tests {
		bubble(t, tt.name, func(t *testing.T) {
			d := newDoor()
			client, c, under := d.open(t, lb)
			write(client, tt.send)
			start := time.Now()
			err := c.ReadHeader(t.Context())
			if err == nil {
				t.Fatal("ReadHeader = nil, muốn lỗi")
			}
			if waited := time.Since(start); waited != 0 {
				t.Errorf("chờ %v mới từ chối, muốn ngay", waited)
			}
			if _, again := c.Read(make([]byte, 1)); !errors.Is(again, err) {
				t.Errorf("Read sau đó = %v, muốn cùng lỗi %v", again, err)
			}
			if again := c.ReadHeader(t.Context()); !errors.Is(again, err) {
				t.Errorf("ReadHeader lần hai = %v, muốn %v", again, err)
			}
			if got := c.RemoteAddr(); got != lb {
				t.Errorf("RemoteAddr = %v, muốn %v", got, lb)
			}
			if _, err := client.Write([]byte("x")); err == nil {
				t.Error("kết nối chưa đóng")
			}
			if n := under.taken(); n > maxHeaderBytes {
				t.Errorf("đã đọc %d byte, quá trần", n)
			}
			d.wantRejected(t, lb, tt.reason)
		})
	}
	bubble(t, "đứt giữa header", func(t *testing.T) {
		d := newDoor()
		client, c, _ := d.open(t, lb)
		go func() {
			_, _ = io.WriteString(client, headerIPv4[:20])
			_ = client.Close()
		}()
		if err := c.ReadHeader(t.Context()); err == nil {
			t.Error("ReadHeader = nil, muốn lỗi")
		}
		d.wantRejected(t, lb, ReasonMalformed)
	})
}

// Một người gửi header nhỏ giọt không làm người khác phải chờ: kết nối thứ hai có địa chỉ ngay ở giây 0. Người nhỏ giọt bị
// đóng đúng giây thứ 5 kể từ Accept, dù vẫn đang gửi.
func TestListener_SlowHeaderDoesNotBlockAccept(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := newDoor()
		start := time.Now()
		slow, slowConn, _ := d.open(t, lb)
		dripped := make(chan struct{})
		go func() {
			defer close(dripped)
			for _, b := range []byte(headerIPv4) { // 28 byte, mỗi giây một byte
				if _, err := slow.Write([]byte{b}); err != nil {
					return
				}
				time.Sleep(time.Second)
			}
		}()
		slowErr := make(chan error, 1)
		go func() { slowErr <- slowConn.ReadHeader(t.Context()) }()
		synctest.Wait()

		fast, fastConn, _ := d.open(t, lb)
		write(fast, headerIPv6)
		if err := fastConn.ReadHeader(t.Context()); err != nil {
			t.Fatalf("kết nối thứ hai: %v", err)
		}
		if waited := time.Since(start); waited != 0 {
			t.Errorf("kết nối thứ hai phải chờ %v", waited)
		}
		if err := <-slowErr; !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("kết nối nhỏ giọt: %v, muốn hết hạn", err)
		}
		if took := time.Since(start); took != 5*time.Second {
			t.Errorf("kết nối nhỏ giọt bị đóng sau %v, muốn 5s", took)
		}
		d.wantRejected(t, lb, ReasonTimeout)
		<-dripped // lần ghi kế của nó hỏng, vì kết nối đã đóng
	})
}

// Header từ địa chỉ chưa khai: đóng, báo đúng một lần, và không đọc tới byte thứ 13, nên địa chỉ trong header không bao
// giờ được nhìn tới (T-30).
func TestListener_UntrustedHeaderClosed_T30(t *testing.T) {
	t.Parallel()
	bubble(t, "chưa khai", func(t *testing.T) {
		d := newDoor()
		client, c, under := d.open(t, stranger)
		write(client, headerIPv4+"<13>gia mao\n")
		if err := c.ReadHeader(t.Context()); err != nil {
			t.Fatalf("ReadHeader từ nơi chưa khai = %v, muốn nil ngay", err)
		}
		if n := under.taken(); n != 0 {
			t.Errorf("ReadHeader đã đọc %d byte của nơi chưa khai", n)
		}
		n, err := c.Read(make([]byte, 64<<10))
		if n != 0 || err == nil {
			t.Fatalf("Read = %d, %v, muốn 0 byte và lỗi", n, err)
		}
		if _, again := c.Read(make([]byte, 1)); !errors.Is(again, err) {
			t.Errorf("Read lần hai = %v, muốn cùng lỗi", again)
		}
		if got := under.taken(); got != len(signature) {
			t.Errorf("đã đọc %d byte, muốn đúng %d", got, len(signature))
		}
		if got := c.RemoteAddr(); got != stranger {
			t.Errorf("RemoteAddr = %v, muốn địa chỉ thật %v", got, stranger)
		}
		if _, err := client.Write([]byte("x")); err == nil {
			t.Error("kết nối chưa đóng")
		}
		d.wantRejected(t, stranger, ReasonStranger)
	})
	bubble(t, "không khai ai", func(t *testing.T) {
		d := newDoor()
		d.Trusted = nil
		client, c, _ := d.open(t, lb)
		write(client, headerIPv4)
		if _, err := c.Read(make([]byte, 64)); err == nil {
			t.Error("Read = nil, muốn lỗi")
		}
		d.wantRejected(t, lb, ReasonStranger)
	})
}

// Kết nối thẳng mà vài byte đầu tình cờ giống chữ ký: không mất byte nào, dù byte tới từng cái một, dù người gọi lấy từng
// ít một, và dù luồng hết giữa chừng.
func TestConn_PartialSignature(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		chunks []string
	}{
		{"khác ngay byte đầu", []string{"\x16\x03\x01\x00\xc8"}},
		{"giống 5 byte rồi khác", []string{"\r\n\r\n\x00", "abc<13>"}},
		{"giống 11 byte rồi khác", []string{signature[:11] + "X", "sau"}},
		{"từng byte", []string{"\r", "\n", "\r", "X", "y"}},
		{"giống một phần rồi hết luồng", []string{"\r\n\r\n"}},
		{"hết luồng ngay", nil},
	}
	for _, tt := range tests {
		for _, size := range []int{1, 64} {
			bubble(t, tt.name, func(t *testing.T) {
				d := newDoor()
				client, c, _ := d.open(t, stranger)
				go func() {
					for _, s := range tt.chunks {
						_, _ = io.WriteString(client, s)
					}
					_ = client.Close()
				}()
				var got bytes.Buffer
				if _, err := io.CopyBuffer(struct{ io.Writer }{&got}, struct{ io.Reader }{c}, make([]byte, size)); err != nil {
					t.Errorf("đọc tới hết: %v", err)
				}
				if want := strings.Join(tt.chunks, ""); got.String() != want {
					t.Errorf("đọc được %q, muốn %q", got.String(), want)
				}
				d.wantRejected(t, stranger, "")
			})
		}
	}
}

// Hạn đọc của người gọi được giữ nguyên qua bước chờ header: đặt trước hay trong lúc chờ đều có tác dụng sau đó, hạn dài
// không nới hạn của header, hạn ngắn hơn thì thắng, và hạn 5 giây của header không dính lại.
func TestConn_KeepsCallerDeadline(t *testing.T) {
	t.Parallel()
	// readFor đọc một byte không bao giờ tới và trả quãng đã chờ tính từ start.
	readFor := func(t *testing.T, c *Conn, start time.Time) time.Duration {
		t.Helper()
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("Read = %v, muốn hết hạn", err)
		}
		return time.Since(start)
	}
	bubble(t, "đặt trước", func(t *testing.T) {
		d := newDoor()
		start := time.Now()
		client, c, _ := d.open(t, lb)
		if err := c.SetReadDeadline(start.Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		write(client, headerIPv4)
		if err := c.ReadHeader(t.Context()); err != nil {
			t.Fatal(err)
		}
		if took := readFor(t, c, start); took != 10*time.Second {
			t.Errorf("hết hạn ở %v, muốn 10s của người gọi", took)
		}
		d.wantRejected(t, lb, "")
	})
	bubble(t, "đặt trong lúc chờ", func(t *testing.T) {
		d := newDoor()
		start := time.Now()
		client, c, _ := d.open(t, lb)
		time.AfterFunc(time.Second, func() { _ = c.SetDeadline(start.Add(20 * time.Second)) })
		time.AfterFunc(2*time.Second, func() { write(client, headerIPv4) })
		if err := c.ReadHeader(t.Context()); err != nil {
			t.Fatal(err)
		}
		if took := readFor(t, c, start); took != 20*time.Second {
			t.Errorf("hết hạn ở %v, muốn 20s của người gọi", took)
		}
	})
	bubble(t, "hạn dài không nới hạn của header", func(t *testing.T) {
		d := newDoor()
		start := time.Now()
		_, c, _ := d.open(t, lb)
		_ = c.SetReadDeadline(start.Add(time.Minute))
		if took := readFor(t, c, start); took != 5*time.Second {
			t.Errorf("hết hạn ở %v, muốn 5s", took)
		}
		d.wantRejected(t, lb, ReasonTimeout)
	})
	bubble(t, "hạn ngắn hơn thì thắng", func(t *testing.T) {
		d := newDoor()
		start := time.Now()
		_, c, _ := d.open(t, lb)
		_ = c.SetReadDeadline(start.Add(2 * time.Second))
		if took := readFor(t, c, start); took != 2*time.Second {
			t.Errorf("hết hạn ở %v, muốn 2s", took)
		}
	})
	bubble(t, "không đặt thì im được lâu", func(t *testing.T) {
		d := newDoor()
		client, c, _ := d.open(t, lb)
		write(client, headerIPv4)
		time.AfterFunc(3*time.Hour, func() { write(client, "x") })
		if n, err := c.Read(make([]byte, 1)); n != 1 || err != nil {
			t.Errorf("Read sau 3 giờ im = %d, %v, muốn một byte", n, err)
		}
	})
	bubble(t, "nơi chưa khai: im được lâu, hết hạn giữa chữ ký thì không mất byte", func(t *testing.T) {
		d := newDoor()
		client, c, _ := d.open(t, stranger)
		time.AfterFunc(time.Hour, func() { write(client, "\r\n") })
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Hour))
		if n, err := c.Read(make([]byte, 8)); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Read = %d, %v, muốn hết hạn của người gọi", n, err)
		}
		_ = c.SetReadDeadline(time.Time{})
		write(client, "ab")
		buf := make([]byte, 4)
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "\r\nab" {
			t.Errorf("đọc tiếp = %q, %v, muốn đủ bốn byte", buf, err)
		}
		d.wantRejected(t, stranger, "")
	})
}

// Đang chờ header mà cổng tắt: thôi chờ ngay, đóng, và không đếm là lỗi của người gửi.
func TestConn_ReadHeaderCancelled(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := newDoor()
		client, c, _ := d.open(t, lb)
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(time.Second, cancel)
		start := time.Now()
		if err := c.ReadHeader(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("ReadHeader = %v, muốn context.Canceled", err)
		}
		if waited := time.Since(start); waited != time.Second {
			t.Errorf("chờ %v, muốn 1s", waited)
		}
		if _, err := client.Write([]byte("x")); err == nil {
			t.Error("kết nối chưa đóng")
		}
		if err := c.ReadHeader(t.Context()); !errors.Is(err, context.Canceled) {
			t.Errorf("gọi lại = %v, muốn cùng lỗi", err)
		}
		d.wantRejected(t, lb, "")
	})
}

// CloseWrite xuống tới socket; lớp dưới không có nó thì người gọi biết là không làm được.
func TestConn_CloseWrite(t *testing.T) {
	t.Parallel()
	_, c, under := newDoor().open(t, stranger)
	if err := c.CloseWrite(); err != nil || under.halfClosed != 1 {
		t.Errorf("CloseWrite = %v, socket được gọi %d lần, muốn một lần", err, under.halfClosed)
	}
	c.Conn = struct{ net.Conn }{under}
	if err := c.CloseWrite(); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("CloseWrite khi lớp dưới không có = %v, muốn ErrUnsupported", err)
	}
}

// Byte bất kỳ: không panic; không đọc quá 4.096 byte; thành công thì đã đọc đúng 16 + độ dài khai báo, và địa chỉ hợp lệ
// trừ khi là LOCAL.
func FuzzReadHeader(f *testing.F) {
	for _, s := range []string{
		headerIPv4, headerIPv6, headerMapped, headerLocal, tcp4(familyTCP4, 100), tcp4(0x12, 12), signature, "<13>1 thu\n", "",
		signature + "\x21\x11\xff\xff", signature + "\x20\x00\x0f\xf0" + strings.Repeat("x", 4080),
	} {
		f.Add([]byte(s + "sau"))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		addr, local, err := readHeader(r)
		used := len(data) - r.Len()
		if used > maxHeaderBytes {
			t.Fatalf("đã đọc %d byte", used)
		}
		if err != nil {
			if reasonOf(err) == "" {
				t.Errorf("lỗi %v không có lý do", err)
			}
			return
		}
		if want := fixedBytes + int(binary.BigEndian.Uint16(data[14:])); used != want {
			t.Errorf("đã đọc %d byte, muốn đúng %d", used, want)
		}
		if local == addr.IsValid() {
			t.Errorf("local = %v mà địa chỉ = %v", local, addr)
		}
		if addr.Addr().Is4In6() {
			t.Errorf("địa chỉ %v chưa bỏ vỏ IPv6", addr)
		}
	})
}

// endless là socket luôn có byte, để đo riêng giá của lớp bọc.
type endless struct{ net.Conn }

// Read trả đầy p.
func (endless) Read(p []byte) (int, error) { return len(p), nil }

// Giá của lớp bọc ở mỗi lần đọc sau lần đầu: một phép đọc nguyên tử, không cấp phát.
func BenchmarkConn_ReadDirect(b *testing.B) {
	buf := make([]byte, 64<<10)
	wrapped := &Conn{Conn: endless{}}
	for !wrapped.passing.Load() { // tới khi byte đọc thử đã giao hết
		_, _ = wrapped.Read(buf)
	}
	for name, c := range map[string]net.Conn{"trần": endless{}, "bọc": wrapped} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_, _ = c.Read(buf)
			}
		})
	}
}
