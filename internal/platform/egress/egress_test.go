package egress_test

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/duongbui234/siem-go/internal/platform/egress"
)

// get gọi url bằng client c; trả mã trạng thái và lỗi.
func get(t *testing.T, c *egress.Client, url string) (int, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.Body.Close()
}

// TestEgress_BlocksInternal_T37: mọi cách viết một địa chỉ nội bộ đều bị từ chối trước khi có gói tin nào đi. Các cách viết lạ (số nguyên, bát phân) do bộ phân giải của hệ điều hành hiểu, nên thử qua
// đường nối thật chứ không qua hàm kiểm địa chỉ.
func TestEgress_BlocksInternal_T37(t *testing.T) {
	t.Parallel()
	c := egress.New(egress.Config{})
	for _, host := range []string{
		"127.0.0.1", "127.8.8.8", "localhost", "0.0.0.0", "0.1.2.3", "10.0.0.1", "172.16.0.1", "172.31.255.254", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "100.100.100.100", "198.18.0.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
		"[::1]", "[::]", "[fe80::1]", "[fc00::1]", "[fd00:ec2::254]", "[ff02::1]", "[2001:db8::1]",
		"[::ffff:127.0.0.1]", "[::ffff:169.254.169.254]", "[::127.0.0.1]", "[64:ff9b::7f00:1]", "[64:ff9b::a9fe:a9fe]", "[2002:7f00:1::]",
	} {
		if _, err := get(t, c, "http://"+host+":9/"); !errors.Is(err, egress.ErrBlocked) {
			t.Errorf("%s: %v, muốn bị chặn", host, err)
		}
		if conn, err := c.DialContext(t.Context(), "tcp", net.JoinHostPort(strings.Trim(host, "[]"), "9")); !errors.Is(err, egress.ErrBlocked) {
			t.Errorf("DialContext %s: %v, %v, muốn bị chặn", host, conn, err)
		}
	}
}

// TestEgress_PublicAddresses: địa chỉ công cộng thì qua, kể cả IPv4 đi qua cổng NAT64 của một mạng chỉ có IPv6. Hỏi hàm kiểm, không nối đi đâu.
func TestEgress_PublicAddresses(t *testing.T) {
	t.Parallel()
	c := egress.New(egress.Config{})
	for _, addr := range []string{"1.1.1.1", "149.154.167.220", "172.15.0.1", "172.32.0.1", "100.63.0.1", "100.128.0.1", "2606:4700::1111", "64:ff9b::101:101"} {
		if err := c.Check(netip.MustParseAddr(addr)); err != nil {
			t.Errorf("%s: %v, muốn được", addr, err)
		}
	}
	// Bộ phân giải nào trả IPv4 dưới dạng IPv6 thì phép so dải của IPv4 không khớp nếu quên đổi về dạng gốc. Go tự đổi ở đường nối, nên chỉ thấy khi hỏi thẳng.
	for _, addr := range []string{"::ffff:100.64.0.1", "::ffff:0.1.2.3", "::ffff:198.18.0.1", "fe80::1%eth0"} {
		if err := c.Check(netip.MustParseAddr(addr)); !errors.Is(err, egress.ErrBlocked) {
			t.Errorf("%s: %v, muốn bị chặn", addr, err)
		}
	}
	open := egress.New(egress.Config{Allow: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}})
	if err := open.Check(netip.MustParseAddr("::ffff:100.64.0.1")); err != nil {
		t.Errorf("địa chỉ đã khai, viết dạng IPv6: %v, muốn được", err)
	}
}

// listen mở một cổng trên 127.0.0.1 và đếm số kết nối tới nó.
func listen(t *testing.T) (addr string, hits *atomic.Int32) {
	t.Helper()
	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	hits = new(atomic.Int32)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			_ = conn.Close()
		}
	}()
	return l.Addr().String(), hits
}

// rebinding là một bộ phân giải tên của kẻ tấn công: lần hỏi đầu trả một địa chỉ công cộng, từ lần thứ hai trả 127.0.0.1.
func rebinding() *net.Resolver {
	var asked atomic.Int32
	return &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer func() { _ = server.Close() }()
			// Kết nối không phải gói tin thì Go gửi DNS kiểu TCP: hai byte độ dài đứng trước.
			head := make([]byte, 2)
			if _, err := io.ReadFull(server, head); err != nil {
				return
			}
			raw := make([]byte, int(head[0])<<8|int(head[1]))
			if _, err := io.ReadFull(server, raw); err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(raw) != nil || len(m.Questions) == 0 {
				return
			}
			q := m.Questions[0]
			m.Response, m.Additionals = true, nil
			if q.Type == dnsmessage.TypeA {
				ip := [4]byte{93, 184, 215, 14}
				if asked.Add(1) > 1 {
					ip = [4]byte{127, 0, 0, 1}
				}
				m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class}, Body: &dnsmessage.AResource{A: ip}}}
			}
			out, err := m.Pack()
			if err != nil {
				return
			}
			_, _ = server.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)) //nolint:gosec // G115: câu trả lời vài chục byte
		}()
		return client, nil
	}}
}

// TestEgress_NameChangesAddress_T37: tên miền trỏ ra ngoài ở lần hỏi đầu, rồi về máy này ở lần nối. Kiểm tên trước rồi mới nối thì lọt; kiểm đúng địa chỉ sắp nối thì không, và không gói tin nào tới nơi.
func TestEgress_NameChangesAddress_T37(t *testing.T) {
	t.Parallel()
	addr, hits := listen(t)
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	dns := rebinding()
	if first, err := dns.LookupHost(t.Context(), "hook.vi-du.test"); err != nil || len(first) != 1 || first[0] != "93.184.215.14" {
		t.Fatalf("lần hỏi đầu: %v, %v", first, err)
	}
	c := egress.New(egress.Config{Resolver: dns})
	if _, err := get(t, c, "http://hook.vi-du.test:"+port+"/"); !errors.Is(err, egress.ErrBlocked) {
		t.Errorf("%v, muốn bị chặn", err)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("cổng nội bộ nhận %d kết nối", n)
	}
}

// TestEgress_AllowOneAddress: ngoại lệ mở đúng địa chỉ đã khai; địa chỉ nội bộ khác vẫn bị chặn. Chuyển hướng không được đi theo, dù trỏ ra đâu: người gọi thấy chính câu trả lời 302.
func TestEgress_AllowOneAddress(t *testing.T) {
	t.Parallel()
	secret, hits := listen(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/chuyen" {
			http.Redirect(w, r, "http://"+secret+"/latest/meta-data/", http.StatusFound)
		}
	}))
	t.Cleanup(srv.Close)
	c := egress.New(egress.Config{Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}})
	if code, err := get(t, c, srv.URL); err != nil || code != http.StatusOK {
		t.Errorf("địa chỉ đã khai: %d, %v", code, err)
	}
	if code, err := get(t, c, srv.URL+"/chuyen"); err != nil || code != http.StatusFound || hits.Load() != 0 {
		t.Errorf("chuyển hướng: %d, %v, %d kết nối tới đích; muốn 302 và không đi theo", code, err, hits.Load())
	}
	if _, err := get(t, c, "http://127.0.0.2:9/"); !errors.Is(err, egress.ErrBlocked) {
		t.Errorf("địa chỉ nội bộ khác: %v, muốn bị chặn", err)
	}
}

// TestEgress_IgnoresProxyEnv: proxy trong biến môi trường mà được dùng thì mọi phép kiểm địa chỉ chỉ thấy địa chỉ của proxy.
func TestEgress_IgnoresProxyEnv(t *testing.T) {
	proxy, hits := listen(t)
	for _, name := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "ALL_PROXY"} {
		t.Setenv(name, "http://"+proxy)
	}
	if _, err := get(t, egress.New(egress.Config{}), "http://10.0.0.1:9/"); !errors.Is(err, egress.ErrBlocked) || hits.Load() != 0 {
		t.Errorf("%v, proxy nhận %d kết nối; muốn bị chặn và không đi qua proxy", err, hits.Load())
	}
}

// TestEgress_ErrorsHideURL_T11: đường dẫn của webhook Slack và của bot Telegram tự nó là bí mật, mà lỗi của net/http chép cả URL. Lỗi trả về không được mang nó, dù hỏng vì lý do gì.
func TestEgress_ErrorsHideURL_T11(t *testing.T) {
	t.Parallel()
	const secret = "bot123456:BI-MAT-TRONG-URL" //nolint:gosec // G101: bí mật giả của bài
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	t.Cleanup(slow.Close)
	open := egress.New(egress.Config{Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/16")}, Timeout: 50 * time.Millisecond})
	for name, call := range map[string]func() error{
		"bị chặn":    func() error { _, err := get(t, egress.New(egress.Config{}), "https://127.0.0.1/"+secret); return err },
		"hết giờ":    func() error { _, err := get(t, open, slow.URL+"/"+secret); return err },
		"bị từ chối": func() error { _, err := get(t, open, "http://127.0.0.1:1/"+secret); return err },
		"không nói TLS": func() error {
			_, err := get(t, open, strings.Replace(slow.URL, "http:", "https:", 1)+"/"+secret)
			return err
		},
	} {
		if err := call(); err == nil || strings.Contains(err.Error(), "BI-MAT") {
			t.Errorf("%s: %v, muốn một lỗi không có đường dẫn", name, err)
		}
	}
}

// TestParseAllow: khai một địa chỉ hay một dải nhỏ; dải rộng tới mức tắt cả phép chặn thì từ chối, vì đó gần như chắc chắn là gõ nhầm.
func TestParseAllow(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"192.168.1.20": "192.168.1.20/32", "192.168.1.0/24": "192.168.1.0/24", "10.1.2.3/16": "10.1.0.0/16", "fd00::5": "fd00::5/128",
		"0.0.0.0/0": "", "10.0.0.0/8": "", "::/0": "", "mail.vi-du.vn": "", "": "",
	} {
		got, err := egress.ParseAllow([]string{in})
		if want == "" {
			if err == nil {
				t.Errorf("ParseAllow(%q) = %v, muốn lỗi", in, got)
			}
			continue
		}
		if err != nil || len(got) != 1 || got[0].String() != want {
			t.Errorf("ParseAllow(%q) = %v, %v; muốn %s", in, got, err, want)
		}
	}
}
