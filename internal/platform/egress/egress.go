// Package egress là cửa duy nhất để siem-go gọi ra Internet: gửi thông báo, nhịp chuông, và về sau là tải danh sách IP xấu (LLD 06 mục 3.8).
//
// Địa chỉ đích ở những chỗ đó do người có quyền khai, và siem-go đứng ở một chỗ mà họ không đứng: nó nối được tới ClickHouse, PostgreSQL, trang quản trị của máy, và dịch vụ metadata của nhà cho thuê.
// Khai một webhook trỏ vào đó là mượn tay siem-go để đọc hay điều khiển chúng (T-37). Vì vậy cửa này từ chối mọi địa chỉ nội bộ, trừ những địa chỉ mà cấu hình của máy cho phép.
//
// Kho đối tượng, ClickHouse và Kafka không đi qua đây: đích của chúng nằm trong cấu hình của máy, và thường chính là địa chỉ nội bộ.
package egress

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"
)

// defaultTimeout là hạn của một lời gọi, từ lúc phân giải tên tới khi đọc xong thân trả lời.
const defaultTimeout = 20 * time.Second

// ErrBlocked là lỗi khi đích là một địa chỉ nội bộ chưa được cho phép. Chưa gói tin nào được gửi tới đó.
var ErrBlocked = errors.New("destination is an internal address; list it in egress.allow if it is meant to be reached")

// internal là những dải không phải Internet mà các hàm Is… của netip không nói tới.
var internal = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "mạng này": Linux nối 0.0.0.0 về chính nó
	netip.MustParsePrefix("100.64.0.0/10"),   // NAT của nhà mạng, và Tailscale
	netip.MustParsePrefix("192.0.0.0/24"),    // dành riêng của IETF
	netip.MustParsePrefix("192.0.2.0/24"),    // tài liệu
	netip.MustParsePrefix("198.18.0.0/15"),   // đo thiết bị mạng
	netip.MustParsePrefix("198.51.100.0/24"), // tài liệu
	netip.MustParsePrefix("203.0.113.0/24"),  // tài liệu
	netip.MustParsePrefix("240.0.0.0/4"),     // dành riêng, gồm 255.255.255.255
	netip.MustParsePrefix("::/96"),           // IPv4 viết trong IPv6 kiểu cũ
	netip.MustParsePrefix("::ffff:0:0:0/96"), // IPv4 đã dịch (SIIT)
	netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64 của riêng một mạng
	netip.MustParsePrefix("100::/64"),        // hố đen
	netip.MustParsePrefix("2001::/32"),       // Teredo: IPv4 nằm bên trong
	netip.MustParsePrefix("2001:db8::/32"),   // tài liệu
	netip.MustParsePrefix("2002::/16"),       // 6to4: IPv4 nằm bên trong
	netip.MustParsePrefix("fec0::/10"),       // mạng nội bộ kiểu cũ
}

// nat64 là dải mà mạng chỉ có IPv6 dùng để nối tới IPv4: bốn byte cuối là địa chỉ IPv4 thật.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// Config là cách mở cửa. Giá trị zero là chặn mọi địa chỉ nội bộ, hạn 20 giây.
type Config struct {
	Allow    []netip.Prefix // địa chỉ nội bộ vẫn được nối tới, từ egress.allow; dùng ParseAllow
	Timeout  time.Duration  // hạn một lời gọi; 0 là 20 giây
	Resolver *net.Resolver  // nil là của hệ điều hành; chỉ test đặt
}

// Client gọi ra Internet. Dùng đồng thời được. Nó giữ kết nối để dùng lại, nên mỗi tiến trình chỉ cần một cái.
type Client struct {
	allow  []netip.Prefix
	dialer *net.Dialer
	http   *http.Client
}

// New tạo Client; chưa nối đi đâu.
func New(cfg Config) *Client {
	if cfg.Timeout == 0 {
		cfg.Timeout = defaultTimeout
	}
	c := &Client{allow: cfg.Allow}
	c.dialer = &net.Dialer{Timeout: cfg.Timeout, Resolver: cfg.Resolver, Control: c.control}
	c.http = &http.Client{
		Timeout: cfg.Timeout,
		// Không theo chuyển hướng: nơi nhận webhook không có lý do gì để chuyển, và theo thì đem cả thân tin lẫn chữ ký tới chỗ người khai không biết. Người gọi thấy chính câu 3xx.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			// Proxy để nil là không đọc HTTP_PROXY. Qua proxy thì phép kiểm chỉ thấy địa chỉ của proxy, còn proxy nối đi đâu thì không ai kiểm.
			DialContext:         c.dialer.DialContext,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: cfg.Timeout,
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        10,
			IdleConnTimeout:     time.Minute,
		},
	}
	return c
}

// control chạy ngay trước khi hệ điều hành mở kết nối, sau khi tên đã thành địa chỉ, và chạy lại cho từng địa chỉ được thử. Đây là chỗ duy nhất biết chắc sẽ nối tới đâu: kiểm tên miền trước rồi mới nối thì
// giữa hai lúc đó tên có thể trỏ sang chỗ khác.
func (c *Client) control(_, address string, _ syscall.RawConn) error {
	at, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: cannot tell what %q is", ErrBlocked, address)
	}
	return c.Check(at.Addr())
}

// Check trả ErrBlocked khi addr là địa chỉ nội bộ và chưa được cho phép. Danh sách cho phép được xét trước, trên dạng IPv4 gốc của địa chỉ.
func (c *Client) Check(addr netip.Addr) error {
	addr = addr.Unmap().WithZone("")
	for _, p := range c.allow {
		if p.Contains(addr) {
			return nil
		}
	}
	if nat64.Contains(addr) {
		b := addr.As16()
		return c.Check(netip.AddrFrom4([4]byte(b[12:])))
	}
	// IsGlobalUnicast loại loopback, link-local, multicast và địa chỉ rỗng; nó vẫn nhận mạng riêng.
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return fmt.Errorf("%w: %s", ErrBlocked, addr)
	}
	for _, p := range internal {
		if p.Contains(addr) {
			return fmt.Errorf("%w: %s", ErrBlocked, addr)
		}
	}
	return nil
}

// Do gửi một yêu cầu. Câu trả lời 3xx được trả nguyên cho người gọi. Người gọi đọc hết và đóng thân, để kết nối được dùng lại.
//
// Lỗi không bao giờ mang URL: đường dẫn của webhook Slack và của bot Telegram tự nó là bí mật, còn net/http thì chép cả URL vào lỗi (T-11).
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	resp, err := c.http.Do(req) //nolint:gosec // G704: địa chỉ đích được kiểm ở control, ngay trước khi nối
	if err != nil {
		if wrapped, ok := errors.AsType[*url.Error](err); ok {
			err = wrapped.Err
		}
		return nil, fmt.Errorf("http request failed: %w", err)
	}
	return resp, nil
}

// DialContext mở một kết nối TCP qua cùng phép kiểm, cho giao thức không phải HTTP, như gửi thư. Hạn mở kết nối là hạn của Client hay của ctx, cái nào tới trước; đọc và ghi sau đó thì người gọi tự đặt hạn.
func (c *Client) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return c.dialer.DialContext(ctx, network, addr)
}

// ParseAllow đọc egress.allow: mỗi phần tử là một địa chỉ hay một dải. Dải rộng hơn /16 của IPv4 hay /48 của IPv6 bị từ chối: nó tắt gần hết phép chặn, và gần như chắc chắn là gõ nhầm.
func ParseAllow(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			addr, addrErr := netip.ParseAddr(s)
			if addrErr != nil {
				return nil, fmt.Errorf("%q: want an IP address or a prefix like 192.168.1.20/32", s)
			}
			p = netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen())
		}
		least := 16
		if p.Addr().Is6() {
			least = 48
		}
		if p.Bits() < least {
			return nil, fmt.Errorf("%q: wider than /%d, which would open most internal networks", s, least)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}
