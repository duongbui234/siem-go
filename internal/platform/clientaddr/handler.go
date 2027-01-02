package clientaddr

import (
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// warnEvery là quãng ngắn nhất giữa hai dòng WARN về header hỏng. Một dòng cấu hình sai ở máy cân bằng tải làm mọi yêu
// cầu đều hỏng, và log không được lớn theo lượng yêu cầu; số đo Invalid vẫn đếm đủ từng yêu cầu.
const warnEvery = time.Minute

// Config là thứ Handler cần. Khai Trusted thì Invalid và Log bắt buộc; không khai thì hai trường kia không được đụng tới.
type Config struct {
	// Trusted là kết quả của ParseProxies. Rỗng nghĩa là không tin ai.
	Trusted []netip.Prefix
	// Invalid đếm yêu cầu tới từ proxy đã khai mà X-Forwarded-For thiếu hay không đọc được.
	Invalid prometheus.Counter
	Log     *slog.Logger
}

// Handler thay r.RemoteAddr bằng địa chỉ mà proxy đã khai ghi lại, rồi gọi next (LLD 15c mục 3.2). Phải là lớp ngoài
// cùng của http.Server, để log, kiểm toán, bộ chặn dò mật khẩu và bản ghi thô cùng thấy một địa chỉ.
//
// Thay chính RemoteAddr chứ không cất địa chỉ vào context: mọi chỗ đang đọc RemoteAddr tự đúng, và không có chỗ thứ hai
// để người viết mã sau này quên (T-30).
//
// Ba nhánh:
//   - Kết nối từ nơi chưa khai: gọi next với đúng r, không đọc header. Ai cũng tự đặt được header đó.
//   - Từ proxy đã khai, header đọc được: next nhận một bản sao nông của r mang địa chỉ client.
//   - Từ proxy đã khai, header thiếu hay hỏng: giữ địa chỉ proxy, tăng Invalid, và WARN nhiều nhất một dòng mỗi
//     warnEvery. Không từ chối: danh tính là token hay phiên chứ không phải địa chỉ, nên từ chối thì một dòng cấu hình
//     sai ở HAProxy làm ngừng nhận log.
//
// cfg.Trusted rỗng thì trả thẳng next: bản cài không có máy cân bằng tải chạy đúng đường như khi chưa có gói này.
// Handler trả về dùng được từ nhiều goroutine và không chặn.
func Handler(cfg Config, next http.Handler) http.Handler {
	if len(cfg.Trusted) == 0 {
		return next
	}
	return &handler{cfg: cfg, next: next}
}

// handler là http.Handler mà Handler trả về khi có proxy được tin.
type handler struct {
	cfg  Config
	next http.Handler

	mu     sync.Mutex
	warned time.Time // lúc ghi dòng WARN gần nhất; mu bảo vệ
}

// ServeHTTP chọn một trong ba nhánh mô tả ở Handler rồi gọi next đúng một lần.
func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	// Cổng nghe trên "::" thấy máy IPv4 dưới dạng ::ffff:a.b.c.d, còn danh sách đã khai là dạng IPv4.
	proxy := peer.Addr().Unmap()
	if err != nil || !h.trusts(proxy) {
		h.next.ServeHTTP(w, r)
		return
	}
	values := r.Header.Values("X-Forwarded-For")
	client, ok := lastHop(values)
	if !ok {
		h.invalid(r, proxy, len(values) == 0)
		h.next.ServeHTTP(w, r)
		return
	}
	// Bản sao nông: r là của net/http, nó còn dùng r sau khi handler trả về.
	r = r.WithContext(r.Context())
	r.RemoteAddr = client.String()
	h.next.ServeHTTP(w, r)
}

// trusts cho biết addr, đã bỏ vỏ IPv6, có phải một proxy đã khai không. Danh sách có tối đa maxProxies mục nên duyệt
// thẳng; addr có zone không bao giờ khớp.
func (h *handler) trusts(addr netip.Addr) bool {
	return slices.ContainsFunc(h.cfg.Trusted, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// invalid đếm một yêu cầu từ proxy mà header thiếu (missing) hay không đọc được, và ghi WARN nếu dòng trước đã cũ hơn
// warnEvery. Log nêu proxy nào và thiếu hay hỏng, không bao giờ nêu nội dung header: phần đó do người lạ viết được.
func (h *handler) invalid(r *http.Request, proxy netip.Addr, missing bool) {
	h.cfg.Invalid.Inc()
	now := time.Now()
	h.mu.Lock()
	due := h.warned.IsZero() || now.Sub(h.warned) >= warnEvery
	if due {
		h.warned = now
	}
	h.mu.Unlock()
	if !due {
		return
	}
	reason := "unreadable"
	if missing {
		reason = "missing"
	}
	h.cfg.Log.WarnContext(r.Context(), "trusted proxy sent no usable X-Forwarded-For; using the address of the proxy, "+
		"so its clients share one address", logging.KeyAddr, proxy.String(), logging.KeyReason, reason)
}

// lastHop đọc địa chỉ client từ các dòng X-Forwarded-For, theo thứ tự chúng tới: phần tử cuối của dòng cuối. Đó là phần
// duy nhất do proxy đã khai viết; mọi phần trước nó có thể do client tự đặt, nên không bao giờ được dùng, kể cả khi phần
// cuối trống hay hỏng. Vì vậy dấu phẩy thừa ở cuối là hỏng, không phải thứ để bỏ qua rồi lùi lại một phần tử.
//
// Nhận địa chỉ trần, "ip:cổng" và "[v6]:cổng"; không có cổng thì cổng là 0. Địa chỉ trả về đã bỏ vỏ ::ffff:. Địa chỉ có
// zone là hỏng: tên card mạng chỉ có nghĩa trên máy của proxy. IPv6 kèm cổng mà thiếu ngoặc ("2001:db8::1:443") đọc ra
// một địa chỉ khác, không cách nào biết được; HAProxy không viết như vậy.
//
// ok = false khi không có dòng nào hay phần cuối không đọc được. Hàm thuần.
func lastHop(values []string) (client netip.AddrPort, ok bool) {
	if len(values) == 0 {
		return netip.AddrPort{}, false
	}
	last := values[len(values)-1]
	last = strings.Trim(last[strings.LastIndexByte(last, ',')+1:], " \t")
	addr, err := netip.ParseAddr(last)
	port := uint16(0)
	if err != nil {
		withPort, err := netip.ParseAddrPort(last)
		if err != nil {
			return netip.AddrPort{}, false
		}
		addr, port = withPort.Addr(), withPort.Port()
	}
	// Unmap trước khi hỏi zone sẽ làm rơi zone của "::ffff:192.0.2.7%eth0".
	if addr.Zone() != "" {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr.Unmap(), port), true
}
