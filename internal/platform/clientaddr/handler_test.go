package clientaddr

import (
	"bytes"
	"cmp"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// proxyPeer là RemoteAddr của một kết nối tới từ proxy mà newConfig khai.
const proxyPeer = "172.31.86.11:39518"

// newConfig dựng cấu hình tin hai proxy, một IPv4 một IPv6, ghi log vào logs.
func newConfig(tb testing.TB, logs *bytes.Buffer) Config {
	tb.Helper()
	trusted, err := ParseProxies([]string{"172.31.86.11", "2001:db8::11"})
	if err != nil {
		tb.Fatal(err)
	}
	return Config{
		Trusted: trusted,
		Invalid: prometheus.NewCounter(prometheus.CounterOpts{Name: "invalid_total", Help: "test"}),
		Log:     slog.New(slog.NewTextHandler(logs, nil)),
	}
}

// counted đọc giá trị của c.
func counted(t *testing.T, c prometheus.Counter) float64 {
	t.Helper()
	var m dto.Metric
	if err := c.Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetCounter().GetValue()
}

// newRequest dựng một yêu cầu tới từ peer, mỗi phần tử của forwarded là một dòng X-Forwarded-For.
func newRequest(tb testing.TB, peer string, forwarded ...string) *http.Request {
	tb.Helper()
	r := httptest.NewRequestWithContext(tb.Context(), http.MethodPost, "/ingest", http.NoBody)
	r.RemoteAddr = peer
	for _, v := range forwarded {
		r.Header.Add("X-Forwarded-For", v)
	}
	return r
}

// TestHandler_LastHopOnly: chỉ proxy đã khai được nói hộ, và chỉ phần tử cuối của dòng cuối được dùng. want rỗng nghĩa
// là handler phải nhận nguyên yêu cầu (cùng con trỏ) với địa chỉ của kết nối; invalid là yêu cầu có bị đếm là hỏng không.
func TestHandler_LastHopOnly(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		peer      string // rỗng: proxyPeer
		forwarded []string
		want      string
		invalid   bool
	}{
		{name: "một địa chỉ", forwarded: []string{"192.0.2.7"}, want: "192.0.2.7:0"},
		{name: "client tự đặt một dòng, proxy thêm dòng sau", forwarded: []string{"9.9.9.9", "192.0.2.7"}, want: "192.0.2.7:0"},
		{name: "client tự đặt, proxy nối vào cùng dòng", forwarded: []string{"9.9.9.9, 8.8.8.8,192.0.2.7"}, want: "192.0.2.7:0"},
		{name: "khoảng trắng và tab", forwarded: []string{"9.9.9.9 ,\t 192.0.2.7 \t"}, want: "192.0.2.7:0"},
		{name: "phần của client là rác", forwarded: []string{"<script>, ,,unknown,192.0.2.7"}, want: "192.0.2.7:0"},
		{name: "ip kèm cổng", forwarded: []string{"192.0.2.7:51034"}, want: "192.0.2.7:51034"},
		{name: "IPv6 trần", forwarded: []string{"2001:db8::7"}, want: "[2001:db8::7]:0"},
		{name: "IPv6 kèm cổng", forwarded: []string{"[2001:db8::7]:51034"}, want: "[2001:db8::7]:51034"},
		{name: "IPv4 trong vỏ IPv6", forwarded: []string{"::ffff:192.0.2.7"}, want: "192.0.2.7:0"},
		{name: "IPv4 trong vỏ IPv6, kèm cổng", forwarded: []string{"[::ffff:192.0.2.7]:51034"}, want: "192.0.2.7:51034"},
		{name: "proxy tới dưới dạng IPv4 trong vỏ IPv6", peer: "[::ffff:172.31.86.11]:39518", forwarded: []string{"192.0.2.7"}, want: "192.0.2.7:0"},
		{name: "proxy IPv6", peer: "[2001:db8::11]:39518", forwarded: []string{"192.0.2.7"}, want: "192.0.2.7:0"},

		{name: "thiếu header", invalid: true},
		{name: "dòng cuối trống", forwarded: []string{"9.9.9.9", ""}, invalid: true},
		{name: "dấu phẩy thừa ở cuối không lùi về phần của client", forwarded: []string{"9.9.9.9,"}, invalid: true},
		{name: "dấu phẩy thừa và khoảng trắng", forwarded: []string{"9.9.9.9, "}, invalid: true},
		{name: "phần cuối không phải địa chỉ", forwarded: []string{"9.9.9.9, unknown"}, invalid: true},
		{name: "tên máy", forwarded: []string{"may-1:443"}, invalid: true},
		{name: "cổng quá lớn", forwarded: []string{"192.0.2.7:70000"}, invalid: true},
		{name: "có zone", forwarded: []string{"fe80::1%eth0"}, invalid: true},
		{name: "có zone và cổng", forwarded: []string{"[fe80::1%eth0]:443"}, invalid: true},
		{name: "IPv4 trong vỏ IPv6 có zone", forwarded: []string{"::ffff:192.0.2.7%eth0"}, invalid: true},

		{name: "nơi chưa khai", peer: "172.31.86.12:39518", forwarded: []string{"192.0.2.7"}},
		{name: "nơi chưa khai, header hỏng thì không đếm", peer: "172.31.86.12:39518", forwarded: []string{"unknown"}},
		{name: "proxy IPv6 có zone không phải proxy đã khai", peer: "[2001:db8::11%eth0]:39518", forwarded: []string{"192.0.2.7"}},
		{name: "RemoteAddr không phải địa chỉ", peer: "pipe", forwarded: []string{"192.0.2.7"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			cfg := newConfig(t, &logs)
			tt.peer = cmp.Or(tt.peer, proxyPeer)
			sent := newRequest(t, tt.peer, tt.forwarded...)
			var got *http.Request
			Handler(cfg, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r })).ServeHTTP(httptest.NewRecorder(), sent)

			switch {
			case got == nil:
				t.Fatal("next không được gọi")
			case tt.want == "" && got != sent:
				t.Error("yêu cầu bị sao chép dù địa chỉ không đổi")
			}
			if want := cmp.Or(tt.want, tt.peer); got.RemoteAddr != want {
				t.Errorf("RemoteAddr = %q, muốn %q", got.RemoteAddr, want)
			}
			if sent.RemoteAddr != tt.peer {
				t.Errorf("yêu cầu của net/http bị sửa thành %q", sent.RemoteAddr)
			}
			if n := counted(t, cfg.Invalid); (n == 1) != tt.invalid || n > 1 {
				t.Errorf("số đo header hỏng = %v, hỏng = %v", n, tt.invalid)
			}
			if (logs.Len() > 0) != tt.invalid {
				t.Errorf("log = %q, hỏng = %v", logs.String(), tt.invalid)
			}
		})
	}
}

// TestHandler_NoProxies: không khai proxy nào thì Handler trả đúng next, không bọc gì. Bản cài một máy chạy y như trước.
func TestHandler_NoProxies(t *testing.T) {
	t.Parallel()
	next := http.NewServeMux()
	if got := Handler(Config{}, next); got != http.Handler(next) {
		t.Errorf("Handler không có proxy = %T, muốn chính next", got)
	}
}

// TestHandler_WarnsOncePerMinute_T17: header hỏng liên tục thì đếm đủ mà chỉ một dòng WARN mỗi phút, và dòng đó không
// mang nội dung header.
func TestHandler_WarnsOncePerMinute_T17(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		cfg := newConfig(t, &logs)
		h := Handler(cfg, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		send := func(n int, forwarded ...string) {
			for range n {
				h.ServeHTTP(httptest.NewRecorder(), newRequest(t, proxyPeer, forwarded...))
			}
		}
		lines := func() int { return strings.Count(logs.String(), "\n") }

		send(50, "matkhau=hunter2")
		if got := lines(); got != 1 {
			t.Fatalf("50 yêu cầu hỏng cùng lúc ra %d dòng log, muốn 1", got)
		}
		time.Sleep(warnEvery - time.Nanosecond)
		send(1, "matkhau=hunter2")
		if got := lines(); got != 1 {
			t.Errorf("chưa đủ một phút mà đã có %d dòng", got)
		}
		time.Sleep(time.Nanosecond)
		send(2)
		if got := lines(); got != 2 {
			t.Errorf("sau một phút có %d dòng, muốn 2", got)
		}
		if got := counted(t, cfg.Invalid); got != 53 {
			t.Errorf("số đo = %v, muốn 53", got)
		}
		out := logs.String()
		for _, want := range []string{"reason=unreadable", "reason=missing", "addr=172.31.86.11"} {
			if !strings.Contains(out, want) {
				t.Errorf("log thiếu %q:\n%s", want, out)
			}
		}
		if strings.Contains(out, "hunter2") {
			t.Errorf("log chép nội dung header:\n%s", out)
		}
	})
}

// FuzzLastHop_T30: với mọi dòng header, hàm không panic; địa chỉ trả về luôn hợp lệ, không zone, không vỏ IPv6, và đọc
// lại được từ dạng chữ mà RemoteAddr mang; phần client đặt trước dấu phẩy cuối, hay ở dòng trước, không bao giờ đổi được
// kết quả.
func FuzzLastHop_T30(f *testing.F) {
	for _, s := range []string{"192.0.2.7", "9.9.9.9, 192.0.2.7", "9.9.9.9,", "[2001:db8::7]:443", "fe80::1%eth0", "::ffff:192.0.2.7", "", ",", "192.0.2.7:0"} {
		f.Add("9.9.9.9", s)
	}
	f.Fuzz(func(t *testing.T, before, last string) {
		got, ok := lastHop([]string{last})
		for _, values := range [][]string{{before, last}, {before + "," + last}, {last[strings.LastIndexByte(last, ',')+1:]}} {
			if again, okAgain := lastHop(values); again != got || okAgain != ok {
				t.Fatalf("lastHop(%q) = %v %v, còn lastHop(%q) = %v %v", values, again, okAgain, last, got, ok)
			}
		}
		if !ok {
			if got.IsValid() {
				t.Fatalf("lastHop(%q) hỏng mà vẫn trả %v", last, got)
			}
			return
		}
		if addr := got.Addr(); !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() {
			t.Fatalf("lastHop(%q) = %v", last, got)
		}
		if again, err := netip.ParseAddrPort(got.String()); err != nil || again != got {
			t.Fatalf("%q đọc lại thành %v, %v", got, again, err)
		}
	})
}

// BenchmarkHandler đo phần thêm vào mỗi yêu cầu HTTP của ingest và api: đường đi qua proxy, và đường nối thẳng khi có
// khai proxy.
func BenchmarkHandler(b *testing.B) {
	var logs bytes.Buffer
	h := Handler(newConfig(b, &logs), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	for name, peer := range map[string]string{"proxy": proxyPeer, "direct": "192.0.2.9:1000"} {
		b.Run(name, func(b *testing.B) {
			r := newRequest(b, peer, "192.0.2.7")
			b.ReportAllocs()
			for b.Loop() {
				h.ServeHTTP(nil, r)
			}
		})
	}
}
