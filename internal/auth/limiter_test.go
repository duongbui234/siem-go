package auth_test

import (
	"fmt"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/duongbui234/siem-go/internal/auth"
)

// failures thử n lần từ addr, lần nào cũng được nhận và coi là hỏng.
func failures(t *testing.T, l *auth.AddressLimiter, addr string, n int) {
	t.Helper()
	for i := range n {
		if _, wait := l.Take(netip.MustParseAddr(addr)); wait != 0 {
			t.Fatalf("lần %d từ %s phải chờ %v, muốn được thử", i+1, addr, wait)
		}
	}
}

// waitFor trả quãng mà lần thử kế từ addr phải chờ; 0 nghĩa là lần đó ĐÃ được giữ chỗ.
func waitFor(l *auth.AddressLimiter, addr string) time.Duration {
	_, wait := l.Take(netip.MustParseAddr(addr))
	return wait
}

// TestAddressLimiter_Backoff: 19 lần đầu tự do; từ lần sai thứ 20 thì chờ 1 giây, gấp đôi mỗi lần, tối đa 60 giây;
// lần bị bắt chờ không đẩy giờ chờ ra xa thêm (T-50).
func TestAddressLimiter_Backoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := auth.NewAddressLimiter()
		failures(t, l, "10.0.0.1", 20)
		for _, want := range []time.Duration{1, 2, 4, 8, 16, 32, 60, 60, 60} {
			want *= time.Second
			if got := waitFor(l, "10.0.0.1"); got != want {
				t.Fatalf("phải chờ %v, muốn %v", got, want)
			}
			time.Sleep(want - time.Millisecond)
			if got := waitFor(l, "10.0.0.1"); got != time.Millisecond {
				t.Fatalf("sát giờ còn chờ %v, muốn 1ms", got)
			}
			time.Sleep(time.Millisecond)
			failures(t, l, "10.0.0.1", 1) // hết chờ: thử được một lần, và lần đó đặt giờ chờ kế
		}
	})
}

// TestAddressLimiter_Window: lần sai cũ hơn 10 phút không còn tính.
func TestAddressLimiter_Window(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := auth.NewAddressLimiter()
		failures(t, l, "10.0.0.1", 19)
		time.Sleep(10*time.Minute + time.Millisecond)
		failures(t, l, "10.0.0.1", 20)
		if got := waitFor(l, "10.0.0.1"); got != time.Second {
			t.Errorf("phải chờ %v, muốn 1s", got)
		}
	})
}

// TestAddressLimiter_GiveBack: lần thử không hỏng (đăng nhập đúng, hay không kiểm được) trả lại chỗ của nó, mà không
// xoá những lần hỏng trước đó.
func TestAddressLimiter_GiveBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := auth.NewAddressLimiter()
		addr := netip.MustParseAddr("10.0.0.1")
		failures(t, l, "10.0.0.1", 19)
		for range 50 {
			giveBack, wait := l.Take(addr)
			if wait != 0 {
				t.Fatalf("phải chờ %v sau khi đã trả chỗ", wait)
			}
			giveBack()
		}
		failures(t, l, "10.0.0.1", 1)
		if got := waitFor(l, "10.0.0.1"); got != time.Second {
			t.Errorf("phải chờ %v, muốn 1s: 20 lần hỏng vẫn còn đó", got)
		}
	})
}

// TestAddressLimiter_Groups: IPv6 đếm theo /64, IPv4-trong-IPv6 là chính địa chỉ IPv4 đó.
func TestAddressLimiter_Groups(t *testing.T) {
	cases := []struct {
		name, first, second string
		same                bool
	}{
		{"cùng /64", "2001:db8:0:1::1", "2001:db8:0:1:ffff::2", true},
		{"khác /64", "2001:db8:0:1::1", "2001:db8:0:2::1", false},
		{"IPv4 bọc", "10.0.0.1", "::ffff:10.0.0.1", true},
		{"IPv4 cạnh nhau", "10.0.0.1", "10.0.0.2", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := auth.NewAddressLimiter()
			failures(t, l, tc.first, 20)
			if got := waitFor(l, tc.second) > 0; got != tc.same {
				t.Errorf("%s phải chờ = %v, muốn %v", tc.second, got, tc.same)
			}
		})
	}
}

// TestAddressLimiter_Capacity: chỉ nhớ 10.000 địa chỉ; địa chỉ lâu nhất không thử bị quên trước.
func TestAddressLimiter_Capacity(t *testing.T) {
	l := auth.NewAddressLimiter()
	failures(t, l, "192.0.2.1", 20)
	failures(t, l, "192.0.2.2", 20)
	if waitFor(l, "192.0.2.1") == 0 { // chạm lại .1: giờ .2 là cái cũ nhất
		t.Fatal("192.0.2.1 phải đang chờ")
	}
	for i := range 9999 { // .1, .2 và 9.999 địa chỉ mới = 10.001
		failures(t, l, fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), 1)
	}
	if waitFor(l, "192.0.2.1") == 0 {
		t.Error("192.0.2.1 vừa được dùng mà đã bị quên")
	}
	if waitFor(l, "192.0.2.2") != 0 {
		t.Error("192.0.2.2 cũ nhất mà còn được nhớ: bộ nhớ không có trần")
	}
}
