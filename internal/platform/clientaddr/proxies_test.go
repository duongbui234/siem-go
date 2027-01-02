package clientaddr

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// TestParseProxies_T30 chạy bảng các cách viết trusted_proxies: cách đúng cho ra đúng prefix một địa chỉ, cách sai trả
// lỗi có nêu mục sai. Ca nào lọt ở đây là một máy lạ được phép nói hộ địa chỉ người khác.
func TestParseProxies_T30(t *testing.T) {
	var many []string
	for i := range maxProxies + 1 {
		many = append(many, fmt.Sprintf("192.0.2.%d", i+1))
	}
	tests := []struct {
		name    string
		in      []string
		want    []string
		wantErr string // một đoạn của lỗi; rỗng là không lỗi
	}{
		{name: "rỗng là không tin ai"},
		{name: "địa chỉ trần và /32", in: []string{"172.31.86.11", "172.31.86.12/32"}, want: []string{"172.31.86.11/32", "172.31.86.12/32"}},
		{name: "IPv6", in: []string{"2001:db8::1", "2001:db8::2/128"}, want: []string{"2001:db8::1/128", "2001:db8::2/128"}},
		{name: "IPv4 trong vỏ IPv6", in: []string{"::ffff:192.0.2.7"}, want: []string{"192.0.2.7/32"}},
		{name: "IPv4 trong vỏ IPv6, kèm /128", in: []string{"::ffff:192.0.2.7/128"}, want: []string{"192.0.2.7/32"}},
		{name: "mục trùng", in: []string{"192.0.2.7", "192.0.2.7/32", "::ffff:192.0.2.7"}, want: []string{"192.0.2.7/32"}},
		{name: "dải IPv4", in: []string{"192.0.2.7", "172.31.86.0/24"}, wantErr: `"172.31.86.0/24"`},
		{name: "dải IPv6", in: []string{"2001:db8::/127"}, wantErr: `"2001:db8::/127"`},
		{name: "tên máy", in: []string{"lb-1"}, wantErr: `"lb-1"`},
		{name: "kèm cổng", in: []string{"192.0.2.7:443"}, wantErr: `"192.0.2.7:443"`},
		{name: "mục trống", in: []string{"192.0.2.7", ""}, wantErr: `""`},
		{name: "có zone", in: []string{"fe80::1%eth0"}, wantErr: "zone"},
		{name: "0.0.0.0", in: []string{"0.0.0.0"}, wantErr: `"0.0.0.0"`},
		{name: "0.0.0.0/0", in: []string{"0.0.0.0/0"}, wantErr: `"0.0.0.0/0"`},
		{name: "::", in: []string{"::"}, wantErr: `"::"`},
		{name: "quá nhiều mục", in: many, wantErr: "at most 16"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseProxies(tt.in)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("ParseProxies(%q) error = %v, want one naming %s", tt.in, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseProxies(%q) error = %v", tt.in, err)
			}
			var want []netip.Prefix
			for _, w := range tt.want {
				want = append(want, netip.MustParsePrefix(w))
			}
			if !slices.Equal(got, want) {
				t.Errorf("ParseProxies(%q) = %v, want %v", tt.in, got, want)
			}
		})
	}
}
