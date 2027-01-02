// Package clientaddr trả địa chỉ thật của client đứng sau một máy cân bằng tải đã khai (T-30, LLD 15c mục 3.2).
//
// Đứng sau HAProxy thì mọi kết nối đều từ địa chỉ của HAProxy. Ai cũng tự đặt được header X-Forwarded-For, nên lời
// "client thật là ai" chỉ đáng tin khi nó đến từ đúng địa chỉ người vận hành đã khai ở trusted_proxies.
package clientaddr

import (
	"fmt"
	"net/netip"
)

// maxProxies là số mục tối đa của trusted_proxies. Một bản cài có hai, ba máy cân bằng tải; danh sách dài hơn hẳn gần
// như chắc chắn là khai nhầm cả mạng thành từng địa chỉ.
const maxProxies = 16

// ParseProxies đọc trusted_proxies: mỗi mục là địa chỉ của một máy, viết trần ("172.31.86.11") hay kèm /32, /128.
// Config gọi nó lúc nạp để cấu hình sai thì tiến trình không khởi động; ingest và api gọi lại lúc dựng cửa.
//
// Chỉ nhận từng địa chỉ, không nhận dải. Máy nằm trong danh sách được nói hộ địa chỉ của mọi người khác, và ở cửa
// syslog TCP địa chỉ đó là danh tính của nguồn; một dải rộng là trao quyền ấy cho máy chưa ai nghĩ tới. Vì cùng lý do,
// 0.0.0.0 và :: bị từ chối. Địa chỉ có zone (fe80::1%eth0) cũng vậy: tên card mạng đổi theo máy, nên nó không so được.
//
// Kết quả luôn là prefix một địa chỉ, dạng IPv4 đã bỏ vỏ ::ffff:, đã bỏ mục trùng; danh sách rỗng trả nil, nghĩa là
// không tin ai. Lỗi nêu đúng mục sai và cách viết đúng. Hàm thuần, gọi cùng lúc từ nhiều goroutine được.
func ParseProxies(list []string) ([]netip.Prefix, error) {
	if len(list) > maxProxies {
		return nil, fmt.Errorf("%d entries: want at most %d, one address per load balancer", len(list), maxProxies)
	}
	var out []netip.Prefix
	seen := make(map[netip.Addr]bool, len(list))
	for _, s := range list {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			p, prefixErr := netip.ParsePrefix(s)
			if prefixErr != nil {
				return nil, fmt.Errorf("%q: want the IP address of one load balancer, like 192.168.1.20", s)
			}
			if !p.IsSingleIP() {
				return nil, fmt.Errorf("%q: covers more than one address; list each load balancer by its own address", s)
			}
			addr = p.Addr()
		}
		addr = addr.Unmap()
		if addr.Zone() != "" {
			return nil, fmt.Errorf("%q: an address with a zone cannot be trusted; use a routable address", s)
		}
		if addr.IsUnspecified() {
			return nil, fmt.Errorf("%q: is not the address of a machine", s)
		}
		if seen[addr] {
			continue
		}
		seen[addr] = true
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}
