package ingest

import (
	"maps"
	"slices"
	"sync"
	"time"
)

// Số gói UDP theo phút. Như số lô HTTP và địa chỉ lạ: ingest không nói chuyện với PostgreSQL (F-20), nên nó chỉ cộng
// trong bộ nhớ; app lấy ra mỗi phút rồi ghi vào siem.udp_counts, nơi việc nền xét tỉ lệ mất.

// maxUDPMinutes là số phút được giữ khi chưa ghi được (PostgreSQL chết): một ngày. Lâu hơn thì phút cũ nhất bị bỏ; cảnh
// báo chỉ xét 5 phút gần nhất, nên phần bị bỏ không làm lỡ cảnh báo nào.
const maxUDPMinutes = 24 * 60

// UDPMinute là số gói của cửa syslog UDP trong một phút đồng hồ của một tiến trình.
type UDPMinute struct {
	Minute time.Time // đầu phút, UTC
	// Received là số gói chương trình đã đọc khỏi socket, kể cả gói rỗng, gói từ địa chỉ chưa khai và gói bỏ sau đó.
	Received int64
	// QueueDropped là gói đã đọc mà không vào được ingest.raw: hàng đợi đầy hay đóng, hay Kafka từ chối hẳn.
	QueueDropped int64
	// KernelDropped là gói nhân bỏ trước khi chương trình đọc được, thường vì bộ đệm nhận đầy.
	KernelDropped int64
}

// udpCounter cộng ba số theo phút. Giá trị zero dùng được; dùng được từ nhiều goroutine (người đọc, callback của Kafka,
// vòng hỏi nhân và app).
type udpCounter struct {
	mu       sync.Mutex
	byMinute map[int64]UDPMinute // khoá là giờ Unix của đầu phút
}

// add cộng vào phút chứa at.
func (c *udpCounter) add(at time.Time, received, queueDropped, kernelDropped int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.merge(UDPMinute{
		Minute: at.UTC().Truncate(time.Minute), Received: received, QueueDropped: queueDropped, KernelDropped: kernelDropped,
	})
}

// take trả mọi phút đang giữ, cũ nhất trước, và đếm lại từ đầu.
func (c *udpCounter) take() []UDPMinute {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]UDPMinute, 0, len(c.byMinute))
	for _, k := range slices.Sorted(maps.Keys(c.byMinute)) {
		out = append(out, c.byMinute[k])
	}
	c.byMinute = nil
	return out
}

// put cộng trả lại những phút đã lấy mà chưa ghi được.
func (c *udpCounter) put(minutes []UDPMinute) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range minutes {
		c.merge(m)
	}
}

// merge cộng m vào phút của nó, rồi bỏ phút cũ nhất khi quá trần. Người gọi giữ khoá. Tìm phút cũ nhất là O(n) nhưng
// chỉ xảy ra khi đã đầy, tức mỗi phút một lần khi PostgreSQL chết hơn một ngày.
func (c *udpCounter) merge(m UDPMinute) {
	if c.byMinute == nil {
		c.byMinute = map[int64]UDPMinute{}
	}
	k := m.Minute.Unix()
	sum := c.byMinute[k]
	sum.Minute = m.Minute
	sum.Received += m.Received
	sum.QueueDropped += m.QueueDropped
	sum.KernelDropped += m.KernelDropped
	c.byMinute[k] = sum
	if len(c.byMinute) > maxUDPMinutes {
		delete(c.byMinute, slices.Min(slices.Collect(maps.Keys(c.byMinute))))
	}
}

// kernelDropCounter đổi số cộng dồn uint32 của nhân thành phần tăng giữa hai lần đọc. Số quay vòng về 0 sau 2^32 gói;
// hiệu trong uint32 vẫn đúng miễn là giữa hai lần đọc mất ít hơn 2^32 gói.
type kernelDropCounter struct{ last uint32 }

// delta trả số gói bị bỏ từ lần gọi trước, với cur là số nhân vừa trả. Chỉ dùng từ một goroutine tại một thời điểm.
func (k *kernelDropCounter) delta(cur uint32) int64 {
	d := cur - k.last
	k.last = cur
	return int64(d)
}

// TakeUDPCounts trả số gói UDP theo phút từ lần gọi trước, cũ nhất trước, rồi đếm lại từ đầu. Gọi được trong lúc Run đang
// chạy.
func (g *Gateway) TakeUDPCounts() []UDPMinute { return g.m.udp.take() }

// ReturnUDPCounts cộng trả lại phần đã lấy mà chưa ghi được, để lần lấy sau có chúng.
func (g *Gateway) ReturnUDPCounts(minutes []UDPMinute) { g.m.udp.put(minutes) }
