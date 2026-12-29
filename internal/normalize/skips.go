package normalize

import "sync"

// Dòng mà parser cố ý không giữ (bước drop và sample của ADR-0032, LLD 11 mục 3.7). Đây là mất log có chủ ý, nên được đếm
// theo nguồn: metric cho người vận hành hệ thống, và số theo ngày ở PostgreSQL cho trang nguồn. Số ở trang nguồn là số để
// hiển thị: tiến trình chết thì mất phần chưa ghi, đọc lại một lô thì đếm hai lần.

// Skip nói vì sao một bản ghi không ra đầu ra nào.
type Skip int

// Các lý do bỏ. SkipNone là zero value: bản ghi có đầu ra.
const (
	SkipNone    Skip = iota
	SkipDropped      // ca khớp có bước drop
	SkipSampled      // bước sample loại dòng
)

// SkipCount là số dòng của một nguồn mà parser không giữ.
type SkipCount struct{ Dropped, Sampled int64 }

// skipCounter cộng dồn SkipCount theo nguồn. Khoá là nguồn đã khai trong bảng nguồn, nên bảng không lớn quá số nguồn.
// Dùng đồng thời được; giá trị zero dùng được.
type skipCounter struct {
	mu sync.Mutex
	n  map[string]SkipCount
}

// merge cộng counts vào.
func (c *skipCounter) merge(counts map[string]SkipCount) {
	if len(counts) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == nil {
		c.n = map[string]SkipCount{}
	}
	for source, add := range counts {
		old := c.n[source]
		c.n[source] = SkipCount{Dropped: old.Dropped + add.Dropped, Sampled: old.Sampled + add.Sampled}
	}
}

// take trả mọi số đã cộng và đếm lại từ đầu. Bảng trả về là của người gọi.
func (c *skipCounter) take() map[string]SkipCount {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.n
	c.n = nil
	return out
}

// count cộng một dòng bị bỏ của source vào counts, tạo bảng ở lần đầu, và trả bảng. Dùng cho bảng riêng của một lô.
func count(counts map[string]SkipCount, source string, why Skip) map[string]SkipCount {
	if counts == nil {
		counts = map[string]SkipCount{}
	}
	c := counts[source]
	if why == SkipSampled {
		c.Sampled++
	} else {
		c.Dropped++
	}
	counts[source] = c
	return counts
}

// TakeSkips trả số dòng bị parser bỏ của từng nguồn kể từ lần gọi trước, rồi đếm lại. Chỉ gồm lô đã bền. Gọi được trong
// lúc Run đang chạy.
func (s *Service) TakeSkips() map[string]SkipCount { return s.skips.take() }

// ReturnSkips cộng lại số đã lấy mà chưa ghi được, để lần lấy sau có chúng.
func (s *Service) ReturnSkips(counts map[string]SkipCount) { s.skips.merge(counts) }
