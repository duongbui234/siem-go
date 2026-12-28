package ingest

import "sync"

// Số lô theo nguồn cho trang nguồn (LLD 09 mục 3.10). ingest không nói chuyện với PostgreSQL (F-20), nên nó chỉ đếm
// trong bộ nhớ; app lấy ra theo nhịp rồi ghi. Tiến trình chết thì mất phần chưa lấy: đây là số để hiển thị, không phải số
// đối soát.

// BatchCount là số lô HTTP của một nguồn đã giao cho Kafka kể từ lần lấy trước, và trong đó bao nhiêu lô không có
// Idempotency-Key, tức gửi lại là nhân đôi.
type BatchCount struct{ Batches, Unnamed int64 }

// batchCounter cộng dồn BatchCount theo nguồn. Bảng chỉ có khoá là nguồn của token đã khai, nên không lớn quá số nguồn.
// Dùng đồng thời được; giá trị zero dùng được.
type batchCounter struct {
	mu sync.Mutex
	n  map[string]BatchCount
}

// add cộng b vào số của source.
func (c *batchCounter) add(source string, b BatchCount) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == nil {
		c.n = map[string]BatchCount{}
	}
	old := c.n[source]
	c.n[source] = BatchCount{Batches: old.Batches + b.Batches, Unnamed: old.Unnamed + b.Unnamed}
}

// take trả mọi số đã cộng và đếm lại từ đầu. Bảng trả về là của người gọi.
func (c *batchCounter) take() map[string]BatchCount {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.n
	c.n = nil
	return out
}

// TakeBatches trả số lô của từng nguồn kể từ lần gọi trước, rồi đếm lại. Gọi được trong lúc Run đang chạy.
func (g *Gateway) TakeBatches() map[string]BatchCount { return g.m.batches.take() }

// ReturnBatches cộng lại số đã lấy mà chưa ghi được, để lần lấy sau có chúng.
func (g *Gateway) ReturnBatches(counts map[string]BatchCount) {
	for source, b := range counts {
		g.m.batches.add(source, b)
	}
}
