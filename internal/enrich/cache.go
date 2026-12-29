package enrich

import "sync/atomic"

// cacheBits đặt số ô của một bộ nhớ đệm: 2^13 = 8.192 ô mỗi tệp (LLD 11d mục 7).
const cacheBits = 13

// cacheEntry là một kết quả giải mã cùng vị trí bản ghi của nó. Không sửa sau khi đã đặt vào ô.
type cacheEntry[T any] struct {
	offset int
	value  T
}

// cache nhớ kết quả giải mã theo vị trí bản ghi trong tệp (mmdb.Record.Offset): nhiều mạng trỏ chung một bản ghi, nên
// hàng triệu địa chỉ cùng một thành phố dùng chung một ô. Mỗi ô một con trỏ atomic, ô trùng thì bản mới đè bản cũ:
// không khoá, không cấp phát khi trúng, không cần cơ chế đuổi, và RAM có trần cứng.
//
// Đã loại sync.Map (phình theo số bản ghi đã gặp, phải tự đuổi) và map có Mutex (mọi goroutine tra chung một khoá).
type cache[T any] [1 << cacheBits]atomic.Pointer[cacheEntry[T]]

// slot trộn vị trí bằng phép nhân của Knuth (2^32 chia tỉ lệ vàng) rồi lấy cacheBits bit cao, vì vị trí bản ghi liền
// nhau cách nhau một khoảng đều và lấy bit thấp sẽ dồn vào ít ô.
func slot(offset int) uint32 {
	return (uint32(offset) * 2654435769) >> (32 - cacheBits) //nolint:gosec // G115: chỉ cần 32 bit thấp để trộn
}

// get trả giá trị đã cất cho offset. Gọi đồng thời được.
func (c *cache[T]) get(offset int) (T, bool) {
	if e := c[slot(offset)].Load(); e != nil && e.offset == offset {
		return e.value, true
	}
	var zero T
	return zero, false
}

// put cất giá trị cho offset, đè lên thứ đang ở ô đó. Gọi đồng thời được: hai goroutine cùng cất một offset thì cả hai
// cất cùng một giá trị.
func (c *cache[T]) put(offset int, v T) {
	c[slot(offset)].Store(&cacheEntry[T]{offset: offset, value: v})
}
