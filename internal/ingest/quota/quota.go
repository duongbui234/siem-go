// Package quota giữ hạn mức byte mỗi giây của từng nguồn ở một bản ingest (ADR-0068, LLD 15b mục 3.4, T-03): một thùng
// token cho mỗi cặp (nguồn, họ cửa). Không có goroutine nào bơm token: mỗi lần có người hỏi thì cộng phần của khoảng thời
// gian đã trôi, nên 10.000 nguồn im không tốn gì.
//
// Gói không biết nguồn khai ở đâu hay có mấy bản ingest: hai hàm của người gọi trả lời hai câu đó.
package quota

import (
	"context"
	"sync"
	"time"
)

// Door là họ cửa. Hai họ của cùng một nguồn đếm riêng.
type Door uint8

const (
	// HTTP là /ingest, HEC và OTLP: bộ cân bằng tải rải từng yêu cầu, nên mỗi bản cho hạn mức chia số bản đang sống.
	HTTP Door = iota + 1
	// Syslog là TLS, TCP và UDP chung một thùng. Một kết nối ở mãi một bản, nên mỗi bản cho trọn hạn mức: chia ra thì
	// thiết bị đúng luật bị chặn ở một phần ba.
	Syslog
)

const (
	// burstSeconds là cỡ thùng tính bằng giây của phần được chia: nguồn im rồi dồn một đợt thì không bị chặn ngay.
	burstSeconds = 10
	// minBurst là cỡ thùng nhỏ nhất: đúng thân lớn nhất của một lô HTTP, để nguồn có hạn mức thấp vẫn gửi được một lô
	// đầy mà không mang nợ.
	minBurst = 4 << 20
	// maxNap là khúc ngủ dài nhất của Wait. Ngủ từng khúc rồi hỏi lại, nên hạn mức vừa nâng có tác dụng trong một giây
	// thay vì đợi hết món nợ tính theo số cũ. minNap chặn vòng hỏi dồn khi chỉ còn thiếu vài byte.
	maxNap = time.Second
	minNap = 5 * time.Millisecond
	// maxWait chặn số Check trả ra, để phép đổi sang time.Duration không tràn khi người gọi đưa một hạn mức vô lý.
	maxWait = time.Hour
)

// key là khoá của một thùng.
type key struct {
	source string
	door   Door
}

// bucket là một thùng. Giá trị của nó đúng tới lúc last; advance đưa nó tới hiện tại.
type bucket struct {
	tokens float64 // byte còn được nhận; âm là đang nợ
	rate   float64 // byte mỗi giây đã dùng từ last tới nay
	last   time.Time
}

// Table giữ một thùng cho mỗi cặp (nguồn, họ cửa). Dùng đồng thời được: một mutex cho cả bảng, giữ trong chưa tới một
// micro giây. Thùng không bị xoá: khoá là tên nguồn đã xác thực, nên nhiều nhất hai thùng mỗi nguồn.
type Table struct {
	limit func(sourceID string) int64
	live  func() int

	mu sync.Mutex
	// mu bảo vệ các trường dưới.
	buckets map[key]*bucket
}

// New trả bảng rỗng. limit trả hạn mức của một nguồn, byte mỗi giây; live trả số bản ingest đang sống, nil hay số dưới 1
// là 1. Cả hai được gọi ở mỗi lần hỏi, từ nhiều goroutine, nên không được chặn; chúng không được gọi lúc đang giữ khoá.
func New(limit func(sourceID string) int64, live func() int) *Table {
	return &Table{limit: limit, live: live, buckets: map[key]*bucket{}}
}

// Check trả 0 khi được nhận, hay thời gian tới lúc thùng dương lại. Không lấy gì ra khỏi thùng: lúc hỏi, cửa chưa biết lô
// sẽ nở ra bao nhiêu byte. Thùng còn một byte cũng là được nhận cả lô, phần dư thành nợ.
func (t *Table) Check(sourceID string, d Door) time.Duration {
	rate := t.rate(sourceID, d)
	t.mu.Lock()
	defer t.mu.Unlock()
	b := t.advance(sourceID, d, rate)
	if b.tokens > 0 {
		return 0
	}
	// Cộng một nano giây: nợ đúng 0 byte vẫn là chưa dương, và làm tròn xuống thì người hỏi lại đúng hẹn vẫn bị từ chối.
	return min(time.Duration(min(-b.tokens/b.rate, maxWait.Seconds())*float64(time.Second))+1, maxWait)
}

// Take lấy n byte; thùng được phép âm. n âm là trả lại, và không cho ai hơn cỡ thùng: lần hỏi sau đi qua advance, nơi phần
// thừa bị cắt.
func (t *Table) Take(sourceID string, d Door, n int) {
	rate := t.rate(sourceID, d)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.advance(sourceID, d, rate).tokens -= float64(n)
}

// Wait chặn tới khi thùng Syslog của nguồn dương hay ctx huỷ (trả lỗi của ctx). paused là có phải chờ không. Thùng đang
// dương thì trả ngay và không nhìn ctx, như kafkax.Fill.Wait. Không giữ khoá khi ngủ, nên nguồn khác không chậm theo.
func (t *Table) Wait(ctx context.Context, sourceID string) (paused bool, err error) {
	for {
		left := t.Check(sourceID, Syslog)
		if left == 0 {
			return paused, nil
		}
		paused = true
		nap := time.NewTimer(min(max(left, minNap), maxNap))
		select {
		case <-ctx.Done():
			nap.Stop()
			return paused, ctx.Err()
		case <-nap.C:
		}
	}
}

// rate trả tốc độ mà bản ingest này cho nguồn ở họ cửa d, byte mỗi giây, luôn dương.
func (t *Table) rate(sourceID string, d Door) float64 {
	limit := float64(max(t.limit(sourceID), 1))
	if d != HTTP || t.live == nil {
		return limit
	}
	return limit / float64(max(t.live(), 1))
}

// burst trả cỡ thùng của tốc độ rate.
func burst(rate float64) float64 { return max(burstSeconds*rate, minBurst) }

// advance đưa thùng tới hiện tại rồi trả nó; thùng mới thì đầy. Khoảng đã trôi tính theo tốc độ CŨ, nên đổi hạn mức hay
// đổi số bản không viết lại quá khứ; hạn mức giảm thì phần thừa trên cỡ mới bị cắt. Người gọi giữ khoá, và đồng hồ đọc ở
// đây, trong khoá, nên khoảng đã trôi không bao giờ âm.
func (t *Table) advance(sourceID string, d Door, rate float64) *bucket {
	now := time.Now()
	k := key{sourceID, d}
	b, ok := t.buckets[k]
	if !ok {
		b = &bucket{tokens: burst(rate), rate: rate, last: now}
		t.buckets[k] = b
		return b
	}
	b.tokens = min(b.tokens+now.Sub(b.last).Seconds()*b.rate, burst(rate))
	b.rate, b.last = rate, now
	return b
}
