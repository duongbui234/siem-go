package batch

import (
	"maps"
	"slices"
	"sort"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/kafkax"
)

// Limits là các ngưỡng gom lô (06-5 mục 3.1).
type Limits struct {
	Rows       int           // số bản ghi tối đa mỗi lô
	Bytes      int           // byte tối đa mỗi lô, tính theo value Kafka
	Age        time.Duration // chờ lâu nhất kể từ bản ghi đầu tiên trong bộ đệm
	TotalBytes int           // trần của cả bộ đệm: đạt thì ghi ngay
}

// Batch là các bản ghi của một partition sẽ nằm trong một INSERT.
type Batch struct {
	Partition int32
	Range     Range
	Records   []*kafkax.Record // theo thứ tự offset, mọi offset nằm trong Range
}

// Sub trả phần của lô nằm trong r, một nửa khi chia đôi. Records dùng chung mảng với lô gốc.
func (b Batch) Sub(r Range) Batch {
	from := sort.Search(len(b.Records), func(i int) bool { return b.Records[i].Offset >= r.First })
	to := sort.Search(len(b.Records), func(i int) bool { return b.Records[i].Offset > r.Last })
	return Batch{Partition: b.Partition, Range: r, Records: b.Records[from:to]}
}

// queue là phần chưa cắt của một partition. Không bao giờ rỗng khi còn nằm trong Buffer.
type queue struct {
	recs     []*kafkax.Record
	bytes    int
	since    time.Time // lúc bản ghi đầu tiên vào
	declared *Range    // dải đã khai báo trước khi sập; lô kế tiếp phải đúng dải này
}

// waiting báo partition có khai báo mà chưa đọc tới cuối dải: chưa cắt được gì.
func (q *queue) waiting() bool {
	return q.declared != nil && q.recs[len(q.recs)-1].Offset < q.declared.Last
}

// Buffer gom bản ghi theo partition. Không an toàn khi dùng đồng thời: vòng xử lý là chủ duy nhất.
type Buffer struct {
	limits Limits
	parts  map[int32]*queue
	bytes  int
}

// NewBuffer tạo bộ đệm rỗng.
func NewBuffer(l Limits) *Buffer {
	return &Buffer{limits: l, parts: map[int32]*queue{}}
}

// Add thêm bản ghi vừa đọc, theo thứ tự offset trong mỗi partition. declared được hỏi một lần cho
// mỗi partition bắt đầu có bản ghi, với offset của bản ghi đầu tiên: trả dải mà lô đầu tiên của
// partition đó buộc phải có. Lỗi của declared trả nguyên; người gọi dừng, không dùng tiếp Buffer.
func (b *Buffer) Add(now time.Time, recs []*kafkax.Record, declared func(partition int32, first int64) (Range, bool, error)) error {
	for _, r := range recs {
		q := b.parts[r.Partition]
		if q == nil {
			q = &queue{since: now}
			rng, ok, err := declared(r.Partition, r.Offset)
			if err != nil {
				return err
			}
			if ok {
				q.declared = &rng
			}
			b.parts[r.Partition] = q
		}
		q.recs = append(q.recs, r)
		q.bytes += len(r.Value)
		b.bytes += len(r.Value)
	}
	return nil
}

// Empty báo không còn bản ghi nào.
func (b *Buffer) Empty() bool { return len(b.parts) == 0 }

// Due báo đã tới lúc cắt lô.
func (b *Buffer) Due(now time.Time) bool {
	full := b.bytes >= b.limits.TotalBytes
	for _, q := range b.parts {
		if q.waiting() {
			continue
		}
		// Lô khai báo đọc đủ thì ghi ngay: chờ thêm không làm nó lớn hơn.
		if full || q.declared != nil || len(q.recs) >= b.limits.Rows || q.bytes >= b.limits.Bytes || now.Sub(q.since) >= b.limits.Age {
			return true
		}
	}
	return false
}

// Wait trả thời gian còn được chờ thêm bản ghi trước khi Due theo tuổi; không âm.
func (b *Buffer) Wait(now time.Time) time.Duration {
	wait := b.limits.Age
	for _, q := range b.parts {
		if !q.waiting() {
			wait = min(wait, q.since.Add(b.limits.Age).Sub(now))
		}
	}
	return max(wait, 0)
}

// Cut lấy ra tối đa một lô của mỗi partition, theo thứ tự partition; nil khi không còn gì cắt được.
// Mọi partition được cắt cùng lúc, kể cả partition chưa đủ ngưỡng, để một vòng ghi và một lần
// commit phục vụ tất cả.
func (b *Buffer) Cut() []Batch {
	var out []Batch
	for _, p := range slices.Sorted(maps.Keys(b.parts)) {
		q := b.parts[p]
		if q.waiting() {
			continue
		}
		n := q.take(b.limits)
		head := q.recs[:n:n]
		rng := Range{head[0].Offset, head[n-1].Offset}
		if q.declared != nil {
			rng = *q.declared
			q.declared = nil
		}
		for _, r := range head {
			q.bytes -= len(r.Value)
			b.bytes -= len(r.Value)
		}
		if q.recs = q.recs[n:]; len(q.recs) == 0 {
			delete(b.parts, p)
		}
		out = append(out, Batch{Partition: p, Range: rng, Records: head})
	}
	return out
}

// take trả số bản ghi của lô kế tiếp, ít nhất 1. Lô khai báo lấy đúng dải, không xét ngưỡng.
func (q *queue) take(l Limits) int {
	if q.declared != nil {
		return sort.Search(len(q.recs), func(i int) bool { return q.recs[i].Offset > q.declared.Last })
	}
	size := 0
	for i, r := range q.recs {
		size += len(r.Value)
		if i > 0 && (i >= l.Rows || size > l.Bytes) {
			return i
		}
	}
	return len(q.recs)
}
