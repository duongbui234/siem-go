package kafkax

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kgo"
)

// mb là một megabyte, đơn vị của các ví dụ trong LLD 05 mục 3.6.
const mb = 1_000_000

// errAsleep là lỗi của Kafka giả khi bài cắt đường hỏi số đo.
var errAsleep = errors.New("kafka does not answer")

// lot là một lô bản ghi đã ghi vào Kafka giả: count bản ghi từ offset first, nặng bytes byte trên đĩa.
type lot struct{ first, count, bytes int64 }

// segment là một đoạn của Kafka giả, xoá cả đoạn một lần.
type segment struct {
	lots  []lot
	bytes int64
}

// fakePartition là một partition giả, giống Kafka ở đúng điều phép đo phải chống lại: đoạn cũ nhất bị xoá
// ngay khi phần còn lại vẫn đủ retention byte, không nhìn ai đã đọc hay chưa. Kafka thật chỉ dọn mỗi 5
// phút, nên bản giả này khắc nghiệt hơn.
type fakePartition struct {
	retention, roll  int64 // retention.bytes, segment.bytes
	segments         []segment
	start, end, size int64
	read             int64 // offset nhóm đọc đã chốt, luôn ở đầu một lô
	leader           int32
}

// write ghi thêm một lô rồi dọn đoạn cũ như Kafka.
func (p *fakePartition) write(count, bytes int64) {
	if n := len(p.segments); n == 0 || p.segments[n-1].bytes >= p.roll {
		p.segments = append(p.segments, segment{})
	}
	last := &p.segments[len(p.segments)-1]
	last.lots = append(last.lots, lot{first: p.end, count: count, bytes: bytes})
	last.bytes += bytes
	p.end += count
	p.size += bytes
	for len(p.segments) > 1 && p.size-p.segments[0].bytes >= p.retention {
		p.size -= p.segments[0].bytes
		p.segments = p.segments[1:]
		p.start = p.segments[0].lots[0].first
	}
}

// unread là sự thật mà phép đo phải đoán: số byte từ read trở đi.
func (p *fakePartition) unread() int64 {
	var n int64
	for _, s := range p.segments {
		for _, l := range s.lots {
			if l.first >= p.read {
				n += l.bytes
			}
		}
	}
	return n
}

// readTo chốt offset đọc sau n lô kế tiếp.
func (p *fakePartition) readTo(lots int) {
	for _, s := range p.segments {
		for _, l := range s.lots {
			if l.first >= p.read && lots > 0 {
				p.read = l.first + l.count
				lots--
			}
		}
	}
}

// lost báo Kafka đã xoá phần chưa đọc: đúng điều INV-01 cấm.
func (p *fakePartition) lost() bool { return p.start > p.read }

// rig là một Fill cùng topic giả của nó. Không có goroutine: bài gọi measure bằng tay, nên thứ tự giữa
// ghi, đọc và đo do bài quyết.
type rig struct {
	t      *testing.T
	f      *Fill
	parts  []*fakePartition
	usable int64
	asleep bool // Kafka không trả lời câu hỏi đo, nhưng vẫn nhận bản ghi
	// during chạy sau khi Kafka đã chụp số để trả lời mà câu trả lời chưa về tới Fill; nil là không có gì
	// xảy ra trong lúc đó.
	during func()
	logs   bytes.Buffer
	dir    string // chỗ Fill giữ trí nhớ; rỗng là không có
}

// newRig dựng topic n partition, mỗi partition giữ retention byte, đoạn bằng một phần tám như sản phẩm.
func newRig(t *testing.T, n int, retention int64, change ...func(*FillConfig)) *rig {
	t.Helper()
	r := &rig{t: t, usable: 100 * gigabyte}
	for range n {
		r.parts = append(r.parts, &fakePartition{retention: retention, roll: retention / 8, leader: 1})
	}
	r.restart(change...)
	return r
}

// restart thay Fill bằng một cái mới, như khi tiến trình chết rồi bật lại: Kafka còn nguyên, còn các mẫu thì chỉ còn những gì đã nằm trong dir.
func (r *rig) restart(change ...func(*FillConfig)) {
	r.t.Helper()
	cfg := FillConfig{Kafka: Config{Brokers: []string{"127.0.0.1:1"}}, Topic: "events.norm", Readers: []string{"event-sink"}, Dir: r.dir}
	for _, c := range change {
		c(&cfg)
	}
	f, err := NewFill(cfg, slog.New(slog.NewTextHandler(&r.logs, nil)), prometheus.NewRegistry())
	if err != nil {
		r.t.Fatalf("NewFill: %v", err)
	}
	r.f = f
	f.load(r.t.Context())
}

// look là câu trả lời của Kafka giả cho một lần đo.
func (r *rig) look(context.Context) (view, error) {
	if r.asleep {
		return view{}, errAsleep
	}
	v := view{
		bounds: Bounds{TopicID: [16]byte{1}, Start: map[int32]int64{}, End: map[int32]int64{}},
		sizes:  Sizes{Bytes: map[int32]int64{}, Leader: map[int32]int32{}, Usable: r.usable},
		read:   map[int32]int64{}, limit: r.parts[0].retention,
	}
	for i, p := range r.parts {
		id := int32(i) //nolint:gosec // G115: vài partition
		v.bounds.Start[id], v.bounds.End[id] = p.start, p.end
		v.sizes.Bytes[id], v.sizes.Leader[id], v.read[id] = p.size, p.leader, p.read
	}
	if r.during != nil {
		r.during()
	}
	return v, nil
}

// measure cho 10 giây trôi qua rồi đo một lần. Chỉ gọi trong synctest, nơi 10 giây không tốn giây nào.
func (r *rig) measure() {
	time.Sleep(fillInterval)
	r.f.measure(r.t.Context(), r.look)
}

// measureLagging đo đúng lúc leader đã ghi một lô mà các bản sao chưa chép xong: cỡ gồm lô đó, offset
// cuối thì không, và producer chưa được xác nhận. Gọi hàm trả về để các bản sao theo kịp và Hook báo lô;
// trước lúc đó nhóm đọc không được đọc lô này.
func (r *rig) measureLagging(id int, count, each int64) (acked func()) {
	r.parts[id].write(count, count*each)
	time.Sleep(fillInterval)
	r.f.measure(r.t.Context(), func(ctx context.Context) (view, error) {
		v, err := r.look(ctx)
		if err == nil {
			v.bounds.End[int32(id)] -= count //nolint:gosec // G115: vài partition
		}
		return v, err
	})
	return func() { r.report(id, count, each) }
}

// put là người ghi của sản phẩm: hỏi Open trước, rồi ghi một lô vào partition id, và producer báo cho
// Hook. Trả false khi bị từ chối, và khi đó không ghi gì.
func (r *rig) put(id int, count, each int64) bool {
	if ok, _ := r.f.Open(); !ok {
		return false
	}
	r.force(id, count, each)
	return true
}

// force ghi mà không hỏi, để dựng cảnh và để làm đối chứng.
func (r *rig) force(id int, count, each int64) {
	r.parts[id].write(count, count*each)
	r.report(id, count, each)
}

// report báo cho Hook một lô đã đủ bản sao, như producer làm.
func (r *rig) report(id int, count, each int64) {
	fillHook{r.f}.OnProduceBatchWritten(kgo.BrokerMetadata{}, "events.norm", int32(id), //nolint:gosec // G115: vài partition
		kgo.ProduceBatchMetrics{NumRecords: int(count), CompressedBytes: int(count*each - batchHeader)})
}

// ratio là mức đầy mà Fill đang tin.
func (r *rig) ratio() float64 {
	r.f.mu.Lock()
	defer r.f.mu.Unlock()
	return r.f.judge().ratio
}

// truth là mức đầy thật của partition đầy nhất.
func (r *rig) truth() float64 {
	var worst float64
	for _, p := range r.parts {
		worst = max(worst, float64(p.unread())/float64(p.retention))
	}
	return worst
}

// safe kiểm không partition nào mất phần chưa đọc.
func (r *rig) safe() {
	r.t.Helper()
	for i, p := range r.parts {
		if p.lost() {
			r.t.Fatalf("partition %d: Kafka đã xoá tới offset %d, nhóm mới đọc tới %d; Fill tưởng đầy %.0f%%, thật %.0f%%",
				i, p.start, p.read, r.ratio()*100, r.truth()*100)
		}
	}
}

// lines trả các dòng log có chứa sub.
func (r *rig) lines(sub string) []string {
	var out []string
	for l := range strings.Lines(r.logs.String()) {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return out
}

// Ví dụ ở LLD 05 mục 3.6, từng bước một: 54 MB bản ghi nhỏ đã đọc, rồi log mới. Mẫu chứa offset đã chốt
// tính cả, nên kết quả là 60 MB chứ không phải 59.
func TestBacklog_LLDExample(t *testing.T) {
	t.Parallel()
	var b backlog
	b.observe(reading{end: 190_000, size: 40 * mb})
	b.observe(reading{end: 210_000, size: 42 * mb}) // chứa offset 200.000
	b.observe(reading{end: 300_000, size: 70 * mb})
	b.observe(reading{end: 500_000, size: 100 * mb})
	if got := b.unread(200_000); got != (unreadPart{bytes: 60 * mb}) {
		t.Errorf("unread(200.000) = %+v, muốn 60.000.000, đã đủ mẫu", got)
	}
	// Nhóm đọc tiến thêm: mẫu đã đọc hết thì bỏ, phần còn lại vẫn đúng.
	if got := b.unread(300_000); got != (unreadPart{bytes: 30 * mb}) || len(b.samples) != 1 {
		t.Errorf("unread(300.000) = %+v, còn %d mẫu; muốn 30.000.000, một mẫu", got, len(b.samples))
	}
	// Người vận hành đặt lại offset của nhóm về trước mẫu còn giữ: phần đó chỉ còn chia đều được.
	back := b.unread(150_000)
	if want := (unreadPart{bytes: 65 * mb, records: 150_000, share: 35 * mb, head: 70 * mb}); back != want {
		t.Errorf("unread(150.000) sau khi lùi = %+v, muốn %+v: 30 MB + nửa của 70 MB", back, want)
	}
	// Biết bản ghi gần đây nặng bao nhiêu thì chỉ sửa lên, và không quá cỡ phần đầu.
	for rate, want := range map[float64]int64{100: 65 * mb, 400: 90 * mb, 5000: 100 * mb} {
		if got := back.atLeast(rate); got != want {
			t.Errorf("atLeast(%v byte mỗi bản ghi) = %d, muốn %d", rate, got, want)
		}
	}
}

// Kafka xoá một đoạn giữa hai lần đo thì hiệu hai cỡ thiếu đúng phần bị xoá. Mỗi ca là một lần đo như
// vậy, sau một lần đo bình thường 1.000 bản ghi × 1.000 byte; bytes là phần thêm mà backlog phải ghi nhận.
func TestFill_SegmentDeletedBetweenSamples(t *testing.T) {
	t.Parallel()
	const kb = 1000
	tests := []struct {
		name  string
		next  []reading
		bytes []int64 // phần thêm của từng lần đo trong next, thật ra là 2.000 KB mỗi lần
	}{
		{
			name:  "không xoá gì",
			next:  []reading{{start: 0, end: 4000, size: 4000 * kb}},
			bytes: []int64{2000 * kb},
		},
		{
			name:  "xoá 1.500 KB cùng lúc ghi 2.000 KB: hiệu chỉ còn 500 KB",
			next:  []reading{{start: 1500, end: 4000, size: 2500 * kb}},
			bytes: []int64{2000 * kb},
		},
		{
			name: "offset đầu nhảy ở lần này, cỡ tụt ở lần sau",
			next: []reading{
				{start: 1500, end: 4000, size: 4000 * kb},
				{start: 1500, end: 6000, size: 4500 * kb},
			},
			bytes: []int64{2000 * kb, 2000 * kb},
		},
		{
			name:  "leader đổi, bản mới còn thừa một đoạn chưa dọn",
			next:  []reading{{start: 0, end: 4000, size: 3000 * kb, leader: 2}},
			bytes: []int64{2000 * kb},
		},
		{
			name:  "bản ghi mới to gấp mười và tiến trình này ghi chúng: lấy số tự đếm",
			next:  []reading{{start: 1500, end: 4000, size: 20_500 * kb, written: 20_000 * kb}},
			bytes: []int64{20_000 * kb},
		},
		{
			name:  "đoán không bao giờ vượt cả cỡ đang giữ",
			next:  []reading{{start: 3500, end: 4000, size: 500 * kb}},
			bytes: []int64{500 * kb},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var b backlog
			b.observe(reading{end: 1000, size: 1000 * kb})
			b.observe(reading{end: 2000, size: 2000 * kb})
			var got []int64
			for _, r := range tt.next {
				b.observe(r)
				got = append(got, b.samples[len(b.samples)-1].bytes)
			}
			if diff := cmp.Diff(tt.bytes, got); diff != "" {
				t.Errorf("phần thêm (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// Offset cuối lùi (bầu leader không sạch, hay topic bị cắt): mọi điều đã nhớ hết đúng, nên bắt đầu lại từ
// phép chia đều, thay vì giữ những mẫu nằm quá cuối topic.
func TestBacklog_EndGoesBack(t *testing.T) {
	t.Parallel()
	var b backlog
	b.observe(reading{end: 1000, size: 10 * mb})
	b.observe(reading{end: 2000, size: 20 * mb})
	b.observe(reading{end: 500, size: 5 * mb})
	if got, want := b.unread(100), (unreadPart{bytes: 4 * mb, records: 400, share: 4 * mb, head: 5 * mb}); got != want {
		t.Errorf("unread(100) sau khi offset cuối lùi về 500 = %+v, muốn %+v", got, want)
	}
}

// Nhóm chậm nhất quyết định, và một nhóm chưa chốt gì thì partition đó coi như chưa ai đọc.
func TestFill_SlowestReader(t *testing.T) {
	t.Parallel()
	got := slowest(map[int32]int64{0: 10, 1: 20, 2: 30}, map[int32]int64{0: 15, 1: 5, 3: 7})
	if diff := cmp.Diff(map[int32]int64{0: 10, 1: 5}, got); diff != "" {
		t.Errorf("slowest (-muốn +nhận):\n%s", diff)
	}
}

// Quá trần thì gộp mẫu: bộ nhớ có trần, tổng số byte không đổi, và phần chưa đọc chỉ được làm tròn lên.
func TestBacklog_SamplesCapped_INV10(t *testing.T) {
	t.Parallel()
	var b backlog
	b.observe(reading{})
	const steps = 3*maxSamples + 7
	for i := int64(1); i <= steps; i++ {
		b.observe(reading{end: i * 10, size: i * 100})
		if len(b.samples) > maxSamples {
			t.Fatalf("sau %d lần đo có %d mẫu, trần là %d", i, len(b.samples), maxSamples)
		}
	}
	if got := b.unread(0); got != (unreadPart{bytes: steps * 100}) {
		t.Errorf("unread(0) = %+v, muốn %d byte: gộp mẫu không được làm mất byte", got, steps*100)
	}
	for _, read := range []int64{5, 4321, steps*10 - 15} {
		c := b // unread bỏ mẫu đã đọc, nên hỏi trên bản chép
		if got := c.unread(read).bytes; got < (steps*10-read)*10 || got > (steps*10-read)*10+32*100 {
			t.Errorf("unread(%d) = %d, muốn từ %d và dư không quá 32 mẫu", read, got, (steps*10-read)*10)
		}
	}
}

// Kế hoạch mục 2.2: bản ghi mới to gấp mười bản ghi cũ. Tính theo số bản ghi thì hàng đợi trông vơi hơn
// thật nhiều lần, và Kafka xoá phần chưa đọc trong lúc người ghi vẫn tưởng còn chỗ. Phải đúng cả khi có
// mẫu từ đầu lẫn khi tiến trình vừa khởi động lại giữa lúc đang ứ.
func TestFill_NewRecordsTenTimesBigger_INV01(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		restart float64 // khởi động lại khi mức đầy thật tới đây; 0 là không
		flood   bool    // từ đó ghi dồn, không lần đo nào nữa
	}{
		{name: "có mẫu"},
		{name: "có mẫu, rồi lũ", flood: true},
		{name: "mất mẫu khi mới đầy 20%", restart: 0.2},
		{name: "mất mẫu khi đầy 40%", restart: 0.4},
		{name: "mất mẫu khi đầy 60%", restart: 0.6},
		{name: "mất mẫu khi đầy 60%, rồi lũ", restart: 0.6, flood: true},
		{name: "mất mẫu khi đầy 80%, rồi lũ", restart: 0.8, flood: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				r := newRig(t, 1, 108*mb)
				p := r.parts[0]
				r.measure()
				// Bản ghi 500 byte, đọc kịp, tới khi Kafka đã quay vòng: topic luôn đầy cỡ, hàng đợi trống.
				for p.start == 0 {
					r.put(0, 1000, 500)
					p.readTo(1)
					r.measure()
				}
				if got := r.ratio(); got > 0.01 {
					t.Fatalf("đọc kịp mà mức đầy = %.1f%%", got*100)
				}
				// Kho chết: không ai đọc nữa. Bản ghi mới to gấp mười.
				restarted := tt.restart == 0
				for r.put(0, 200, 5000) {
					r.safe()
					if restarted && tt.flood {
						continue
					}
					r.measure()
					if !restarted && r.truth() >= tt.restart {
						restarted = true
						r.restart()
						r.measure()
					}
				}
				r.safe()
				if got := r.truth(); got < 0.55 {
					t.Errorf("dừng khi hàng đợi thật ra mới đầy %.0f%%: quá sớm", got*100)
				}
				// Đối chứng: không dừng thì Kafka giả có xoá phần chưa đọc thật.
				for range 60 {
					r.force(0, 200, 5000)
				}
				if !p.lost() {
					t.Error("ghi tiếp 60 MB sau khi bị từ chối mà không mất gì: bài không thử được điều nó nói")
				}
			})
		})
	}
}

// Bản cài khai 1 EPS chỉ có 16 MB mỗi partition. Một đợt lũ dồn hết vào khoảng giữa hai lần đo phải bị
// chặn bằng phần tự đếm: chờ lần đo kế thì đã muộn.
func TestFill_FloodOnSmallInstall_INV01(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const parts, retention = 12, 16 * mb
		r := newRig(t, parts, retention)
		r.measure()
		for i := range parts {
			for range 5 { // 5 MB chưa đọc ở mỗi partition, đã đo
				r.put(i, 2000, 500)
			}
		}
		r.measure()
		if got := r.ratio(); got < 0.31 || got > 0.32 {
			t.Fatalf("trước lũ: mức đầy = %.3f, muốn 5/16", got)
		}
		// Lũ: không giây nào trôi qua, nên không có lần đo nào.
		sent := 0
		for i := 0; r.put(i%parts, 2000, 500); i++ {
			sent++
			r.safe()
		}
		if sent == 0 || r.truth() < 0.85 {
			t.Errorf("dừng sau %d MB lũ, lúc hàng đợi thật ra đầy %.0f%%; muốn gần 90%%", sent, r.truth()*100)
		}
		_, why := r.f.Open()
		if want := "kafka queue events.norm is 93% full"; why != want {
			t.Errorf("lý do = %q, muốn %q", why, want)
		}
	})
}

// Lô ghi vào đúng lúc đang đo không được rơi vào khe giữa số đo và phần tự đếm: Kafka đã chụp cỡ mà chưa
// thấy nó, nên bộ đếm phải được chụp từ trước khi hỏi. Lô của topic khác (topic lỗi, cùng producer) thì
// không tính.
func TestFill_WritesDuringMeasurement_INV01(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, 1, 100*mb)
		r.measure()
		r.put(0, 1000, 20_000)
		r.during = func() { r.put(0, 1000, 30_000) }
		r.measure()
		if got := r.ratio(); got != 0.5 {
			t.Errorf("mức đầy = %.2f, muốn 0,50: 20 MB đã đo, 30 MB ghi trong lúc đo", got)
		}
		fillHook{r.f}.OnProduceBatchWritten(kgo.BrokerMetadata{}, "ingest.raw.dlq", 0, kgo.ProduceBatchMetrics{CompressedBytes: 30 * mb})
		if got := r.ratio(); got != 0.5 {
			t.Errorf("mức đầy = %.2f sau khi ghi 30 MB vào topic khác, muốn vẫn 0,50", got)
		}
	})
}

// Cỡ mà leader báo gồm cả lô chưa đủ bản sao, còn offset cuối thì chưa. Nhóm đọc tới đúng offset cuối đó
// thì mẫu ấy bị bỏ, kéo theo cỡ của lô; lần đo sau thấy offset tăng mà cỡ không tăng. Byte tự ghi giữ lô
// đó lại trong phép tính.
func TestFill_UnreplicatedBatch_INV01(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, 1, 100*mb)
		r.measure()
		r.put(0, 1000, 10_000)
		acked := r.measureLagging(0, 1000, 20_000)
		r.parts[0].readTo(1) // 10 MB đầu; lô 20 MB thì nhóm chưa thấy
		acked()
		r.measure()
		if got, truth := r.ratio(), r.truth(); truth != 0.2 || got < truth {
			t.Errorf("mức đầy = %.2f, thật %.2f; muốn thật là 0,20 và con số không thấp hơn", got, truth)
		}
	})
}

// ADR-0042: đường hỏi số đo hỏng hẳn mà ghi vẫn được. Con số chỉ tăng theo phần tự ghi, nên người ghi
// dừng trước khi Kafka đụng tới phần chưa đọc, dù nhóm đọc có chạy hay không. Hỏi lại được thì bỏ ước
// tính: nhóm đã đọc hết thì mở lại ngay.
func TestFill_BlindEstimateStops_INV01(t *testing.T) {
	t.Parallel()
	for _, reading := range []bool{false, true} {
		t.Run(fmt.Sprint("nhóm vẫn đọc: ", reading), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				r := newRig(t, 1, 108*mb)
				p := r.parts[0]
				r.measure()
				for range 11 { // 10% lúc đo lần cuối
					r.put(0, 1000, 1000)
				}
				r.measure()
				r.asleep = true
				blind := 0
				for ; r.put(0, 100, 1000); blind++ {
					if reading {
						p.readTo(1000)
					}
					r.safe()
					r.measure()
				}
				r.safe()
				if got := r.ratio(); got < stopRatio || got > stopRatio+0.01 {
					t.Errorf("dừng ở %.1f%%, muốn 90%%", got*100)
				}
				if want := 860; blind < want || blind > want+10 { // (0,9 × 108 − 11) MB ÷ 100 KB
					t.Errorf("dừng sau %d lô mù, muốn khoảng %d", blind, want)
				}
				if n := len(r.lines("has not been measured for too long")); n != 1 {
					t.Errorf("mất số đo hơn hai giờ mà có %d dòng ERROR về nó, muốn 1", n)
				}
				p.readTo(10_000)
				r.asleep = false
				r.measure()
				if ok, why := r.f.Open(); !ok {
					t.Errorf("đo lại được và đã đọc hết mà vẫn đóng: %s", why)
				}
			})
		})
	}
}

// Mất số đo 10 phút ở đúng tải thiết kế: 0,2% của 72 giờ. Không được ngừng nhận vì một chuyện như vậy, và
// sau 5 phút thì phải có một dòng ERROR.
func TestFill_BlindShortOutage(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, 1, 108*mb)
		r.measure()
		perTick := int64(108 * mb / (72 * 360)) // số byte mỗi 10 giây ở tải thiết kế
		r.asleep = true
		for tick := range 60 {
			if !r.put(0, 1, perTick) {
				t.Fatalf("bị từ chối sau %d nhịp mù", tick)
			}
			r.measure()
			if want := tick >= 30; (len(r.lines("level=ERROR")) == 1) != want {
				t.Fatalf("nhịp mù thứ %d: có %d dòng ERROR; muốn đúng một, từ phút thứ năm", tick+1, len(r.lines("level=ERROR")))
			}
		}
		if n := len(r.lines("could not be measured")); n != 1 {
			t.Errorf("60 lần đo hỏng liền nhau ra %d dòng WARN, muốn 1", n)
		}
		r.asleep = false
		r.measure()
		if n := len(r.lines("measured again")); n != 1 {
			t.Errorf("đo lại được mà có %d dòng báo, muốn 1", n)
		}
	})
}

// Chưa có mẫu tới offset đã chốt thì phép chia đều có thể sai nhiều, nên ngưỡng là 70%, và mở lại dưới
// 60%. Nhóm đọc qua lần đo đầu tiên thì ngưỡng về 90%.
func TestFill_RoughStopsAt70(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, 1, 100*mb)
		p := r.parts[0]
		if ok, why := r.f.Open(); ok || why != "kafka queue events.norm has not been measured yet" {
			t.Fatalf("Open trước lần đo đầu tiên = %v, %q; muốn đóng", ok, why)
		}
		for range 65 {
			r.force(0, 1000, 1000)
		}
		p.readTo(1) // 64 MB chưa đọc, có từ trước khi Fill chạy
		r.restart()
		r.measure()
		n := 0
		for r.put(0, 1000, 1000) {
			n++
		}
		if n != 6 { // 64 + 6 = 70
			t.Errorf("nhận thêm %d MB từ mức 64%% chia đều, muốn 6", n)
		}
		steps := []struct {
			read int // số lô đọc thêm trước khi đo
			open bool
		}{
			{0, false},
			{10, false}, // còn 60%: đúng ngưỡng, chưa mở
			{1, true},   // 59%
		}
		for _, s := range steps {
			p.readTo(s.read)
			r.measure()
			if ok, _ := r.f.Open(); ok != s.open {
				t.Errorf("đầy %.0f%% chia đều: Open = %v, muốn %v", r.ratio()*100, ok, s.open)
			}
		}
		p.readTo(53) // hết phần có từ trước, còn đúng 6 MB ghi sau lần đo đầu tiên
		r.measure()
		for r.put(0, 1000, 1000) {
			r.measure()
		}
		if got := r.ratio(); got < 0.90 || got > 0.91 {
			t.Errorf("đủ mẫu rồi mà dừng ở %.0f%%, muốn 90%%", got*100)
		}
	})
}

// Đủ mẫu thì đóng ở 90% và chỉ mở lại khi xuống dưới 80%, để cửa không đóng mở liên tục quanh một mức.
func TestFill_ReopensBelow80(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, 1, 100*mb)
		p := r.parts[0]
		r.measure()
		for r.put(0, 1000, 1000) { // mỗi lô 1 MB, một mẫu
			r.measure()
		}
		var got []string
		for range 12 {
			p.readTo(1)
			r.measure()
			ok, _ := r.f.Open()
			got = append(got, fmt.Sprintf("%.0f:%v", r.ratio()*100, ok)) //nolint:forbidigo // nhãn trong bài thử, không phải SQL
		}
		want := []string{"89:false", "88:false", "87:false", "86:false", "85:false", "84:false", "83:false", "82:false", "81:false", "80:false", "79:true", "78:true"}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("mức đầy và Open (-muốn +nhận):\n%s", diff)
		}
	})
}

// Ổ đĩa gần hết thì ingest đóng ở dưới 5 GB và mở lại từ 6 GB; normalizer không đóng, vì nó dừng thì phần
// đã nhận không vào kho để Kafka dọn được. Dưới 15 GB thì một dòng ERROR.
func TestFill_LowDisk_INV10(t *testing.T) {
	t.Parallel()
	for _, disk := range []bool{true, false} {
		t.Run(fmt.Sprint("canh đĩa: ", disk), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				r := newRig(t, 1, 100*mb, func(c *FillConfig) { c.Disk = disk })
				steps := []struct {
					gb     float64
					open   bool // khi canh đĩa
					errors int  // tổng số dòng ERROR tới lúc đó
				}{
					{20, true, 0},
					{14.9, true, 1},
					{15.5, true, 1}, // chưa lên hẳn: chưa quên
					{14, true, 1},
					{5, true, 1},
					{4.96, false, 1},
					{5.9, false, 1},
					{6, true, 1},
					{16, true, 1},
					{14, true, 2},
					{-1, true, 2}, // broker không nói: không đoán
				}
				for _, s := range steps {
					r.usable = int64(s.gb * gigabyte)
					if s.gb < 0 {
						r.usable = -1
					}
					r.measure()
					ok, why := r.f.Open()
					if want := s.open || !disk; ok != want {
						t.Errorf("còn %.2f GB: Open = %v (%s), muốn %v", s.gb, ok, why, want)
					}
					if s.gb == 4.96 && disk && why != "kafka disk has only 4.9 GB left" {
						t.Errorf("lý do = %q", why)
					}
					if n := len(r.lines("level=ERROR")); n != s.errors {
						t.Errorf("còn %.2f GB: đã có %d dòng ERROR, muốn %d", s.gb, n, s.errors)
					}
				}
			})
		})
	}
}

// Mỗi mức 50, 80, 90% một dòng log, dù mức đầy đứng ở đó bao nhiêu nhịp; xuống hẳn rồi lên lại thì log
// lại. Câu lý do có giờ khi đang tăng.
func TestFill_LogsEachLevelOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, 1, 100*mb)
		p := r.parts[0]
		r.measure()
		climb := func(to float64) {
			for r.ratio() < to-0.001 {
				r.force(0, 100, 1000) // 0,1 điểm mỗi 10 giây: 36 điểm mỗi giờ
				r.measure()
			}
		}
		climb(0.52)
		p.readTo(50) // 47%: chưa xuống đủ 10 điểm, nên lên lại 50% không log lần nữa
		r.measure()
		climb(0.95)
		p.readTo(10_000)
		r.measure()
		climb(0.51)
		var got []string
		for l := range strings.Lines(r.logs.String()) {
			_, l, _ = strings.Cut(l, "level=")
			got = append(got, strings.TrimSpace(l))
		}
		want := []string{
			`WARN msg="kafka queue is filling up" topic=events.norm reason="kafka queue events.norm is 50% full, reaches 90% in 1h7m"`,
			`ERROR msg="kafka queue is filling up" topic=events.norm reason="kafka queue events.norm is 80% full, reaches 90% in 19m"`,
			`ERROR msg="kafka queue is filling up" topic=events.norm reason="kafka queue events.norm is 90% full"`,
			`WARN msg="kafka queue is filling up" topic=events.norm reason="kafka queue events.norm is 50% full, reaches 90% in 1h7m"`,
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("log (-muốn +nhận):\n%s", diff)
		}
	})
}

// Câu dự báo: đang giảm hay đứng yên thì không in số giờ nào, vì người đọc sẽ tưởng sắp đầy.
func TestFill_ForecastText(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	// ago dựng phần quá khứ: cứ hai số là (số phút trước, mức đầy).
	ago := func(v ...float64) []point {
		var h []point
		for i := 0; i < len(v); i += 2 {
			h = append(h, point{at: now.Add(-time.Duration(v[i] * float64(time.Minute))), ratio: v[i+1]})
		}
		return h
	}
	exact := func(ratio float64) standing { return standing{ratio: ratio, room: 0.9 - ratio, stop: 0.9} }
	tests := []struct {
		name    string
		history []point
		now     standing
		want    string
	}{
		{"kế hoạch mục 2.2: tăng 15 điểm mỗi giờ", ago(60, 0.41, 5, 0.55), exact(0.56), "kafka queue q is 56% full, reaches 90% in 2h16m"},
		{"đang giảm", ago(60, 0.70, 5, 0.57), exact(0.56), "kafka queue q is 56% full"},
		{"đứng yên", ago(60, 0.56, 5, 0.56), exact(0.56), "kafka queue q is 56% full"},
		{"tăng cả giờ nhưng vừa quay đầu giảm", ago(60, 0.20, 5, 0.60), exact(0.56), "kafka queue q is 56% full"},
		{"chưa đủ 5 phút quá khứ", ago(4, 0.10), exact(0.56), "kafka queue q is 56% full"},
		{"chưa có quá khứ", nil, exact(0.56), "kafka queue q is 56% full"},
		{"còn chia đều thì ngưỡng là 70%", ago(60, 0.41, 5, 0.55), standing{ratio: 0.56, room: 0.14, stop: 0.7}, "kafka queue q is 56% full, reaches 70% in 56m"},
		{"nhích từng chút: hơn 30 ngày", ago(60, 0.5599, 5, 0.55999), exact(0.56), "kafka queue q is 56% full"},
		{"còn chưa tới một phút", ago(60, 0.10, 5, 0.80), exact(0.8999), "kafka queue q is 89% full, reaches 90% in 1m"},
		{"đã chạm ngưỡng", ago(60, 0.41, 5, 0.85), exact(0.91), "kafka queue q is 91% full"},
	}
	f := &Fill{cfg: FillConfig{Topic: "q"}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := f.describe(tt.now, forecast(tt.history, now, tt.now)); got != tt.want {
				t.Errorf("nhận %q, muốn %q", got, tt.want)
			}
		})
	}
}

// Lịch sử ngẫu nhiên, một người ghi, đo từ lúc topic còn trống: bản ghi 100 byte tới 20 KB, có đợt dồn,
// nhóm đọc lúc nhanh lúc đứng, Kafka lúc trả lời lúc không, leader đổi, bản sao chậm. Ở mọi bước, con số của Fill không
// bao giờ thấp hơn sự thật, và Kafka không bao giờ xoá phần chưa đọc.
func TestFill_RandomHistory_INV01(t *testing.T) {
	t.Parallel()
	for seed := range uint64(30) {
		t.Run(fmt.Sprint("hạt giống ", seed), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				rnd := rand.New(rand.NewPCG(seed, 9)) //nolint:gosec // G404: dữ liệu thử, cần lặp lại được
				r := newRig(t, 3, 16*mb)
				r.measure()
				r.during = func() {
					if rnd.IntN(2) == 0 {
						r.put(rnd.IntN(len(r.parts)), 1+rnd.Int64N(20), 100+rnd.Int64N(20_000))
					}
				}
				refused, blind, deleted := 0, 0, false
				for step := range 2400 {
					id := rnd.IntN(len(r.parts))
					for range 1 + rnd.IntN(6) {
						if !r.put(id, 1+rnd.Int64N(20), 100+rnd.Int64N(20_000)) {
							refused++
						}
					}
					if (step/300)%2 == 0 { // 300 bước đọc, 300 bước đứng
						r.parts[id].readTo(rnd.IntN(12))
					}
					switch rnd.IntN(40) {
					case 0:
						r.asleep = !r.asleep
					case 1:
						r.parts[id].leader++
					}
					if r.asleep {
						blind++
					}
					switch rnd.IntN(9) {
					case 0, 1:
						r.measure()
					case 2: // có lô chưa đủ bản sao đúng lúc đo
						if ok, _ := r.f.Open(); ok {
							r.measureLagging(id, 1+rnd.Int64N(20), 100+rnd.Int64N(20_000))()
						}
					}
					r.safe()
					if got, truth := r.ratio(), r.truth(); got < truth-1e-9 {
						t.Fatalf("bước %d: Fill nói %.4f, thật %.4f", step, got, truth)
					}
					deleted = deleted || r.parts[id].start > 0
				}
				if refused == 0 || blind == 0 || !deleted {
					t.Errorf("lịch sử quá hiền: bị từ chối %d lần, mù %d bước, Kafka có xoá: %v", refused, blind, deleted)
				}
			})
		})
	}
}

// Kafka chỉ trả lời được cho một phần: partition đo được lấy số mới, partition kia giữ số cũ, và tuổi của
// phép đo là của số cũ nhất. Lần đo đầu tiên thì phải đủ mới mở cửa.
func TestFill_PartialAnswer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, 2, 100*mb)
		missing := errors.New("broker 2 is gone")
		partial := func(ctx context.Context) (view, error) {
			v, _ := r.look(ctx)
			delete(v.sizes.Bytes, 1)
			return v, missing
		}
		r.f.measure(t.Context(), partial)
		if ok, _ := r.f.Open(); ok {
			t.Error("mở cửa khi mới đo được một trong hai partition")
		}
		r.measure()
		r.put(0, 1000, 50_000)
		r.put(1, 1000, 20_000)
		r.parts[0].readTo(1)
		time.Sleep(fillInterval)
		r.f.measure(t.Context(), partial)
		if got := r.ratio(); math.Abs(got-0.20) > 1e-9 {
			t.Errorf("mức đầy = %.2f, muốn 0,20: partition 0 đã đọc hết, partition 1 còn phần tự đếm", got)
		}
		r.f.mu.Lock()
		age := time.Since(r.f.measuredAt())
		r.f.mu.Unlock()
		if age != fillInterval {
			t.Errorf("tuổi của phép đo = %s, muốn 10s", age)
		}
		// Chỗ trống của ổ: câu trả lời thiếu chỉ được làm nó nhỏ đi, vì broker im lặng có thể là broker ít
		// chỗ nhất.
		for _, step := range []struct {
			gb   int64
			look func(context.Context) (view, error)
			want int64
		}{{4, partial, 4}, {50, partial, 4}, {-1, partial, 4}, {50, r.look, 50}} {
			if r.usable = step.gb * gigabyte; step.gb < 0 {
				r.usable = -1
			}
			r.f.measure(t.Context(), step.look)
			if got := r.f.usable; got != step.want*gigabyte {
				t.Errorf("Kafka nói còn %d GB: Fill giữ %d byte, muốn %d GB", step.gb, got, step.want)
			}
		}
	})
}

// Topic bị xoá rồi tạo lại: offset mới không so được với mẫu cũ, nên lần đo đó là hỏng, không phải là một
// hàng đợi trống.
func TestFill_TopicRecreated(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, 1, 100*mb)
		r.measure()
		r.put(0, 1000, 50_000)
		r.measure()
		v, _ := r.look(t.Context())
		v.bounds.TopicID, v.bounds.End[0], v.sizes.Bytes[0] = [16]byte{2}, 0, 0
		if err := r.f.record(v, nil, nil); !errors.Is(err, ErrTopicRecreated) {
			t.Errorf("record với mã topic khác = %v, muốn ErrTopicRecreated", err)
		}
		if got := r.ratio(); got != 0.5 {
			t.Errorf("mức đầy = %.2f, muốn giữ 0,50", got)
		}
	})
}

// Vòng đo thật với đồng hồ giả: đo ngay khi chạy, rồi mỗi 10 giây; một lần đo treo bị cắt sau 5 giây và
// không làm lỡ nhịp sau. Người đang Wait được đánh thức bởi lần đo thấy hàng đợi đã vơi, và Wait trả lỗi
// của ctx khi bị huỷ.
func TestFill_LoopAndWait(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, 1, 100*mb)
		begin := time.Now()
		var mu sync.Mutex // hai goroutine cùng đụng Kafka giả
		var at []time.Duration
		hang := false
		change := func(f func()) {
			mu.Lock()
			defer mu.Unlock()
			f()
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.f.loop(ctx, func(ctx context.Context) (view, error) {
				var v view
				var err error
				change(func() {
					at = append(at, time.Since(begin))
					if v, err = r.look(ctx); hang {
						err = context.DeadlineExceeded
					}
				})
				if err != nil { // chờ ngoài khoá: goroutine kẹt ở Mutex thì đồng hồ giả đứng lại
					<-ctx.Done()
					return view{}, ctx.Err()
				}
				return v, nil
			})
		}()
		if err := r.f.Wait(t.Context()); err != nil { // chờ lần đo đầu tiên
			t.Fatalf("Wait: %v", err)
		}
		change(func() {
			for r.put(0, 1000, 1000) {
				continue
			}
		})
		short, stop := context.WithTimeout(t.Context(), 25*time.Second)
		defer stop()
		if err := r.f.Wait(short); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Wait khi đầy = %v, muốn hết hạn", err)
		}
		change(func() { hang = true })
		time.Sleep(6 * time.Second) // giây 31: lần đo ở giây 30 đang treo
		change(func() {
			hang = false
			r.parts[0].readTo(1000)
		})
		if err := r.f.Wait(t.Context()); err != nil {
			t.Fatalf("Wait sau khi đã đọc hết: %v", err)
		}
		if got := time.Since(begin); got != 40*time.Second {
			t.Errorf("Wait trả về lúc %s, muốn 40s: đúng nhịp đo kế tiếp", got)
		}
		cancel()
		<-done
		want := []time.Duration{0, 10 * time.Second, 20 * time.Second, 30 * time.Second, 40 * time.Second}
		if diff := cmp.Diff(want, at); diff != "" {
			t.Errorf("giờ các lần đo (-muốn +nhận):\n%s", diff)
		}
	})
}

// Topic chưa được Guard kiểm thì Run chưa hỏi Kafka câu nào: lúc cài mới, topic còn chưa có, và mỗi lần hỏi
// là một dòng log báo hỏng về một chuyện bình thường. Tắt trong lúc đang chờ thì Run trả nil.
func TestFill_RunWaitsForReady(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var dials atomic.Int32
		ready := make(chan struct{})
		cfg := FillConfig{Topic: "events.norm", Readers: []string{"event-sink"}, Kafka: Config{
			Brokers: []string{"127.0.0.1:1"}, Ready: ready,
			Dial: func(context.Context, string, string) (net.Conn, error) {
				dials.Add(1)
				return nil, errAsleep
			},
		}}
		start := func() (stop func()) {
			f, err := NewFill(cfg, slog.New(slog.DiscardHandler), prometheus.NewRegistry())
			if err != nil {
				t.Fatalf("NewFill: %v", err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- f.Run(ctx) }()
			return func() {
				cancel()
				if err := <-done; err != nil {
					t.Errorf("Run = %v, muốn nil khi ctx huỷ", err)
				}
			}
		}
		stop := start()
		time.Sleep(time.Minute)
		if n := dials.Load(); n != 0 {
			t.Errorf("nối tới Kafka %d lần khi topic chưa được kiểm", n)
		}
		stop()
		stop = start()
		close(ready)
		time.Sleep(time.Minute)
		if dials.Load() == 0 {
			t.Error("topic đã được kiểm mà Run không hỏi Kafka")
		}
		stop()
	})
}

// metrics trả các số đo của r.f theo tên, bỏ tiền tố siem_queue_.
func (r *rig) metrics() map[string]float64 {
	r.t.Helper()
	reg := prometheus.NewRegistry()
	reg.MustRegister(newFillCollector(r.f))
	families, err := reg.Gather()
	if err != nil {
		r.t.Fatalf("Gather: %v", err)
	}
	out := map[string]float64{}
	for _, f := range families {
		out[strings.TrimPrefix(f.GetName(), "siem_queue_")] = f.GetMetric()[0].GetGauge().GetValue()
	}
	return out
}

// Số đo ở ba lúc: chưa đo lần nào, đang tăng, và đã giảm. Số nào không có nghĩa thì vắng, không phải 0.
func TestFill_Metrics(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, 1, 100*mb)
		time.Sleep(time.Minute)
		if diff := cmp.Diff(map[string]float64{"stopped": 1, "measure_age_seconds": 60}, r.metrics()); diff != "" {
			t.Errorf("chưa đo lần nào (-muốn +nhận):\n%s", diff)
		}
		oldest := time.Now().Add(-29 * time.Hour)
		look := func(ctx context.Context) (view, error) {
			v, err := r.look(ctx)
			v.oldest = map[int32]time.Time{0: oldest, 1: oldest.Add(-100 * time.Hour)}
			return v, err
		}
		for range 361 { // một giờ, mỗi phút 0,6 điểm
			r.f.measure(t.Context(), look)
			r.force(0, 100, 1000)
			time.Sleep(fillInterval)
		}
		got := r.metrics()
		if in := got["stop_in_seconds"]; math.Abs(in-5400) > 30 { // còn 54 điểm, 36 điểm mỗi giờ
			t.Errorf("stop_in_seconds = %v, muốn khoảng 5.400", in)
		}
		delete(got, "stop_in_seconds")
		want := map[string]float64{"fill_ratio": 0.361, "stopped": 0, "measure_age_seconds": 10, "held_hours": 30}
		if diff := cmp.Diff(want, got, cmp.Comparer(func(a, b float64) bool { return math.Abs(a-b) < 0.01 })); diff != "" {
			t.Errorf("đang tăng (-muốn +nhận):\n%s", diff)
		}
		r.parts[0].readTo(100)
		r.f.measure(t.Context(), look)
		if got, ok := r.metrics()["stop_in_seconds"]; ok {
			t.Errorf("đang giảm mà vẫn có stop_in_seconds = %v", got)
		}
	})
}

// Hai Fill trong một tiến trình (-target=all) đăng ký chung một registry: số đo của topic khác nhau ở
// nhãn, số đo của ổ đĩa chỉ có một. Thiếu nhóm đọc thì không dựng được.
func TestNewFill_SharedRegistry(t *testing.T) {
	t.Parallel()
	reg := prometheus.NewRegistry()
	log := slog.New(slog.DiscardHandler)
	cfg := FillConfig{Kafka: Config{Brokers: []string{"127.0.0.1:1"}}, Topic: "ingest.raw", Readers: []string{"normalizer"}}
	a, err := NewFill(cfg, log, reg)
	if err != nil {
		t.Fatalf("NewFill: %v", err)
	}
	cfg.Topic = "events.norm"
	b, err := NewFill(cfg, log, reg)
	if err != nil {
		t.Fatalf("NewFill thứ hai: %v", err)
	}
	if a.disk != b.disk {
		t.Error("hai Fill có hai số đo ổ đĩa")
	}
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	got := map[string]int{}
	for _, f := range families {
		got[f.GetName()] = len(f.GetMetric())
	}
	want := map[string]int{"siem_disk_usable_bytes": 1, "siem_queue_measure_age_seconds": 2, "siem_queue_stopped": 2}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("số đo trước lần đo đầu tiên (-muốn +nhận):\n%s", diff)
	}
	cfg.Readers = nil
	if _, err := NewFill(cfg, log, prometheus.NewRegistry()); !errors.Is(err, ErrFillConfig) {
		t.Errorf("NewFill không có nhóm đọc = %v, muốn ErrFillConfig", err)
	}
}

// TestQueue_CountHeld_INV01: phần người ghi đã hứa nhận được tính ngay, chia đều cho các partition, và thay
// hẳn phần của bộ đệm producer chứ không cộng chồng. Kafka xác nhận xong thì nó rời đi.
func TestQueue_CountHeld_INV01(t *testing.T) {
	t.Parallel()
	r := newRig(t, 4, 100*mb)
	r.measure()
	select {
	case <-r.f.Measured():
	default:
		t.Fatal("đã đo xong một lần mà Measured chưa đóng")
	}
	r.f.pending = func() int64 { return 40 * mb } // bộ đệm producer, do Hook gắn
	held := int64(40 * mb)
	r.f.CountHeld(func() int64 { return held })
	if got := r.ratio(); got != 0.10 {
		t.Errorf("giữ 40 MB trên 4 partition 100 MB: mức đầy = %v, muốn 0,10", got)
	}
	if ok, _ := r.f.Open(); !ok {
		t.Error("mới 10% mà đã đóng")
	}
	held = 364 * mb
	if ok, why := r.f.Open(); ok || !strings.Contains(why, "91%") {
		t.Errorf("đã hứa nhận 91%% mà Open = %v, %q", ok, why)
	}
	held = 0
	if ok, why := r.f.Open(); !ok {
		t.Errorf("chỗ đã trả hết mà vẫn đóng: %s", why)
	}
}

// openFill trả một Fill đang mở với 12 partition như topic thật, cho benchmark và bài đếm cấp phát.
func openFill(tb testing.TB) *Fill {
	tb.Helper()
	cfg := FillConfig{Kafka: Config{Brokers: []string{"127.0.0.1:1"}}, Topic: "ingest.raw", Readers: []string{"normalizer"}, Disk: true}
	f, err := NewFill(cfg, slog.New(slog.DiscardHandler), prometheus.NewRegistry())
	if err != nil {
		tb.Fatalf("NewFill: %v", err)
	}
	v := view{
		bounds: Bounds{TopicID: [16]byte{1}, Start: map[int32]int64{}, End: map[int32]int64{}},
		sizes:  Sizes{Bytes: map[int32]int64{}, Usable: 100 * gigabyte}, limit: 16 * mb,
	}
	for id := range int32(12) {
		v.bounds.End[id], v.sizes.Bytes[id] = 1000, mb
	}
	if err := f.record(v, nil, nil); err != nil {
		tb.Fatalf("record: %v", err)
	}
	// Bộ đệm của producer thật: Open khoá cả nó, nên phải nằm trong phép đo.
	p, err := NewProducer(Config{Brokers: []string{"127.0.0.1:1"}}, f.Hook())
	if err != nil {
		tb.Fatalf("NewProducer: %v", err)
	}
	tb.Cleanup(p.Close)
	return f
}

// Open và Wait được gọi ở mỗi yêu cầu và mỗi lần đọc socket: không được cấp phát gì, lúc mở lẫn lúc đóng.
func TestFill_OpenDoesNotAllocate(t *testing.T) {
	f := openFill(t)
	check := func(state string) {
		if n := testing.AllocsPerRun(1000, func() { _, _ = f.Open() }); n != 0 {
			t.Errorf("Open khi %s cấp phát %v lần", state, n)
		}
	}
	check("mở")
	if n := testing.AllocsPerRun(1000, func() { _ = f.Wait(t.Context()) }); n != 0 {
		t.Errorf("Wait khi mở cấp phát %v lần", n)
	}
	fillHook{f}.OnProduceBatchWritten(kgo.BrokerMetadata{}, "ingest.raw", 11, kgo.ProduceBatchMetrics{CompressedBytes: 16 * mb})
	if ok, _ := f.Open(); ok {
		t.Fatal("ghi thêm 16 MB vào partition 11 mà vẫn mở")
	}
	check("đóng")
}

// BenchmarkFill_Open đo lời hỏi ở mỗi yêu cầu HTTP: một goroutine, rồi mọi nhân cùng hỏi, rồi cùng hỏi
// trong khi producer liên tục báo lô đã ghi.
func BenchmarkFill_Open(b *testing.B) {
	b.Run("một goroutine", func(b *testing.B) {
		f := openFill(b)
		b.ReportAllocs()
		for b.Loop() {
			_, _ = f.Open()
		}
	})
	b.Run("mọi nhân", func(b *testing.B) {
		f := openFill(b)
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				_, _ = f.Open()
			}
		})
	})
	b.Run("mọi nhân, một phần mười là ghi", func(b *testing.B) {
		f := openFill(b)
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for i := 0; pb.Next(); i++ {
				if i%10 == 0 {
					fillHook{f}.OnProduceBatchWritten(kgo.BrokerMetadata{}, "ingest.raw", int32(i%12), kgo.ProduceBatchMetrics{}) //nolint:gosec // G115: dưới 12
				} else {
					_, _ = f.Open()
				}
			}
		})
	})
}

// Hai tiến trình cùng ghi events.norm (normalizer và jobs) mà mất số đo: mỗi bên chỉ đếm được byte của mình, nên mỗi
// byte đó phải tính thành hai, không thì cả hai cùng ghi tới ngưỡng và Kafka xoá phần chưa đọc (TD-37). Ca đối chứng
// khai một người ghi cho thấy đúng điều đó xảy ra.
func TestFill_TwoWriters_TD37(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		writers int
		lost    bool
	}{
		"khai đủ hai người ghi":    {writers: 2},
		"đối chứng: chỉ tính mình": {writers: 1, lost: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				share := func(c *FillConfig) { c.Writers = func() int { return tc.writers } }
				normalizer, jobs := newRig(t, 2, 100*mb, share), newRig(t, 2, 100*mb, share)
				jobs.parts = normalizer.parts // cùng một topic
				normalizer.measure()
				jobs.measure()
				// Từ đây không lần đo nào nữa: mỗi bên chỉ còn phần tự đếm.
				open := 2
				for i := 0; open > 0 && i < 1000; i++ {
					open = 0
					for _, w := range []*rig{normalizer, jobs} {
						if w.put(i%2, 100, 5000) {
							open++
						}
					}
				}
				lost := false
				for _, p := range normalizer.parts {
					lost = lost || p.lost()
				}
				if lost != tc.lost {
					t.Errorf("mất phần chưa đọc = %v, muốn %v (đầy thật %.0f%%)", lost, tc.lost, normalizer.truth()*100)
				}
				if !tc.lost && (normalizer.truth() > 0.92 || normalizer.truth() < 0.85) {
					t.Errorf("hai bên dừng ở %.0f%% tổng cộng, muốn quanh 90%%", normalizer.truth()*100)
				}
			})
		})
	}
}
