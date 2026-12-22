package watermark_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/duongbui234/mini-siem/internal/sink/watermark"
)

// bus đóng vai topic sink.watermark: ghi lại mọi lần công bố, và từ chối khi Kafka "chết".
type bus struct {
	mu   sync.Mutex
	down bool
	got  []published
}

type published struct {
	mark time.Time // W
	at   time.Time // published_at
}

func (b *bus) send(_ context.Context, mark, at time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.down {
		return errors.New("kafka down")
	}
	b.got = append(b.got, published{mark, at})
	return nil
}

func (b *bus) setDown(down bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.down = down
}

func (b *bus) all() []published {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]published(nil), b.got...)
}

// run chạy publisher trong bubble của synctest và dừng nó khi f trả về.
func run(t *testing.T, f func(t *testing.T, tr *watermark.Tracker, p *watermark.Publisher, b *bus)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		b := &bus{}
		tr := watermark.NewTracker()
		p := watermark.NewPublisher(tr, b.send, watermark.Options{})
		ctx, cancel := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		wg.Go(func() { p.Run(ctx) })
		f(t, tr, p, b)
		cancel()
		wg.Wait()
	})
}

// Ticket 07 và việc 1.7: watermark không bao giờ vượt mốc bắt đầu của một INSERT đang chạy. Nhiều
// INSERT chồng nhau, dài ngắn khác nhau; với mỗi lần công bố, mọi INSERT chưa xong lúc đó phải bắt
// đầu từ W trở đi.
func TestWatermarkNeverPassesRunningInsert(t *testing.T) {
	t.Parallel()
	run(t, func(t *testing.T, tr *watermark.Tracker, p *watermark.Publisher, b *bus) {
		type insert struct{ start, end time.Time }
		var (
			mu      sync.Mutex
			inserts []insert
			wg      sync.WaitGroup
		)
		// Bốn luồng ghi như bốn INSERT song song của sink, độ dài lệch nhau để chồng mọi kiểu.
		for w := range 4 {
			wg.Go(func() {
				for i := range 12 {
					time.Sleep(time.Duration(w*137+i*311) * time.Millisecond)
					m := tr.Begin()
					start := time.Now()
					if err := p.WaitFresh(t.Context()); err != nil {
						t.Errorf("WaitFresh: %v", err)
						return
					}
					time.Sleep(time.Duration((w+1)*(i%5)*900+50) * time.Millisecond)
					mu.Lock()
					inserts = append(inserts, insert{start, time.Now()})
					mu.Unlock()
					m.Done()
					p.Notify()
				}
			})
		}
		wg.Wait()
		synctest.Wait()

		pubs := b.all()
		if len(pubs) < 20 {
			t.Fatalf("chỉ có %d lần công bố, test không đủ dày", len(pubs))
		}
		held := 0
		for _, pub := range pubs {
			for _, ins := range inserts {
				if !ins.end.After(pub.at) { // đã xong lúc công bố: dòng đã thấy được
					continue
				}
				if ins.start.Before(pub.mark) {
					t.Errorf("công bố lúc %v có W = %v, vượt mốc %v của INSERT chưa xong", pub.at, pub.mark, ins.start)
				}
			}
			if pub.mark.Before(pub.at) {
				held++
			}
			if pub.mark.After(pub.at) {
				t.Errorf("W = %v ở tương lai so với published_at %v", pub.mark, pub.at)
			}
		}
		if held == 0 {
			t.Error("không lần công bố nào bị một INSERT giữ lại: lịch INSERT của test không kiểm được gì")
		}
	})
}

// Sink rảnh: W là giờ hiện tại, công bố mỗi 5 s.
func TestIdleSinkPublishesNow(t *testing.T) {
	t.Parallel()
	run(t, func(t *testing.T, _ *watermark.Tracker, _ *watermark.Publisher, b *bus) {
		start := time.Now()
		time.Sleep(16 * time.Second)
		synctest.Wait()
		pubs := b.all()
		if len(pubs) != 4 { // lúc 0, 5, 10, 15 giây
			t.Fatalf("%d lần công bố trong 16 s, muốn 4", len(pubs))
		}
		for i, pub := range pubs {
			want := start.Add(time.Duration(i) * 5 * time.Second)
			if !pub.mark.Equal(want) || !pub.at.Equal(want) {
				t.Errorf("lần %d: W = %v lúc %v, muốn cả hai là %v", i, pub.mark, pub.at, want)
			}
		}
	})
}

// INSERT treo: W đứng ở mốc của nó nhưng vẫn công bố đều, để luật chờ thay vì coi sink đã chết.
func TestStuckInsertKeepsPublishing(t *testing.T) {
	t.Parallel()
	run(t, func(t *testing.T, tr *watermark.Tracker, p *watermark.Publisher, b *bus) {
		time.Sleep(time.Second)
		start := time.Now()
		m := tr.Begin()
		time.Sleep(21 * time.Second)
		synctest.Wait()
		last := b.all()[len(b.all())-1]
		if !last.mark.Equal(start) {
			t.Errorf("W = %v khi INSERT còn chạy, muốn mốc bắt đầu %v", last.mark, start)
		}
		if age := time.Since(last.at); age > 5*time.Second {
			t.Errorf("lần công bố gần nhất cách đây %v, muốn không quá 5 s", age)
		}
		if tr.Idle() {
			t.Error("Idle khi còn INSERT chưa xong")
		}

		// Xong lô thì công bố ngay, không chờ nhịp 5 s, và W về giờ hiện tại.
		m.Done()
		p.Notify()
		synctest.Wait()
		last = b.all()[len(b.all())-1]
		if !last.mark.Equal(time.Now()) || !tr.Idle() {
			t.Errorf("sau khi lô xong W = %v, muốn giờ hiện tại %v", last.mark, time.Now())
		}
	})
}

// Mốc cũ nhất quyết định, không phải mốc bắt đầu trước trong danh sách hay xong trước.
func TestOldestMarkWins(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		tr := watermark.NewTracker()
		first := time.Now()
		a := tr.Begin()
		time.Sleep(time.Second)
		second := time.Now()
		b := tr.Begin()
		time.Sleep(time.Second)
		if got, _ := tr.Read(); !got.Equal(first) {
			t.Errorf("W = %v, muốn mốc cũ nhất %v", got, first)
		}
		a.Done()
		a.Done() // gọi lặp không được xoá nhầm mốc khác
		if got, _ := tr.Read(); !got.Equal(second) {
			t.Errorf("W sau khi INSERT cũ xong = %v, muốn %v", got, second)
		}
		b.Done()
		if got, now := tr.Read(); !got.Equal(now) || !now.Equal(time.Now()) {
			t.Errorf("W khi rảnh = %v, muốn giờ hiện tại", got)
		}
	})
}

// Người đọc loại sink im quá 60 s. INSERT dài tối đa 30 s nên không được bắt đầu khi lần công bố
// gần nhất đã quá 20 s: nếu không, sink bị loại lúc INSERT còn chạy và luật bỏ sót dòng của nó.
func TestInsertWaitsForFreshPublish(t *testing.T) {
	t.Parallel()
	run(t, func(t *testing.T, tr *watermark.Tracker, p *watermark.Publisher, b *bus) {
		synctest.Wait()
		b.setDown(true)
		time.Sleep(19 * time.Second)
		if err := p.WaitFresh(t.Context()); err != nil {
			t.Fatalf("WaitFresh khi công bố cách 19 s: %v", err)
		}
		time.Sleep(2 * time.Second) // 21 s từ lần công bố cuối

		short, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		if err := p.WaitFresh(short); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("WaitFresh khi Kafka chết 51 s = %v, muốn chờ tới hết hạn", err)
		}

		// Kafka sống lại thì INSERT được đi tiếp trong vài giây, không phải chờ cả nhịp.
		m := tr.Begin()
		defer m.Done()
		b.setDown(false)
		begin := time.Now()
		if err := p.WaitFresh(t.Context()); err != nil {
			t.Fatalf("WaitFresh sau khi Kafka sống lại: %v", err)
		}
		if waited := time.Since(begin); waited > 2*time.Second {
			t.Errorf("chờ %v sau khi Kafka sống lại, muốn không quá 2 s", waited)
		}
	})
}

// Sink vừa khởi động: người đọc phải biết nó tồn tại trước INSERT đầu tiên.
func TestFirstInsertWaitsForFirstPublish(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := &bus{}
		p := watermark.NewPublisher(watermark.NewTracker(), b.send, watermark.Options{})
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		if err := p.WaitFresh(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("WaitFresh khi chưa công bố lần nào = %v, muốn chờ", err)
		}
	})
}

// Lỗi công bố được báo cho nơi gọi (log, readiness) và lần hồi phục cũng vậy.
func TestPublishErrorsAreReported(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := &bus{down: true}
		var fails, oks int
		p := watermark.NewPublisher(watermark.NewTracker(), b.send, watermark.Options{Result: func(err error) {
			if err != nil {
				fails++
			} else {
				oks++
			}
		}})
		ctx, cancel := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		wg.Go(func() { p.Run(ctx) })
		time.Sleep(3500 * time.Millisecond)
		synctest.Wait()
		if fails != 4 || oks != 0 { // thử lại mỗi giây: 0, 1, 2, 3
			t.Errorf("%d lỗi, %d thành công trong 3,5 s Kafka chết; muốn 4 và 0", fails, oks)
		}
		if lag := p.Lag(); lag < 3*time.Second {
			t.Errorf("Lag = %v khi chưa công bố được lần nào, muốn tăng từ lúc khởi động", lag)
		}
		b.setDown(false)
		time.Sleep(time.Second)
		synctest.Wait()
		if oks != 1 {
			t.Errorf("%d lần thành công sau khi Kafka sống lại, muốn 1", oks)
		}
		if lag := p.Lag(); lag > time.Second {
			t.Errorf("Lag = %v ngay sau khi công bố, muốn dưới 1 s", lag)
		}
		cancel()
		wg.Wait()
	})
}
