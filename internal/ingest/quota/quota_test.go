package quota

import (
	"context"
	"errors"
	"math"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// fixed trả hàm hạn mức luôn trả n.
func fixed(n int64) func(string) int64 { return func(string) int64 { return n } }

// flood gửi lô size byte của nguồn source vào họ HTTP của t, offered byte mỗi giây, trong lasting; bị từ chối thì bỏ lô
// và gửi lô kế đúng nhịp, như nhiều bên gửi cùng một token. Trả số byte mỗi giây được nhận. Chạy trong bong bóng synctest.
func flood(t *Table, source string, size int, offered float64, lasting time.Duration) float64 {
	gap := time.Duration(float64(size) / offered * float64(time.Second))
	var taken int
	for start := time.Now(); time.Since(start) < lasting; time.Sleep(gap) {
		if t.Check(source, HTTP) == 0 {
			t.Take(source, HTTP, size)
			taken += size
		}
	}
	return float64(taken) / lasting.Seconds()
}

// near kiểm got cách want không quá 1%.
func near(t *testing.T, what string, got, want float64) {
	t.Helper()
	if math.Abs(got-want) > want/100 {
		t.Errorf("%s = %.0f byte mỗi giây, muốn %.0f ± 1%%", what, got, want)
	}
}

// TestQuota_RedistributesWhenInstanceDies: hạn mức 3 MB/giây, người gửi cố 2 MB/giây vào bản này (6 chia ba). Ba bản
// sống thì bản này cho 1 MB/giây; một bản chết thì cho 1,5; cả hai đo sau khi đợt đầu của thùng đã cạn. Bản kia sống lại
// thì về 1 ngay.
func TestQuota_RedistributesWhenInstanceDies(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var live atomic.Int64
		live.Store(3)
		table := New(fixed(3_000_000), func() int { return int(live.Load()) })
		const offered, lot = 2_000_000, 200_000

		if first := flood(table, "fw-1", lot, offered, 5*time.Second); first < offered*0.99 {
			t.Errorf("đợt đầu = %.0f byte mỗi giây, muốn nhận hết %d: thùng mới phải đầy", first, offered)
		}
		flood(table, "fw-1", lot, offered, 10*time.Second) // cạn phần còn lại của đợt đầu
		near(t, "ba bản", flood(table, "fw-1", lot, offered, 60*time.Second), 1_000_000)
		live.Store(2)
		near(t, "hai bản", flood(table, "fw-1", lot, offered, 60*time.Second), 1_500_000)
		live.Store(3)
		near(t, "lại ba bản", flood(table, "fw-1", lot, offered, 60*time.Second), 1_000_000)
	})
}

// TestQuota_Bucket kiểm từng luật của thùng với hạn mức 1 MB/giây, một bản: thùng mới đầy 10 MB.
func TestQuota_Bucket(t *testing.T) {
	t.Parallel()
	const mb = 1_000_000
	tests := []struct {
		name string
		run  func(t *testing.T, table *Table, limit *atomic.Int64)
	}{
		{"còn một byte thì nhận cả lô, phần dư thành nợ", func(t *testing.T, table *Table, _ *atomic.Int64) {
			table.Take("a", HTTP, 10*mb-1)
			wantWait(t, table, 0)
			table.Take("a", HTTP, 4*mb+1) // nợ 4 MB
			wantWait(t, table, 4*time.Second)
			time.Sleep(4 * time.Second)
			wantWait(t, table, 0) // trả nano giây thừa ở wantWait
		}},
		{"đúng 0 byte là chưa được nhận", func(t *testing.T, table *Table, _ *atomic.Int64) {
			table.Take("a", HTTP, 10*mb)
			if d := table.Check("a", HTTP); d <= 0 {
				t.Errorf("Check ở 0 byte = %v, muốn dương", d)
			}
		}},
		{"im lâu không tích quá cỡ thùng", func(t *testing.T, table *Table, _ *atomic.Int64) {
			table.Check("a", HTTP)
			time.Sleep(time.Hour)
			table.Take("a", HTTP, 12*mb)
			wantWait(t, table, 2*time.Second)
		}},
		{"trả lại thì như chưa lấy, và không vượt cỡ thùng", func(t *testing.T, table *Table, _ *atomic.Int64) {
			table.Take("a", HTTP, 11*mb)
			table.Take("a", HTTP, -11*mb)
			table.Take("a", HTTP, -11*mb)
			table.Take("a", HTTP, 13*mb)
			wantWait(t, table, 3*time.Second)
		}},
		{"nâng hạn mức không viết lại quá khứ", func(t *testing.T, table *Table, limit *atomic.Int64) {
			table.Take("a", HTTP, 20*mb) // nợ 10 MB
			time.Sleep(4 * time.Second)  // trả 4 MB theo 1 MB/giây
			limit.Store(3 * mb)
			wantWait(t, table, 2*time.Second) // còn 6 MB, trả theo 3 MB/giây
		}},
		{"giảm hạn mức thì cắt phần thừa", func(t *testing.T, table *Table, limit *atomic.Int64) {
			table.Check("a", HTTP)
			limit.Store(mb / 2) // cỡ mới 5 MB
			table.Take("a", HTTP, 6*mb)
			wantWait(t, table, 2*time.Second)
		}},
		{"hạn mức thấp vẫn giữ được một lô 4 MiB", func(t *testing.T, table *Table, limit *atomic.Int64) {
			limit.Store(100_000)
			table.Take("a", HTTP, minBurst-1)
			wantWait(t, table, 0)
		}},
		{"nguồn khác và họ cửa khác có thùng riêng", func(t *testing.T, table *Table, _ *atomic.Int64) {
			table.Take("a", HTTP, 20*mb)
			if d := table.Check("b", HTTP); d != 0 {
				t.Errorf("nguồn b phải chờ %v vì nguồn a", d)
			}
			if d := table.Check("a", Syslog); d != 0 {
				t.Errorf("syslog của a phải chờ %v vì HTTP của nó", d)
			}
		}},
		{"hạn mức vô lý không thành vô hạn hay tràn số", func(t *testing.T, table *Table, limit *atomic.Int64) {
			limit.Store(-5)
			table.Take("a", HTTP, 1<<40)
			if d := table.Check("a", HTTP); d != maxWait {
				t.Errorf("Check = %v, muốn %v", d, maxWait)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var limit atomic.Int64
				limit.Store(mb)
				tt.run(t, New(func(string) int64 { return limit.Load() }, nil), &limit)
			})
		})
	}
}

// wantWait kiểm thùng HTTP của nguồn "a" phải chờ want, rồi cho đồng hồ qua nano giây mà Check cộng thêm.
func wantWait(t *testing.T, table *Table, want time.Duration) {
	t.Helper()
	got := table.Check("a", HTTP)
	if (want == 0) != (got == 0) || (got-want).Abs() > time.Microsecond {
		t.Errorf("Check = %v, muốn %v", got, want)
	}
	time.Sleep(time.Nanosecond)
}

// TestQuota_Wait: thùng dương thì về ngay cả khi ctx đã huỷ; cạn thì ngủ đúng món nợ; nâng hạn mức giữa chừng thì dậy
// trong một giây; ctx huỷ thì dậy ngay.
func TestQuota_Wait(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var limit atomic.Int64
		limit.Store(1_000_000)
		// live = 3: họ Syslog không chia.
		table := New(func(string) int64 { return limit.Load() }, func() int { return 3 })
		gone, cancel := context.WithCancel(t.Context())
		cancel()
		if paused, err := table.Wait(gone, "a"); paused || err != nil {
			t.Errorf("thùng đầy: paused = %v, err = %v, muốn về ngay", paused, err)
		}

		table.Take("a", Syslog, 13_000_000) // nợ 3 MB
		start := time.Now()
		if paused, err := table.Wait(t.Context(), "a"); !paused || err != nil {
			t.Errorf("thùng cạn: paused = %v, err = %v", paused, err)
		}
		if d := time.Since(start); d < 3*time.Second || d > 3*time.Second+2*minNap {
			t.Errorf("chờ %v cho món nợ 3 giây", d)
		}

		table.Take("a", Syslog, 100_000_000) // nợ khoảng 100 giây
		time.AfterFunc(2500*time.Millisecond, func() { limit.Store(1_000_000_000) })
		start = time.Now()
		if _, err := table.Wait(t.Context(), "a"); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d > 2500*time.Millisecond+maxNap+100*time.Millisecond {
			t.Errorf("nâng hạn mức ở giây 2,5 mà tới %v mới dậy", d)
		}

		limit.Store(1_000_000)
		table.Take("a", Syslog, 2_000_000_000)
		ctx, stop := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer stop()
		start = time.Now()
		if paused, err := table.Wait(ctx, "a"); !paused || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("ctx huỷ: paused = %v, err = %v", paused, err)
		}
		if d := time.Since(start); d != 300*time.Millisecond {
			t.Errorf("dậy sau %v, muốn đúng lúc ctx huỷ", d)
		}
	})
}

// TestQuota_NoAllocation: Check và Take nằm ở mỗi lô và mỗi bản ghi syslog, nên không được cấp phát sau lần đầu.
func TestQuota_NoAllocation(t *testing.T) {
	table := New(fixed(1<<40), func() int { return 3 })
	table.Check("fw-1", HTTP)
	if n := testing.AllocsPerRun(1000, func() {
		table.Check("fw-1", HTTP)
		table.Take("fw-1", HTTP, 300)
	}); n != 0 {
		t.Errorf("%v lần cấp phát mỗi lượt, muốn 0", n)
	}
}

// BenchmarkQuota đo giá của một lần Check và một lần Take khi nhiều nhân cùng hỏi, trên 100 nguồn.
func BenchmarkQuota(b *testing.B) {
	table := New(fixed(1<<40), func() int { return 3 })
	sources := make([]string, 100)
	for i := range sources {
		sources[i] = "source-" + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for i := 0; pb.Next(); i++ {
			id := sources[i%len(sources)]
			table.Check(id, HTTP)
			table.Take(id, HTTP, 300)
		}
	})
}
