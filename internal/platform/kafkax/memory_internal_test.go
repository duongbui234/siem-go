package kafkax

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// outage là một lần khởi động lại giữa lúc đang ứ, cho TestFill_RestartMidBacklog_INV01.
type outage struct {
	stays    bool          // không khởi động lại: mốc để so
	memory   bool          // có chỗ lưu
	graceful bool          // tắt êm thì có lần lưu cuối
	unsaved  int           // số lần đo sau lần lưu cuối, khi chết đột ngột
	downtime time.Duration // tắt bao lâu
	others   int           // MB mà người khác ghi trong lúc tiến trình này tắt
	each     int64         // cỡ mỗi bản ghi của họ
}

// backlogThrough dựng cảnh của TD-38 rồi cho người ghi chạy tới khi bị từ chối: phần đã đọc nhẹ, phần chưa đọc nặng gấp 25 và chiếm 75% trần, tiến trình
// bật lại, rồi bản ghi mới lại nhẹ và tới dồn dập, trước khi có lần đo thứ hai. Trả mức đầy thật lúc bị từ chối, và Kafka có xoá phần chưa đọc không.
func backlogThrough(t *testing.T, dir string, o outage) (stopped float64, lost bool) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, 1, 108*mb)
		if o.memory {
			r.dir = dir
			r.restart()
		}
		p := r.parts[0]
		r.measure()
		for p.start == 0 { // bản ghi 200 byte, đọc kịp, tới khi Kafka đã quay vòng
			r.put(0, 2500, 200)
			p.readTo(1)
			r.measure()
		}
		for r.truth() < 0.75 { // kho chết: không ai đọc nữa, và bản ghi to gấp 25
			r.put(0, 200, 5000)
			r.measure()
		}
		r.f.save(t.Context(), true)
		for range o.unsaved {
			r.put(0, 200, 5000)
			r.measure()
		}
		if o.graceful {
			r.put(0, 200, 5000) // ghi sau lần đo cuối, trước lần lưu cuối
			r.f.save(t.Context(), true)
		}
		for range o.others {
			p.write(mb/o.each, mb)
		}
		time.Sleep(o.downtime)
		if !o.stays {
			r.restart()
			r.measure()
			if got, truth := r.ratio(), r.truth(); o.memory && (got < truth || got > truth+0.03) {
				t.Errorf("vừa bật lại: Fill nói %.1f%%, thật %.1f%%", got*100, truth*100)
			}
		}
		for range 5000 { // không đo lần nào nữa: đo tiếp thì con số tự về đúng dần, và không thấy chỗ hỏng
			if !r.put(0, 1000, 100) {
				break
			}
		}
		stopped, lost = r.truth(), p.lost()
	})
	return stopped, lost
}

// TestFill_RestartMidBacklog_INV01 là TD-38. Không có trí nhớ thì phép chia đều tưởng hàng đợi gần trống, và Kafka xoá phần chưa đọc: dòng đối chứng giữ đúng điều đó.
// Có trí nhớ thì không mất gì, và người ghi dừng ở cùng chỗ như khi tiến trình chưa từng khởi động lại.
func TestFill_RestartMidBacklog_INV01(t *testing.T) {
	t.Parallel()
	if stopped, lost := backlogThrough(t, "", outage{}); !lost {
		t.Errorf("đối chứng: không có trí nhớ mà vẫn dừng kịp ở %.0f%%, bài không thử được điều nó nói", stopped*100)
	}
	want, lost := backlogThrough(t, t.TempDir(), outage{stays: true, memory: true})
	if lost {
		t.Fatal("không khởi động lại mà đã mất")
	}
	for _, tt := range []struct {
		name string
		o    outage
	}{
		{"tắt êm", outage{graceful: true}},
		{"chết đột ngột, vừa lưu xong", outage{}},
		{"chết đột ngột, năm lần đo chưa kịp lưu", outage{unsaved: 5}},
		{"tắt máy qua đêm", outage{graceful: true, downtime: 8 * time.Hour}},
		{"trong lúc tắt có người khác ghi", outage{graceful: true, downtime: time.Hour, others: 8, each: 5000}},
		// Bản ghi của họ nặng hơn mọi thứ tiến trình này từng thấy, và Kafka xoá một đoạn cũ: hiệu hai cỡ gần như bằng 0, cỡ bản ghi đã nhớ cũng không nói gì.
		{"họ ghi nặng gấp mười, Kafka xoá một đoạn", outage{graceful: true, downtime: time.Hour, others: 13, each: 50_000}},
	} {
		tt.o.memory = true
		stopped, lost := backlogThrough(t, t.TempDir(), tt.o)
		t.Logf("%s: dừng ở %.0f%%, không khởi động lại thì %.0f%%", tt.name, stopped*100, want*100)
		if lost || stopped < want-0.03 {
			t.Errorf("%s: mất phần chưa đọc: %v, dừng ở %.0f%%; muốn không mất, và không sớm hơn %.0f%%", tt.name, lost, stopped*100, want*100)
		}
	}
}

// TestFill_RandomRestarts_INV01: lịch sử ngẫu nhiên như TestFill_RandomHistory_INV01, thêm việc tiến trình chết hay tắt êm ở chỗ bất kỳ.
// Kafka không bao giờ được xoá phần chưa đọc, và con số không bao giờ thấp hơn sự thật.
func TestFill_RandomRestarts_INV01(t *testing.T) {
	t.Parallel()
	for seed := range uint64(40) {
		t.Run(fmt.Sprint("hạt giống ", seed), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				rnd := rand.New(rand.NewPCG(seed, 38)) //nolint:gosec // G404: dữ liệu thử, cần lặp lại được
				r := newRig(t, 3, 16*mb)
				r.dir = dir
				r.restart()
				r.measure()
				restarts, deleted, worst := 0, false, 0.0
				for step := range 2400 {
					id := rnd.IntN(len(r.parts))
					for range 1 + rnd.IntN(6) {
						r.put(id, 1+rnd.Int64N(20), 100+rnd.Int64N(20_000))
					}
					if (step/300)%2 == 0 { // 300 bước đọc, 300 bước đứng
						r.parts[id].readTo(rnd.IntN(12))
					}
					switch rnd.IntN(60) {
					case 0:
						if rnd.IntN(2) == 0 {
							r.f.save(t.Context(), true)
						}
						r.restart()
						r.measure()
						restarts++
					case 1, 2, 3, 4, 5, 6, 7, 8:
						r.measure()
					}
					r.safe()
					worst = max(worst, r.truth()-r.ratio())
					deleted = deleted || r.parts[id].start > 0
				}
				if worst > 1e-9 {
					t.Errorf("Fill nói thiếu nhiều nhất %.1f điểm", worst*100)
				}
				if restarts < 10 || !deleted {
					t.Errorf("lịch sử quá hiền: %d lần bật lại, Kafka có xoá: %v", restarts, deleted)
				}
			})
		})
	}
}

// TestFill_MemoryNotUsed: tệp vắng, hỏng, của phiên bản khác, của topic khác hay có số vô lý thì Fill chạy như chưa có gì, và chỉ tệp hỏng mới được log. Nó ghi đè tệp đó ở
// lần lưu kế.
func TestFill_MemoryNotUsed(t *testing.T) {
	t.Parallel()
	good := func() memory {
		return memory{Version: memoryVersion, TopicID: "01" + strings.Repeat("00", 15), Parts: []*partMemory{{
			End: 100, Size: 1000, Leader: 1, Samples: [][2]int64{{50, 400}, {100, 600}}, Rates: []float64{10},
		}}}
	}
	for _, tt := range []struct {
		name   string
		change func(m *memory)
		raw    string // thay cả nội dung
		logged bool
		used   bool
	}{
		{name: "tệp tốt", change: func(*memory) {}, used: true},
		{name: "topic khác", change: func(m *memory) { m.TopicID = "02" + strings.Repeat("00", 15) }},
		{name: "phiên bản khác", change: func(m *memory) { m.Version = 2 }, logged: true},
		{name: "không phải JSON", raw: "\x00\x00", logged: true},
		{name: "tệp cụt", raw: `{"version":1,"parts":[{"end":1`, logged: true},
		{name: "offset lùi", change: func(m *memory) { m.Parts[0].Samples[1][0] = 50 }, logged: true},
		{name: "mẫu quá offset cuối", change: func(m *memory) { m.Parts[0].Samples[1][0] = 101 }, logged: true},
		{name: "byte âm", change: func(m *memory) { m.Parts[0].Samples[0][1] = -1 }, logged: true},
		{name: "không có cỡ bản ghi", change: func(m *memory) { m.Parts[0].Rates = nil }, logged: true},
		{name: "cỡ bản ghi âm", change: func(m *memory) { m.Parts[0].Rates = []float64{-1} }, logged: true},
		{name: "partition chưa đo", change: func(m *memory) { m.Parts[0] = nil }, used: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			raw := []byte(tt.raw)
			if tt.change != nil {
				m := good()
				tt.change(&m)
				var err error
				if raw, err = json.Marshal(m); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(dir, "queue-events.norm.json")
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			synctest.Test(t, func(t *testing.T) {
				r := newRig(t, 1, 108*mb)
				r.dir = dir
				r.parts[0].write(100, 1000)
				r.restart()
				r.measure()
				if got := len(r.lines("history is unreadable")) == 1; got != tt.logged {
					t.Errorf("log tệp hỏng: %v, muốn %v\n%s", got, tt.logged, r.logs.String())
				}
				if got := len(r.lines("history restored")) == 1; got != tt.used {
					t.Errorf("dùng trí nhớ: %v, muốn %v\n%s", got, tt.used, r.logs.String())
				}
				if !r.put(0, 1, 100) {
					t.Error("đo xong mà vẫn đóng")
				}
			})
			if m, err := readMemory(path); err != nil || m.TopicID != good().TopicID {
				t.Errorf("sau một lần đo, tệp là %+v, %v; muốn một tệp tốt của topic này", m, err)
			}
		})
	}
}

// TestFill_SaveRhythm: mỗi phút một lần ghi, không ghi trước lần đo đủ đầu tiên, và ghi hỏng thì log đúng một dòng cho tới khi ghi lại được. Đĩa hỏng không được làm phép đo dừng.
func TestFill_SaveRhythm(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "sau", "queue-events.norm.json")
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, 1, 108*mb)
		r.dir = filepath.Dir(path) // chưa có thư mục này: mọi lần ghi đều hỏng
		r.asleep = true
		r.restart()
		r.measure()
		r.f.save(t.Context(), true)
		if n := len(r.lines("could not be saved")); n != 0 {
			t.Errorf("chưa đo được lần nào mà đã ghi: %d dòng log", n)
		}
		r.asleep = false
		for range 20 {
			r.measure()
		}
		if n := len(r.lines("could not be saved")); n != 1 {
			t.Errorf("ghi hỏng suốt 200 giây: %d dòng log, muốn 1", n)
		}
		if err := os.Mkdir(r.dir, 0o700); err != nil {
			t.Fatal(err)
		}
		writes, last := 0, time.Time{}
		for range 30 { // 300 giây
			r.measure()
			m, err := readMemory(path)
			if errors.Is(err, os.ErrNotExist) {
				continue
			} else if err != nil {
				t.Fatal(err)
			}
			if !m.SavedAt.Equal(last) {
				writes, last = writes+1, m.SavedAt
			}
		}
		if writes < 4 || writes > 5 {
			t.Errorf("%d lần ghi trong 300 giây, muốn mỗi phút một lần", writes)
		}
	})
}

// TestFill_LoopSavesOnShutdown: tắt êm thì phần vừa ghi sau lần lưu gần nhất cũng nằm trong tệp.
func TestFill_LoopSavesOnShutdown(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, 1, 108*mb)
		r.dir = dir
		r.restart()
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { r.f.loop(ctx, r.look); close(done) }()
		synctest.Wait() // đo và lưu lần đầu
		r.force(0, 10, 500)
		cancel()
		<-done
	})
	m, err := readMemory(filepath.Join(dir, "queue-events.norm.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Parts[0].Own; got != 5000 {
		t.Errorf("byte đã ghi từ lần đo cuối = %d, muốn 5000", got)
	}
}

// TestFill_MemorySize_INV10: ứ tới trần số mẫu ở 12 partition thì tệp vẫn cỡ một megabyte.
func TestFill_MemorySize_INV10(t *testing.T) {
	t.Parallel()
	b := &backlog{last: reading{end: 1 << 40, size: 1 << 40}, rates: []float64{1}}
	for i := range int64(maxSamples) {
		b.samples = append(b.samples, sample{end: 1<<39 + i, bytes: 1 << 24})
	}
	raw, err := json.Marshal(remembered(b, 0))
	if err != nil {
		t.Fatal(err)
	}
	if n := 12 * len(raw); n > 2*mb {
		t.Errorf("tệp %d byte cho 12 partition", n)
	}
}
