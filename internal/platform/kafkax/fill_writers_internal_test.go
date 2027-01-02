package kafkax

import (
	"math/rand/v2"
	"testing"
	"testing/synctest"
)

// crew là ba tiến trình cùng ghi một topic, mỗi tiến trình một Fill, và số bên ghi mà live đang nói với cả ba. Mỗi bản ghi nặng
// 100 byte và mỗi lô 100 bản ghi, tức 0,01% của partition 100 MB, nên "dừng ở 90%" kiểm được tới từng phần nghìn.
type crew struct {
	rigs []*rig
	n    int
}

const (
	crewCount = 100 // số bản ghi một lô
	crewEach  = 100 // byte một bản ghi
	// crewSlack là phần được vượt 90%: mỗi bên hỏi Open rồi mới ghi, nên lô cuối của mỗi bên nằm trên ngưỡng.
	crewSlack = 3.0 * crewCount * crewEach / (100 * mb)
)

// newCrew dựng ba bên ghi trên cùng hai partition, mỗi bên đã đo được một lần.
func newCrew(t *testing.T) *crew {
	t.Helper()
	c := &crew{n: 3}
	for range 3 {
		r := newRig(t, 2, 100*mb, func(cfg *FillConfig) { cfg.Writers = func() int { return c.n } })
		if len(c.rigs) > 0 {
			r.parts = c.rigs[0].parts // cùng một topic
		}
		c.rigs = append(c.rigs, r)
	}
	c.measure()
	return c
}

// measure cho mọi bên đo lại một lần.
func (c *crew) measure() {
	for _, r := range c.rigs {
		r.measure()
	}
}

// fillUp cho bên i ghi tới khi nó tự dừng, hay tới khi đã ghi batches lô.
func (c *crew) fillUp(i, batches int) {
	for b := 0; b < batches && c.rigs[i].put(b%2, crewCount, crewEach); b++ {
		continue
	}
}

// TestFill_LiveWriters_TD37: mất số đo hàng đợi, ba ingest cùng ghi, số bản sống đổi giữa chừng. Ai ghi bao nhiêu, ai chết lúc
// nào thì tổng cũng không vượt 90%. Ca "bên chết đã ghi hết phần mình" là ca mà nhân với số bản sống hiện tại ra 133% của chỗ
// được phép: phần của bên chết vẫn nằm trong Kafka, mà hai bên kia thôi không tính nó nữa.
func TestFill_LiveWriters_TD37(t *testing.T) {
	t.Parallel()
	const all = 1 << 20 // ghi tới khi tự dừng
	for name, tc := range map[string]struct {
		run  func(*crew)
		full bool // tổng phải sát 90%: dừng sớm hơn là từ chối log oan
	}{
		"cả ba sống, ghi lần lượt": {full: true, run: func(c *crew) {
			for i := range c.rigs {
				c.fillUp(i, all)
			}
		}},
		"bên chết đã ghi hết phần mình": {full: true, run: func(c *crew) {
			c.fillUp(2, all)
			c.n = 2
			c.fillUp(0, all)
			c.fillUp(1, all)
		}},
		"hai bên chết nối nhau": {full: true, run: func(c *crew) {
			c.fillUp(2, all)
			c.n = 2
			c.fillUp(1, all)
			c.n = 1
			c.fillUp(0, all)
		}},
		"bên chết chưa ghi gì": {run: func(c *crew) {
			c.n = 2
			c.fillUp(0, all)
			c.fillUp(1, all)
		}},
		"một bên chết rồi được thay": {full: true, run: func(c *crew) {
			c.fillUp(2, all)
			c.n = 2
			c.fillUp(0, 2000)
			c.n = 3
			c.rigs[2].asleep = true
			c.rigs[2].restart(func(cfg *FillConfig) { cfg.Writers = func() int { return c.n } })
			c.rigs[2].measure() // bản thay không đo được
			c.fillUp(2, all)    // nên không ghi lô nào
			c.fillUp(0, all)
			c.fillUp(1, all)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c := newCrew(t)
				tc.run(c)
				truth := c.rigs[0].truth()
				t.Logf("dừng ở %.2f%%", truth*100)
				if truth > stopRatio+crewSlack {
					t.Errorf("tổng lên tới %.2f%%, muốn không quá 90%%", truth*100)
				}
				if tc.full && truth < stopRatio-crewSlack {
					t.Errorf("dừng ở %.2f%%, muốn sát 90%%", truth*100)
				}
				c.rigs[0].safe()
			})
		})
	}
}

// TestFill_LiveWritersRandom_TD37: 100 kịch bản sinh từ hạt giống: thứ tự ghi, cỡ từng đợt và lúc chết đều ngẫu nhiên. Cùng một
// điều: tổng không quá 90%.
func TestFill_LiveWritersRandom_TD37(t *testing.T) {
	t.Parallel()
	for seed := range uint64(100) {
		synctest.Test(t, func(t *testing.T) {
			rnd := rand.New(rand.NewPCG(seed, 0)) //nolint:gosec // G404: cần lặp lại được theo hạt giống
			c := newCrew(t)
			alive := []int{0, 1, 2}
			for range 60 {
				if len(alive) > 1 && rnd.IntN(15) == 0 {
					i := rnd.IntN(len(alive))
					alive = append(alive[:i], alive[i+1:]...)
				}
				if rnd.IntN(3) == 0 {
					c.n = len(alive) // live chỉ biết sau một lúc, và chỉ biết ít đi khi có người chết
				}
				c.fillUp(alive[rnd.IntN(len(alive))], rnd.IntN(1500))
			}
			if truth := c.rigs[0].truth(); truth > stopRatio+crewSlack {
				t.Fatalf("hạt giống %d: tổng lên tới %.2f%%, muốn không quá 90%%", seed, truth*100)
			}
		})
	}
}

// TestFill_WritersForgottenAfterMeasure: đo lại được thì phần của bên đã chết nằm trong số đo, nên số bên ghi lớn nhất được
// quên đi. Không quên thì sau một lần mất bản, hai bên còn lại mãi mãi dừng sớm hơn một phần ba ở mỗi lần mù sau đó.
func TestFill_WritersForgottenAfterMeasure(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newCrew(t)
		c.fillUp(2, 1000)
		c.n = 2
		c.measure()
		c.fillUp(0, 1<<20)
		c.fillUp(1, 1<<20)
		if truth := c.rigs[0].truth(); truth > stopRatio+crewSlack || truth < stopRatio-crewSlack {
			t.Errorf("hai bên còn lại dừng ở %.2f%%, muốn sát 90%%", truth*100)
		}
	})
}
