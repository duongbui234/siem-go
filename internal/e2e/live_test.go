//go:build integration

package e2e_test

import (
	"fmt"
	"testing"
	"time"
)

// Seam: tiến trình siem-go thật nối PostgreSQL thật, giết bằng SIGKILL thật, đọc số đo như Prometheus đọc.

// liveCount đọc số bản đang sống của target mà tiến trình c đang dùng.
func (c *child) liveCount(t *testing.T, target string) int {
	t.Helper()
	return int(c.metric(t, fmt.Sprintf("siem_live_instances{target=%q}", target)))
}

// TestE2E_LiveInstances_INV15: ba tiến trình ingest đếm nhau. Giết một bản thì trong 20 giây hai bản kia đếm 2; PostgreSQL chết
// với hai bản kia thì số đứng yên; bản bật lại lúc PostgreSQL chết lấy số từ state_dir của nó và vẫn sẵn sàng; tắt êm thì các
// bản còn lại biết trong một nhịp.
func TestE2E_LiveInstances_INV15(t *testing.T) {
	t.Parallel()
	in := newInstall(t)
	// Mỗi bản một state_dir và không đặt SIEM_INSTANCE, như lab nhiều bản.
	dirs := []string{t.TempDir(), t.TempDir(), t.TempDir()}
	start := func(i int, env ...string) *child {
		return in.startChild(t, "ingest", append([]string{"SIEM_STATE_DIR=" + dirs[i]}, env...)...)
	}
	ps := []*child{start(0), start(1), start(2)}
	counts := func(want int, who ...*child) func() bool {
		return func() bool {
			for _, c := range who {
				if c.liveCount(t, "ingest") != want {
					return false
				}
			}
			return true
		}
	}
	eventually(t, "ba bản thấy nhau", 15*time.Second, counts(3, ps...))
	time.Sleep(16 * time.Second) // đọc liền mạch đủ lâu, để lần giảm dưới đây chỉ phải chờ nhịp hết hạn

	ps[2].kill(t)
	killed := time.Now()
	eventually(t, "hai bản còn lại đếm 2", 25*time.Second, counts(2, ps[0], ps[1]))
	took := time.Since(killed)
	t.Logf("giết một ingest: hai bản kia đếm 2 sau %s", took.Round(100*time.Millisecond))
	if took > 21*time.Second {
		t.Errorf("sau %s mới đếm 2, muốn trong 20 giây cộng một nhịp", took)
	}

	// Hai bản kia mất đường tới PostgreSQL; bản thứ ba bật lại khi PostgreSQL chết với nó.
	ps[0].tell(t, "cut postgres")
	ps[1].tell(t, "cut postgres")
	ps[2] = start(2, cutEnv+"=postgres") // startChild đòi /readyz 200
	if n := ps[2].liveCount(t, "ingest"); n != 3 {
		t.Errorf("bản bật lại đếm %d, muốn 3 là số nó ghi xuống đĩa trước khi bị giết", n)
	}
	for begin := time.Now(); time.Since(begin) < 20*time.Second; time.Sleep(time.Second) {
		if !counts(2, ps[0], ps[1])() {
			t.Fatalf("PostgreSQL chết %s mà số đổi", time.Since(begin))
		}
		if code, _ := httpGet(t, "http://"+ps[0].admin+"/readyz"); code != 200 {
			t.Fatalf("/readyz = %d khi chỉ PostgreSQL chết", code)
		}
	}
	for _, c := range ps {
		c.tell(t, "restore postgres")
	}
	eventually(t, "cả ba đếm 3 khi PostgreSQL sống lại", 15*time.Second, counts(3, ps...))
	time.Sleep(16 * time.Second)

	begin := time.Now()
	_ = ps[2].stdin.Close() // tắt êm
	<-ps[2].done
	eventually(t, "hai bản còn lại biết bản tắt êm", 15*time.Second, counts(2, ps[0], ps[1]))
	t.Logf("tắt êm một ingest: hai bản kia đếm 2 sau %s", time.Since(begin).Round(100*time.Millisecond))
	if took := time.Since(begin); took > 10*time.Second {
		t.Errorf("sau %s mới biết, muốn trong một nhịp, sớm hơn hẳn 15 giây của nhịp hết hạn", took)
	}
}

// TestE2E_LiveInstances_AllInOne: một tiến trình -target=all là một bản của mỗi loại, nên kiểu một máy không đổi hành vi.
func TestE2E_LiveInstances_AllInOne(t *testing.T) {
	t.Parallel()
	all := newInstall(t).startChild(t, "all")
	eventually(t, "nhịp đầu", 10*time.Second, func() bool { return all.metric(t, "siem_live_read_age_seconds") < 1 })
	for range 8 { // qua ít nhất một nhịp nữa
		for _, target := range []string{"ingest", "normalizer", "jobs"} {
			if n := all.liveCount(t, target); n != 1 {
				t.Fatalf("-target=all đếm %d %s, muốn 1", n, target)
			}
		}
		time.Sleep(time.Second)
	}
}
