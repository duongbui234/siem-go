//go:build integration && chaos

package e2e_test

// Giết ngẫu nhiên (LLD 04 mục 3.12, F-15). Hai bản cài chạy suốt một lượt: một bản năm tiến trình, một
// bản một tiến trình -target=all. Mỗi điểm giết một tiến trình giữa lúc đang có log chảy, bật lại, gửi
// lại những lô chưa được 200. Cứ 50 điểm thì chờ hệ thống đứng yên rồi đòi: dòng nào đã nhận 200 cũng
// có trong kho, mỗi đợt tấn công đúng một cảnh báo, số đếm bằng số dòng đã gửi (INV-02).
//
// Điểm nào giết jobs thì kho còn mất thêm một khối ngay trước đó, và đối soát được giục chạy, nên cú giết
// rơi cả vào giữa lúc đọc bù (LLD 05 mục 3.4, INV-12).
//
// Hạt giống quyết kịch bản của từng điểm (giết tiến trình nào, ở gói thứ mấy, hạn đồng hồ bao lâu) chỉ
// từ (hạt giống, số thứ tự), nên chạy lại được đúng một điểm. Nó không quyết thứ tự xen kẽ giữa các tiến
// trình, nên có lỗi chỉ hiện đôi lần.

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	chaosBatches    = waveLines        // mỗi dòng một lô, rải suốt khoảng chờ chết: càng nhiều gói đi ra
	chaosCheckEvery = 50               // số điểm giữa hai lần kiểm
	chaosWindow     = 10 * time.Second // hạn đồng hồ dài nhất của một điểm
	chaosMaxPacket  = 200              // gói thứ k, k từ 1 tới đây
)

// chaosStep là kịch bản của một điểm.
type chaosStep struct {
	n      int
	target string        // ingest, normalizer, sink, jobs hay all
	k      int           // chết trước khi gói đi ra thứ k
	window time.Duration // chưa tới gói k sau ngần này thì bài giết từ ngoài
}

// chaosStepAt sinh kịch bản của điểm n theo seed. Chỉ phụ thuộc hai số đó, nên chạy lại từ giữa được.
// Tỷ lệ theo kế hoạch: ingest 30%, normalizer, event-sink, jobs mỗi thứ 20%, -target=all 10%.
func chaosStepAt(seed uint64, n int) chaosStep {
	r := rand.New(rand.NewPCG(seed, uint64(n))) //nolint:gosec // G404, G115: kịch bản lặp lại được; n không âm
	targets := []string{"ingest", "ingest", "ingest", "normalizer", "normalizer", "sink", "sink", "jobs", "jobs", "all"}
	return chaosStep{
		n:      n,
		target: targets[r.IntN(len(targets))],
		k:      1 + r.IntN(chaosMaxPacket),
		window: time.Duration(r.Int64N(int64(chaosWindow))),
	}
}

// chaosRun là trạng thái của một lượt.
type chaosRun struct {
	seed     uint64
	logs     string   // thư mục giữ log của mọi tiến trình; xoá khi lượt xanh
	five     *cluster // nil tới điểm đầu tiên cần nó
	one      *cluster
	sent     map[*cluster]map[int]wave // đợt đã nhận đủ 200, theo số điểm
	byPacket int                       // số lần tiến trình tự chết đúng gói k
	byClock  int                       // số lần bài giết theo đồng hồ
	at       int                       // điểm đang chạy, cho dòng chạy lại
}

// chaosNumber đọc biến môi trường name, mặc định def. Giá trị hỏng làm bài hỏng: lượt đêm tưởng đã chạy
// 250 điểm trong khi chỉ chạy 20 là một kết quả sai.
func chaosNumber(t *testing.T, name string, def int) int {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		t.Fatalf("%s=%q: muốn một số không âm", name, v)
	}
	return n
}

// TestChaos_F15 chạy CHAOS_POINTS điểm (mặc định 20) kể từ điểm CHAOS_FROM, theo hạt giống CHAOS_SEED.
// Log của mọi tiến trình ở CHAOS_LOGS (mặc định một thư mục tạm), giữ lại khi hỏng.
func TestChaos_F15(t *testing.T) {
	seed := chaosNumber(t, "CHAOS_SEED", 1)
	from := chaosNumber(t, "CHAOS_FROM", 0)
	points := chaosNumber(t, "CHAOS_POINTS", 20)
	if points == 0 {
		t.Fatal("CHAOS_POINTS=0: không có gì để thử")
	}
	if err := labReachable(); err != nil {
		t.Fatalf("chaos: KHÔNG CHẠY: lab chưa dựng (make lab-up): %v", err)
	}
	run := &chaosRun{seed: uint64(seed), logs: os.Getenv("CHAOS_LOGS"), sent: map[*cluster]map[int]wave{}, at: from} //nolint:gosec // G115: không âm
	if run.logs == "" {
		dir, err := os.MkdirTemp("", "siem-chaos-")
		if err != nil {
			t.Fatal(err)
		}
		run.logs = dir
	}
	if err := os.MkdirAll(run.logs, 0o750); err != nil {
		t.Fatal(err)
	}
	// Đăng ký trước khi dựng cụm nên chạy sau cùng: lúc đó mọi tiến trình đã tắt và log đã trọn.
	t.Cleanup(func() {
		if !t.Failed() {
			_ = os.RemoveAll(run.logs)
			return
		}
		// Lỗi của lần kiểm tự nêu điểm của đợt hỏng. Lỗi giữa chừng một điểm (ai đó tự thoát, không bật lại
		// được) thì điểm đang chạy là chỗ để thử lại.
		t.Logf("log của mọi tiến trình: %s\nlượt dừng khi đang ở điểm %d; lỗi ở trên không nêu điểm nào thì chạy lại: make chaos SEED=%d FROM=%d POINTS=1",
			run.logs, run.at, seed, run.at)
	})

	started := time.Now()
	for n := from; n < from+points; n++ {
		run.at = n
		run.point(t, chaosStepAt(run.seed, n))
		if done := n - from + 1; done%chaosCheckEvery == 0 || done == points {
			run.check(t)
			if t.Failed() {
				t.FailNow()
			}
			t.Logf("đã kiểm %d/%d điểm sau %s: %d chết đúng gói, %d giết theo đồng hồ",
				done, points, time.Since(started).Round(time.Second), run.byPacket, run.byClock)
		}
	}
	// Không lần nào chết đúng gói nghĩa là bộ đếm hỏng và lượt này chỉ giết theo đồng hồ.
	if points >= chaosCheckEvery && run.byPacket == 0 {
		t.Errorf("không tiến trình nào chết đúng gói trong %d điểm: bộ đếm gói không chạy", points)
	}
}

// cluster trả cụm mà target thuộc về, dựng ở lần cần đầu tiên để chạy lại một điểm không phải dựng cả hai.
func (r *chaosRun) cluster(t *testing.T, target string) *cluster {
	t.Helper()
	slot := &r.five
	start := startCluster
	if target == "all" {
		slot, start = &r.one, func(t *testing.T, in *install, _ ...string) *cluster { return startAllInOne(t, in) }
	}
	if *slot == nil {
		in := killableInstall(t)
		in.quiet = true
		c := start(t, in)
		*slot, r.sent[c] = c, map[int]wave{}
		// Đăng ký sau khi dựng nên chạy trước lúc các tiến trình bị đóng.
		t.Cleanup(func() {
			if !t.Failed() {
				return
			}
			for name, p := range map[string]*child{"ingest": c.ingest, "normalizer": c.normalizer, "sink": c.sink, "jobs": c.jobs, "api": c.api} {
				r.keep(t, fmt.Sprintf("cuoi-%t-%s.log", c.single, name), p)
			}
		})
	}
	return *slot
}

// keep ghi log của p vào thư mục log của lượt.
func (r *chaosRun) keep(t *testing.T, name string, p *child) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(r.logs, name), []byte(p.out.String()), 0o600); err != nil {
		t.Errorf("ghi log: %v", err)
	}
}

// alive đòi mọi tiến trình của c còn sống: bộ giết chỉ được giết đúng một tiến trình, ai khác chết là
// lỗi của sản phẩm.
func (r *chaosRun) alive(t *testing.T, c *cluster) {
	t.Helper()
	for name, p := range map[string]*child{"ingest": c.ingest, "normalizer": c.normalizer, "sink": c.sink, "jobs": c.jobs, "api": c.api} {
		select {
		case <-p.done:
			t.Fatalf("%s tự thoát (%v) mà không ai giết:\n%s", name, p.err, tail(p.out.String(), 40))
		default:
		}
	}
}

// parts chia một đợt thành các lô gửi riêng, mỗi lô một mã riêng, giữ đúng byte khi gửi lại.
func (w wave) parts(n int) []wave {
	size := max(len(w.lines)/n, 1)
	var out []wave
	for i := 0; i < len(w.lines); i += size {
		out = append(out, wave{ip: w.ip, batch: fmt.Sprintf("%s-%d", w.batch, i), lines: w.lines[i:min(i+size, len(w.lines))]})
	}
	return out
}

// point chạy một điểm: đặt, gửi một đợt rải suốt khoảng chờ, chờ tiến trình chết (quá hạn thì giết), bật
// lại, rồi gửi lại những lô chưa được 200.
func (r *chaosRun) point(t *testing.T, step chaosStep) {
	t.Helper()
	c := r.cluster(t, step.target)
	r.alive(t, c)
	victim := c.process(step.target)
	// jobs chỉ có việc khi luật hay đối soát tới hạn; kéo lịch để cú giết rơi vào giữa các lần chạy thật.
	busyJobs := step.target == "jobs" || step.target == "all"
	if busyJobs {
		c.in.dropPart(t, c.reader.rows)
		c.reconcileDue(t)
	}
	victim.arm(t, afterPrefix+strconv.Itoa(step.k))
	deadline := time.After(step.window)

	w := chaosWave(step.n)
	var unsent []wave
	parts := w.parts(chaosBatches)
	pace := time.NewTicker(max(step.window/chaosBatches, time.Millisecond))
	defer pace.Stop()
	for waiting := true; waiting; {
		if len(parts) > 0 {
			if busyJobs {
				c.runDue(t)
			}
			if status, err := c.post(t, parts[0]); err != nil || status != http.StatusOK {
				unsent = append(unsent, parts[0])
			}
			parts = parts[1:]
		}
		select {
		case <-victim.done:
			waiting = false
		case <-deadline:
			waiting = false
		case <-pace.C:
		}
	}
	r.reap(t, victim, step)
	c.restart(t, step.target)
	for _, p := range append(unsent, parts...) { // parts còn lại: tiến trình chết trước khi gửi hết
		c.mustPost(t, p)
	}
	r.sent[c][step.n] = w
}

// reap lấy xác của tiến trình bị giết: nó đã tự chết ở gói k, hay còn sống và bị giết theo đồng hồ. Kết
// thúc bằng bất cứ cách nào khác SIGKILL (panic, lỗi) là hỏng.
func (r *chaosRun) reap(t *testing.T, victim *child, step chaosStep) {
	t.Helper()
	_ = victim.proc.Kill() // đã chết rồi thì lỗi "process already finished", không sao
	<-victim.done
	victim.gone = true
	r.keep(t, fmt.Sprintf("%05d-%s.log", step.n, step.target), victim)
	var exit *exec.ExitError
	if !errors.As(victim.err, &exit) {
		t.Fatalf("điểm %d: %s kết thúc với %v, muốn SIGKILL:\n%s", step.n, step.target, victim.err, tail(victim.out.String(), 40))
	}
	if status, ok := exit.Sys().(syscall.WaitStatus); !ok || status.Signal() != syscall.SIGKILL {
		t.Fatalf("điểm %d: %s tự thoát với %v:\n%s", step.n, step.target, victim.err, tail(victim.out.String(), 40))
	}
	if strings.Contains(victim.out.String(), "\n"+killMarker+afterPrefix) {
		r.byPacket++
	} else {
		r.byClock++
	}
}

// chaosWave là đợt của điểm n: địa chỉ suy từ n, nên một đợt hỏng chỉ thẳng ra điểm đã gửi nó.
func chaosWave(n int) wave {
	w := newWave(1)
	ip := fmt.Sprintf("10.%d.%d.%d", 1+n>>16, n>>8&255, n&255)
	for i := range w.lines {
		w.lines[i] = strings.Replace(w.lines[i], "from "+w.ip+" port", "from "+ip+" port", 1)
	}
	w.ip = ip
	return w
}

// check chờ mỗi cụm đứng yên rồi kiểm mọi đợt đã gửi từ đầu lượt: cả đợt của những điểm trước, vì một
// lần chạy lại muộn có thể sinh bản trùng của cảnh báo cũ.
func (r *chaosRun) check(t *testing.T) {
	t.Helper()
	for c, waves := range r.sent {
		r.alive(t, c)
		c.settle(t)
		sent := 0
		for _, w := range waves {
			sent += len(w.lines)
		}
		c.refilled(t, sent)
		c.settle(t) // luật còn phải chạy trên những dòng vừa bù
		stored := map[string]bool{}
		for _, line := range c.reader.rows(t, "SELECT DISTINCT raw_data FROM events") {
			stored[line] = true
		}
		unique := map[string]int{}
		for _, row := range c.reader.rows(t,
			"SELECT concat(extract(raw_data, 'from ([0-9.]+) port'), ' ', toString(uniqExact(event_id))) FROM events GROUP BY extract(raw_data, 'from ([0-9.]+) port')") {
			ip, count, _ := strings.Cut(row, " ")
			unique[ip], _ = strconv.Atoi(count)
		}
		alerts := c.alertCounts(t)
		failures := 0
		for n, w := range waves {
			missing := 0
			for _, line := range w.lines {
				if !stored[line] {
					missing++
				}
			}
			got := alerts[w.ip]
			if missing == 0 && len(got) == 1 && got[0] == len(w.lines) && unique[w.ip] == len(w.lines) {
				continue
			}
			t.Errorf("điểm %d (%s): %d/%d dòng đã nhận 200 không có trong kho; cảnh báo đếm %v, kho có %d sự kiện, muốn một cảnh báo đếm %d\nmake chaos SEED=%d FROM=%d POINTS=1",
				n, chaosStepAt(r.seed, n).target, missing, len(w.lines), got, unique[w.ip], len(w.lines), r.seed, n)
			if failures++; failures == 5 {
				break
			}
		}
		if len(alerts) > len(waves) {
			t.Errorf("có cảnh báo cho %d địa chỉ, chỉ gửi %d đợt", len(alerts), len(waves))
		}
	}
}

// alertCounts đọc số đếm của mọi cảnh báo, gom theo địa chỉ, thẳng từ PostgreSQL: API trả từng trang,
// và cửa đó đã được các bài khác đi qua.
func (c *cluster) alertCounts(t *testing.T) map[string][]int {
	t.Helper()
	out := map[string][]int{}
	c.database(t, func(ctx context.Context, conn *pgx.Conn) error {
		rows, err := conn.Query(ctx, `SELECT entity_values[1], event_count FROM siem.alerts`)
		if err != nil {
			return err
		}
		var ip string
		var count int
		_, err = pgx.ForEachRow(rows, []any{&ip, &count}, func() error {
			out[ip] = append(out[ip], count)
			return nil
		})
		return err
	})
	return out
}
