//go:build integration

package e2e_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// Hạn mức theo nguồn ở cửa HTTP (ADR-0068, LLD 15b). Seam: ba tiến trình ingest thật, gửi qua HTTPS thật, Kafka và PostgreSQL
// của lab. Phép tính của thùng có bài riêng ở internal/ingest/quota; ở đây thử những gì chỉ có khi nhiều tiến trình cùng chia
// một con số.

// flood là một đợt gửi liên tục của một nguồn vào một cửa, và những câu trả lời nó nhận.
type flood struct {
	stop context.CancelFunc
	done chan struct{}
	size int64 // byte của một lô

	mu      sync.Mutex
	status  map[int]int
	slowest time.Duration
	err     error // lỗi mạng đầu tiên, trừ lỗi do chính stop
}

// startFlood gửi body vào cửa của c bằng token, mỗi every một lô mã khác nhau, không đợi Retry-After: đó là nguồn không biết
// điều. Dừng khi stop được gọi hay bài xong.
func startFlood(t *testing.T, client *http.Client, c *child, token, name string, body []byte, every time.Duration) *flood {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	f := &flood{stop: cancel, done: make(chan struct{}), size: int64(len(body)), status: map[int]int{}}
	url := "https://" + c.http + "/ingest"
	go func() {
		defer close(f.done)
		tick := time.NewTicker(every)
		defer tick.Stop()
		for n := 0; ; n++ {
			a, err := postBatch(ctx, client, url, token, fmt.Sprintf("%s-%d", name, n), body)
			if ctx.Err() != nil {
				return
			}
			f.mu.Lock()
			switch {
			case err != nil && f.err == nil:
				f.err = err
			case err == nil:
				f.status[a.status]++
				f.slowest = max(f.slowest, a.took)
			}
			f.mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	t.Cleanup(f.end)
	return f
}

// end dừng đợt gửi và chờ nó dừng hẳn; gọi nhiều lần được.
func (f *flood) end() {
	f.stop()
	<-f.done
}

// count trả số câu trả lời có mã status tới lúc này.
func (f *flood) count(status int) int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return int64(f.status[status])
}

// onlyOK đòi đợt gửi này chưa từng nhận gì khác 200.
func (f *flood) onlyOK(t *testing.T, who string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil || len(f.status) != 1 || f.status[http.StatusOK] == 0 {
		t.Errorf("%s: câu trả lời %v, lỗi %v; muốn toàn 200", who, f.status, f.err)
	}
}

// rates đo trong d: mỗi đợt gửi được nhận bao nhiêu byte mỗi giây, và tất cả cộng lại đã thử gửi bao nhiêu byte mỗi giây.
func rates(floods []*flood, d time.Duration) (accepted []float64, offered float64) {
	// total là số lô được nhận, và số lô đã gửi, của một đợt.
	total := func(f *flood) (ok, sent int64) {
		return f.count(http.StatusOK), f.count(http.StatusOK) + f.count(http.StatusTooManyRequests)
	}
	start := time.Now()
	before := make([][2]int64, len(floods))
	for i, f := range floods {
		before[i][0], before[i][1] = total(f)
	}
	time.Sleep(d)
	took := time.Since(start).Seconds()
	for i, f := range floods {
		ok, sent := total(f)
		accepted = append(accepted, float64((ok-before[i][0])*f.size)/took)
		offered += float64((sent-before[i][1])*f.size) / took
	}
	return accepted, offered
}

// sum cộng các số.
func sum(list []float64) (total float64) {
	for _, v := range list {
		total += v
	}
	return total
}

// near báo got có cách want không quá phần ratio của want.
func near(got, want, ratio float64) bool { return got >= want*(1-ratio) && got <= want*(1+ratio) }

// sshdLines dựng một lô dài khoảng size byte gồm các dòng sshd đăng nhập hỏng.
func sshdLines(size int) []byte {
	line := fmt.Sprintf("<86>1 %s web01 sshd 1 - - Failed password for root from 45.9.1.2 port 4022 ssh2\n", time.Now().UTC().Format(time.RFC3339))
	return bytes.Repeat([]byte(line), max(1, size/len(line)))
}

// bucketsEmpty chờ tới khi mọi đợt gửi đã nhận ít nhất một 429 rồi thêm một giây, tức phần để dành trong thùng đã hết và từ đây tốc
// độ nhận đúng bằng hạn mức.
func bucketsEmpty(t *testing.T, floods []*flood) {
	t.Helper()
	eventually(t, "nguồn ồn dùng hết phần để dành ở mọi bản", time.Minute, func() bool {
		for _, f := range floods {
			if f.count(http.StatusTooManyRequests) == 0 {
				return false
			}
		}
		return true
	})
	time.Sleep(time.Second)
}

// threeIngest chạy ba tiến trình ingest, mỗi bản một state_dir, và chờ chúng đếm đủ nhau. Trả thêm hàm bật lại bản thứ i trên
// đúng state_dir của nó.
func (in *install) threeIngest(t *testing.T) (ps []*child, start func(i int, env ...string) *child) {
	t.Helper()
	dirs := []string{t.TempDir(), t.TempDir(), t.TempDir()}
	start = func(i int, env ...string) *child {
		return in.startChild(t, "ingest", append([]string{"SIEM_STATE_DIR=" + dirs[i]}, env...)...)
	}
	ps = []*child{start(0), start(1), start(2)}
	eventually(t, "ba ingest đếm đủ nhau", 20*time.Second, func() bool {
		for _, p := range ps {
			if p.liveCount(t, "ingest") != 3 {
				return false
			}
		}
		return true
	})
	return ps, start
}

// source tạo nguồn id với hạn mức limit byte mỗi giây (0 là để hạn mức có sẵn) và trả token của nó.
func (in *install) source(t *testing.T, id string, limit int) string {
	t.Helper()
	in.siemctl(t, "source", "create", id, "-parser", "sshd")
	if limit > 0 {
		in.siemctl(t, "source", "limit", id, fmt.Sprint(limit))
	}
	token, _ := in.siemctl(t, "token", "create", id)
	return token
}

// TestIngest_NoisySourceThreeIngest_T03: một nguồn gửi vào cả ba ingest gấp khoảng hai mươi lần hạn mức của nó. Tổng được nhận đúng
// bằng hạn mức, trước và sau khi một ingest bị giết (hai bản còn lại nhận phần của bản đã chết), và năm nguồn khác gửi cùng
// lúc vào cùng các cửa không nhận câu trả lời nào ngoài 200.
func TestIngest_NoisySourceThreeIngest_T03(t *testing.T) {
	t.Parallel()
	const limit, size, window = 300_000, 25_000, 20 * time.Second
	in := newInstall(t)
	noisyToken := in.source(t, "on-ao", limit)
	quietTokens := make([]string, 5)
	for i := range quietTokens {
		quietTokens[i] = in.source(t, fmt.Sprintf("yen-%d", i), 0)
	}
	ps, _ := in.threeIngest(t)
	client := in.httpsClient(t, 16)
	for i, p := range ps {
		p.waitAccepting(t, client, in.token, fmt.Sprintf("thu-%d", i))
	}

	var noisy []*flood
	quiet := map[string]*flood{}
	for i, p := range ps {
		for s, token := range quietTokens {
			quiet[fmt.Sprintf("yen-%d vào ingest %d", s, i)] = startFlood(t, client, p, token, fmt.Sprintf("yen-%d", i), sshdLines(2000), 200*time.Millisecond)
		}
		// 25 KB mỗi 10 ms vào mỗi cửa là 7,5 MB mỗi giây. Nhắm hai mươi lăm lần để máy bận vẫn gửi được khoảng hai mươi.
		noisy = append(noisy, startFlood(t, client, p, noisyToken, fmt.Sprintf("on-%d", i), sshdLines(size), 10*time.Millisecond))
	}
	bucketsEmpty(t, noisy)
	got, offered := rates(noisy, window)
	t.Logf("ba ingest: gửi %.1f lần hạn mức; nhận %.0f byte/giây (từng bản %.0f), hạn mức %d", offered/limit, sum(got), got, limit)
	if offered < 10*limit {
		t.Errorf("chỉ gửi được %.1f lần hạn mức: máy quá bận, bài không thử được nguồn ồn", offered/limit)
	}
	if !near(sum(got), limit, 0.1) {
		t.Errorf("ba ingest nhận %.0f byte/giây, muốn %d ± 10%%", sum(got), limit)
	}

	noisy[2].end()
	for s := range quietTokens {
		quiet[fmt.Sprintf("yen-%d vào ingest 2", s)].end()
	}
	ps[2].kill(t)
	killed := time.Now()
	eventually(t, "hai bản còn lại đếm 2", 30*time.Second, func() bool {
		return ps[0].liveCount(t, "ingest") == 2 && ps[1].liveCount(t, "ingest") == 2
	})
	t.Logf("hai bản còn lại đếm 2 sau %s", time.Since(killed).Round(100*time.Millisecond))
	got, _ = rates(noisy[:2], window)
	t.Logf("còn hai ingest: nhận %.0f byte/giây (từng bản %.0f)", sum(got), got)
	if !near(sum(got), limit, 0.1) {
		t.Errorf("hai ingest nhận %.0f byte/giây, muốn %d ± 10%%: phần của bản đã chết phải được chia lại", sum(got), limit)
	}

	var slowest time.Duration
	for who, f := range quiet {
		f.end()
		f.onlyOK(t, who)
		slowest = max(slowest, f.slowest)
	}
	t.Logf("nguồn yên: câu trả lời chậm nhất %s", slowest.Round(time.Millisecond))
}

// TestSourceLimit_TakesEffect: `siemctl source limit` có hiệu lực ở cả ba ingest trong 10 giây và để lại một dòng kiểm toán. Mỗi
// cửa được đẩy vào nợ gần một phút ở hạn mức thấp nhất, rồi hạn mức được nâng: cửa nào nhận lại trong 10 giây thì chỉ có thể
// vì đã dùng số mới.
func TestSourceLimit_TakesEffect(t *testing.T) {
	t.Parallel()
	in := newInstall(t)
	token := in.source(t, "fw-1", 100_000)
	ps, _ := in.threeIngest(t)
	client := in.httpsClient(t, 4)
	// 2.000 dòng, mỗi dòng 1.000 byte: một lô chỉ được 10.000 dòng, nên lô to phải gồm dòng dài.
	big := bytes.Repeat([]byte("<86>1 - fw-1 kernel - - - "+strings.Repeat("x", 973)+"\n"), 2000)
	for i, p := range ps {
		p.waitAccepting(t, client, in.token, fmt.Sprintf("thu-%d", i))
		for n := 0; ; n++ {
			a, err := postBatch(t.Context(), client, "https://"+p.http+"/ingest", token, fmt.Sprintf("no-%d-%d", i, n), big)
			if err != nil {
				t.Fatal(err)
			}
			if a.status == http.StatusTooManyRequests {
				if a.retryAfter < 30 {
					t.Fatalf("ingest %d: Retry-After %d giây, muốn nợ dài hơn hẳn 10 giây", i, a.retryAfter)
				}
				break
			}
			if a.status != http.StatusOK || n == 10 {
				t.Fatalf("ingest %d, lô %d: HTTP %d; muốn nhận vài lô rồi 429", i, n, a.status)
			}
		}
	}

	_, note := in.siemctl(t, "source", "limit", "fw-1", "1000000000")
	begin := time.Now()
	if !strings.Contains(note, "in effect within 10 seconds") {
		t.Errorf("siemctl nói %q", note)
	}
	open := make([]time.Duration, len(ps))
	eventually(t, "cả ba ingest dùng hạn mức mới", 30*time.Second, func() bool {
		all := true
		for i, p := range ps {
			if open[i] > 0 {
				continue
			}
			a, err := postBatch(t.Context(), client, "https://"+p.http+"/ingest", token, fmt.Sprintf("moi-%d-%d", i, time.Now().UnixNano()), sshdLines(100))
			if err != nil {
				t.Fatal(err)
			}
			if a.status == http.StatusOK {
				open[i] = time.Since(begin)
			}
			all = all && open[i] > 0
		}
		return all
	})
	t.Logf("từng ingest dùng hạn mức mới sau %v", open)
	for i, took := range open {
		if took > 10*time.Second {
			t.Errorf("ingest %d: hạn mức mới có hiệu lực sau %s, muốn trong 10 giây", i, took)
		}
	}
	var lines int
	in.sql(t, `SELECT count(*) FROM siem.audit_log WHERE action = 'source.update' AND object = 'fw-1' AND result = 'ok'
		AND detail::jsonb = '{"max_bytes_per_second": 1000000000}'::jsonb`, &lines)
	if lines != 1 {
		t.Errorf("lần nâng hạn mức để lại %d dòng kiểm toán, muốn 1", lines)
	}
}
