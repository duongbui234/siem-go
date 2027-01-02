//go:build integration && e2e

package e2e_test

import (
	"fmt"
	"net/http"
	"testing"
	"time"
)

// TestE2E_RestartIngestPostgresDown_INV15: PostgreSQL chết với cả ba ingest, rồi một bản bị giết và bật lại trong lúc đó. Bản
// bật lại lấy nguồn, hạn mức và số bản từ state_dir, nên /readyz 200, nhận log của mọi nguồn, và vẫn chỉ cho nguồn ồn đúng một
// phần ba hạn mức, suốt thời gian PostgreSQL chết (1 phút, hay E2E_DOWNTIME). PostgreSQL sống lại thì mọi lần chạm trong quãng
// đó vào kho.
func TestE2E_RestartIngestPostgresDown_INV15(t *testing.T) {
	t.Parallel()
	const limit = 100_000
	down := downtime(t)
	in := newInstall(t)
	noisyToken, quietToken := in.source(t, "on-ao", limit), in.source(t, "yen", 0)
	ps, start := in.threeIngest(t)
	for _, p := range ps {
		p.tell(t, "cut postgres")
	}
	ps[2].kill(t)
	ps[2] = start(2, cutEnv+"=postgres") // startChild đòi /readyz 200

	client := in.httpsClient(t, 16)
	var noisy, quiet []*flood
	for i, p := range ps {
		p.waitAccepting(t, client, in.token, fmt.Sprintf("thu-%d", i))
		quiet = append(quiet, startFlood(t, client, p, quietToken, fmt.Sprintf("yen-%d", i), sshdLines(2000), 500*time.Millisecond))
		noisy = append(noisy, startFlood(t, client, p, noisyToken, fmt.Sprintf("on-%d", i), sshdLines(10_000), 20*time.Millisecond))
	}
	bucketsEmpty(t, noisy)
	for begin := time.Now(); time.Since(begin) < down; {
		got, offered := rates(noisy, 20*time.Second)
		t.Logf("PostgreSQL chết %s: gửi %.1f lần hạn mức; nhận %.0f byte/giây, từng bản %.0f",
			time.Since(begin).Round(time.Second), offered/limit, sum(got), got)
		for i, rate := range got {
			if !near(rate, limit/3.0, 0.1) {
				t.Errorf("ingest %d nhận %.0f byte/giây, muốn %d ± 10%%", i, rate, limit/3)
			}
		}
		for i, p := range ps {
			if code, _ := httpGet(t, "http://"+p.admin+"/readyz"); code != http.StatusOK {
				t.Errorf("/readyz của ingest %d = %d khi chỉ PostgreSQL chết", i, code)
			}
			if n := p.liveCount(t, "ingest"); n != 3 {
				t.Errorf("ingest %d đếm %d bản, muốn giữ 3", i, n)
			}
		}
	}
	for i, f := range quiet {
		f.end()
		f.onlyOK(t, fmt.Sprintf("nguồn yên vào ingest %d", i))
	}
	var refused int64
	for _, f := range noisy {
		f.end()
		refused += f.count(http.StatusTooManyRequests)
	}
	for _, p := range ps {
		p.tell(t, "restore postgres")
	}
	var saved int64
	eventually(t, fmt.Sprintf("%d lần chạm hạn mức vào PostgreSQL", refused), time.Minute, func() bool {
		in.sql(t, "SELECT coalesce(sum(hits), 0)::bigint FROM siem.quota_hits WHERE source_id = 'on-ao' AND door = 'http'", &saved)
		return saved >= refused
	})
	t.Logf("người gửi thấy %d lần 429, PostgreSQL có %d", refused, saved)
	if saved > refused+int64(len(noisy)) { // mỗi đợt có thể bỏ dở một yêu cầu lúc dừng
		t.Errorf("PostgreSQL có %d lần chạm, nhiều hơn %d lần người gửi thấy", saved, refused)
	}
}
