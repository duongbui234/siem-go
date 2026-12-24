//go:build integration

package e2e_test

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestSnapshot_RevokeWithin10s_INV09 (bài thoát 7 của giai đoạn 1): ba tiến trình ingest trên cùng
// một PostgreSQL, mỗi tiến trình giữ bản chụp riêng. Sau `siemctl token revoke`, cả ba trả 401 cho
// token đó trong 10 giây thời gian thật, và không tiến trình nào nhận lại nó.
func TestSnapshot_RevokeWithin10s_INV09(t *testing.T) {
	t.Parallel()
	const limit = 10 * time.Second
	in := newInstall(t)
	token, created := in.siemctl(t, "token", "create", "web-01")
	id := strings.Fields(created)[1] // "token <mã> of source web-01 created; …"

	nodes := make([]*child, 3)
	for i := range nodes {
		// state_dir riêng: ba tiến trình không được chia bản chụp qua đĩa, như ba máy thật.
		nodes[i] = in.startChild(t, "ingest", "SIEM_STATE_DIR="+t.TempDir())
	}
	client := in.httpsClient(t, 1)
	send := func(node, attempt int) int {
		body := fmt.Appendf(nil, "<86>1 %s web01 sshd 1 - - Failed password for root from 45.9.1.2 port %d ssh2\n",
			time.Now().UTC().Format(time.RFC3339Nano), 40000+attempt)
		a, err := postBatch(t.Context(), client, "https://"+nodes[node].http+"/ingest", token, fmt.Sprintf("r-%d-%d", node, attempt), body)
		if err != nil {
			t.Errorf("tiến trình %d: %v", node, err)
			return 0
		}
		return a.status
	}
	for i, node := range nodes {
		node.waitAccepting(t, client, token, fmt.Sprintf("warmup-%d", i))
	}

	revoked := time.Now() // đo từ trước khi lệnh chạy: mốc khắt khe hơn
	in.siemctl(t, "token", "revoke", id)
	var wg sync.WaitGroup
	took := make([]time.Duration, len(nodes))
	for i := range nodes {
		wg.Go(func() {
			for attempt := 1; ; attempt++ {
				code := send(i, attempt)
				switch {
				case code == http.StatusUnauthorized:
					took[i] = time.Since(revoked)
					return
				case code != http.StatusOK || time.Since(revoked) > limit:
					t.Errorf("tiến trình %d trả %d sau %v thu hồi, muốn 401 trong %v", i, code, time.Since(revoked), limit)
					return
				}
				time.Sleep(200 * time.Millisecond)
			}
		})
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	t.Logf("ba tiến trình trả 401 sau %v", took)
	for i := range nodes {
		if code := send(i, -1); code != http.StatusUnauthorized {
			t.Errorf("tiến trình %d trả %d sau khi đã từng trả 401", i, code)
		}
	}
}
