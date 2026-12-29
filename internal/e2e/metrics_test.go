//go:build integration && e2e

package e2e_test

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestE2E_MetricsWhileKafkaDown_INV06: Kafka dừng thì /metrics vẫn phải trả lời sớm hơn nhiều so với hạn scrape mặc định
// của Prometheus (10 giây): đó đúng là lúc người trực cần số nhất. Một tiến trình chạy mọi target nên mọi số đo đọc Kafka
// lúc scrape đều nằm trong một lần trả lời.
//
// Bài không gửi gì: nhóm đọc topic cảnh báo chưa từng hỏi được Kafka câu nào về dữ liệu, nên lúc bị cắt nó thử lại cho
// tới hết hạn thay vì lỗi ngay. Đó là trường hợp chậm nhất, và đã làm bài collector đỏ trên CI ngày 30/12/2026.
func TestE2E_MetricsWhileKafkaDown_INV06(t *testing.T) {
	in := door(t)
	siem := startAllInOne(t, in)
	all := siem.ingest

	all.tell(t, "cut kafka")
	// Đủ lâu để mọi client thấy kết nối cũ đã hỏng và đang ở đường thử lại.
	time.Sleep(10 * time.Second)
	client := &http.Client{Timeout: 4 * time.Second}
	for range 3 {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+all.admin+"/metrics", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		since := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("/metrics không trả lời trong %s khi Kafka dừng: %v", client.Timeout, err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("/metrics = %d, %v", resp.StatusCode, err)
		}
		t.Logf("/metrics trả lời sau %s", time.Since(since).Round(time.Millisecond))
		// Số đo không đọc Kafka phải vẫn còn.
		if !strings.Contains(string(body), "siem_queue_stopped") {
			t.Error("thiếu số đo của hàng đợi")
		}
	}
	all.tell(t, "restore kafka")
}
