//go:build integration

package ingest_test

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// TestIngest_ShutdownWhileKafkaStalled_INV01: gateway bị bảo tắt trong lúc nhiều lô đang chờ một Kafka đã nghẽn. Không lô nào
// được trả 200, kể cả 200 rỗng mà net/http tự gửi khi handler về tay không; mọi câu trả lời là 503 trong hạn chờ Kafka. Run
// trả lỗi nêu đúng số bản ghi còn lại, sau hạn đẩy hàng đợi chứ không lâu hơn.
func TestIngest_ShutdownWhileKafkaStalled_INV01(t *testing.T) {
	t.Parallel()
	const (
		token   = "sgo_token-cua-bai-tat" //nolint:gosec // G101: token bịa của bài thử
		batches = 6
		lines   = 5
		// flushLimit là drainTimeout của gateway: hai cửa và producer chỉ có ngần này để xong.
		flushLimit = 18 * time.Second
	)
	kafka := testkit.NewDialer(t)
	gw := startGateway(t, testkit.NewPKI(t), options{topic: testkit.Topic(t, 3), kafka: kafka})
	t.Cleanup(kafka.Restore) // chạy trước khi đóng producer: bài hỏng giữa chừng thì producer vẫn đóng được
	gw.dir.addToken(token, "bastion")
	if code, body := gw.postIngest(t, token, "warmup", []byte("một\n")); code != http.StatusOK {
		t.Fatalf("lô thử: %d %s", code, body)
	}

	kafka.Stall()
	codes := make([]int, batches)
	var wg sync.WaitGroup
	for i := range codes {
		wg.Go(func() {
			codes[i], _ = gw.postIngest(t, token, fmt.Sprintf("stalled-%d", i), []byte(strings.Repeat("x\n", lines)))
		})
	}
	waitFor(t, "mọi lô nằm trong hàng đợi", func() bool {
		records, _ := gw.Pending()
		return records == batches*lines
	})
	start := time.Now()
	gw.stop()
	wg.Wait()
	for i, code := range codes {
		if code != http.StatusServiceUnavailable {
			t.Errorf("lô %d: mã %d khi Kafka chưa xác nhận, muốn 503", i, code)
		}
	}
	err := gw.waitExit(t, flushLimit+5*time.Second)
	if took := time.Since(start); took < flushLimit-time.Second || took > flushLimit+2*time.Second {
		t.Errorf("Run trả về sau %v, muốn khoảng %v", took, flushLimit)
	}
	want := fmt.Sprintf("drain ingest queue: %d records (", batches*lines)
	if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "not confirmed by kafka") {
		t.Errorf("Run = %v, muốn lỗi chứa %q", err, want)
	}
}
