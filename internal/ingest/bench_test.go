package ingest

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/duongbui234/siem-go/internal/ingest/identity"
	"github.com/duongbui234/siem-go/internal/ingest/publish"
)

// ackingKafka đứng thay producer trong benchmark: xác nhận ngay và không giữ gì, để số đo là phần
// việc của cửa HTTP chứ không phải của Kafka giả.
type ackingKafka struct{}

// Produce thoả publish.Sender; cửa HTTP không gọi nó.
func (ackingKafka) Produce(_ context.Context, rec *kgo.Record, done func(*kgo.Record, error)) {
	done(rec, nil)
}

// TryProduce xác nhận bản ghi ngay trên goroutine của người gọi.
func (ackingKafka) TryProduce(rec *kgo.Record, done func(*kgo.Record, error)) { done(rec, nil) }

// droppedLog nhận rồi bỏ dòng log. Không dùng slog.DiscardHandler: handler đó bỏ qua cả việc dựng
// JSON, trong khi cửa thật trả chi phí ấy ở mỗi lô.
type droppedLog struct{}

// Write thoả io.Writer.
func (droppedLog) Write(p []byte) (int, error) { return len(p), nil }

// BenchmarkIngest là mốc đầu của F-05 cho cửa HTTP: một yêu cầu POST /ingest từ lúc vào handler tới
// lúc ghi xong 200, gồm xác thực, giữ chỗ, đọc thân, tách dòng, dựng phong bì, event_id, mã hoá
// protobuf và một dòng log JSON. Không gồm TLS, HTTP trên dây và Kafka. Dòng dài 310 byte, đúng tải
// thiết kế của lab.
func BenchmarkIngest(b *testing.B) {
	const lineBytes = 310
	line := "<86>1 2026-12-24T09:00:00.000000Z bastion sshd 2211 - - Failed password for root from 45.9.1.2 port 4022 ssh2 "
	line += strings.Repeat("x", lineBytes-len(line)-1) + "\n"

	for _, lines := range []int{1, 100, 1000} {
		b.Run("lines="+strconv.Itoa(lines), func(b *testing.B) {
			pub, err := publish.New(ackingKafka{}, "ingest.raw", publish.Limits{}, prometheus.NewRegistry())
			if err != nil {
				b.Fatal(err)
			}
			dir := &tokenDirectory{}
			dir.set(bastionToken, "bastion", identity.Known)
			door := &httpDoor{
				log:       slog.New(slog.NewJSONHandler(droppedLog{}, nil)),
				install:   testInstall,
				gatewayID: "gw-1",
				dir:       dir,
				pub:       pub,
				queue:     &fakeQueue{},
				m:         newMetrics(),
				stop:      context.Background(),
				fail:      func(error) {},
			}
			body := []byte(strings.Repeat(line, lines))
			req := httptest.NewRequestWithContext(b.Context(), http.MethodPost, ingestPath, http.NoBody)
			req.Header.Set("Authorization", "Bearer "+bastionToken)
			req.Header.Set("Idempotency-Key", "bench")
			reader := bytes.NewReader(body)
			req.Body, req.ContentLength = io.NopCloser(reader), int64(len(body))

			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for b.Loop() {
				reader.Reset(body)
				w := httptest.NewRecorder()
				door.ServeHTTP(w, req)
				if w.Code != http.StatusOK {
					b.Fatalf("status = %d %s", w.Code, w.Body.String())
				}
			}
			b.ReportMetric(float64(lines)*float64(b.N)/b.Elapsed().Seconds(), "events/s")
		})
	}
}

// BenchmarkIngestGzip là BenchmarkIngest với thân nén: thêm việc giữ chỗ cho thân giải nén, giải nén bằng reader dùng
// lại và trả phần thừa. Số byte mỗi giây tính trên thân ĐÃ giải, để so thẳng được với đường không nén. Log lặp nhiều
// nên nén gọn hơn log thật; số này là mốc hồi quy, không phải thông lượng dự kiến.
func BenchmarkIngestGzip(b *testing.B) {
	line := "<86>1 2026-12-24T09:00:00.000000Z bastion sshd 2211 - - Failed password for root from 45.9.1.2 port 4022 ssh2 "
	line += strings.Repeat("x", 310-len(line)-1) + "\n"

	for _, lines := range []int{100, 1000} {
		b.Run("lines="+strconv.Itoa(lines), func(b *testing.B) {
			pub, err := publish.New(ackingKafka{}, "ingest.raw", publish.Limits{}, prometheus.NewRegistry())
			if err != nil {
				b.Fatal(err)
			}
			dir := &tokenDirectory{}
			dir.set(bastionToken, "bastion", identity.Known)
			door := &httpDoor{
				log: slog.New(slog.NewJSONHandler(droppedLog{}, nil)), install: testInstall, gatewayID: "gw-1",
				dir: dir, pub: pub, queue: &fakeQueue{}, m: newMetrics(),
				stop: context.Background(), fail: func(error) {},
			}
			plain := strings.Repeat(line, lines)
			body := gzipped(b, []byte(plain))
			req := httptest.NewRequestWithContext(b.Context(), http.MethodPost, ingestPath, http.NoBody)
			req.Header.Set("Authorization", "Bearer "+bastionToken)
			req.Header.Set("Idempotency-Key", "bench")
			req.Header.Set("Content-Encoding", "gzip")
			reader := bytes.NewReader(body)
			req.Body, req.ContentLength = io.NopCloser(reader), int64(len(body))

			b.SetBytes(int64(len(plain)))
			b.ReportAllocs()
			for b.Loop() {
				reader.Reset(body)
				w := httptest.NewRecorder()
				door.ServeHTTP(w, req)
				if w.Code != http.StatusOK {
					b.Fatalf("status = %d %s", w.Code, w.Body.String())
				}
			}
			b.ReportMetric(float64(lines)*float64(b.N)/b.Elapsed().Seconds(), "events/s")
		})
	}
}
