package ingest

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/types/known/timestamppb"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ingest/publish"
	"github.com/duongbui234/siem-go/internal/platform/health"
)

// hungKafka nhận bản ghi và không trả lời cho tới khi bài gọi answer: Kafka nghẽn, nhìn từ phía
// người ghi.
type hungKafka struct {
	done []func()
}

// Produce giữ lại lời gọi done. Chỉ bài và Publisher gọi, lần lượt, nên không cần khoá.
func (k *hungKafka) Produce(_ context.Context, rec *kgo.Record, done func(*kgo.Record, error)) {
	k.done = append(k.done, func() { done(rec, nil) })
}

// TryProduce thoả publish.Sender; bài này chỉ đi đường syslog nên nó làm như Produce.
func (k *hungKafka) TryProduce(rec *kgo.Record, done func(*kgo.Record, error)) {
	k.Produce(context.Background(), rec, done)
}

// answer xác nhận mọi bản ghi đang giữ, như Kafka thông lại.
func (k *hungKafka) answer() {
	for _, done := range k.done {
		done()
	}
	k.done = nil
}

// admin hỏi một đường của cổng quản trị, trả mã và thân.
func admin(t *testing.T, c *health.Checker, path string) (int, string) {
	t.Helper()
	w := httptest.NewRecorder()
	c.Handler().ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, http.NoBody))
	return w.Code, strings.TrimSpace(w.Body.String())
}

// Kafka không xác nhận gì 60 giây, theo đồng hồ giả: /healthz và /readyz 200 suốt, thân nói kafka
// "down" sau ngưỡng 30 giây và "up" lại sau khi Kafka trả lời. Trước ngưỡng thì chưa nói gì về
// Kafka: chưa từng ghi được cũng chưa đủ lâu để gọi là chết.
func TestReadyz_KafkaStalled60s(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		kafka := &hungKafka{}
		pub, err := publish.New(kafka, "ingest.raw", publish.Limits{}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		g := &Gateway{log: slog.New(slog.DiscardHandler), pub: pub}
		checker := health.NewChecker(nil)
		p := checker.Probe("ingest")
		p.SetReady(true)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			g.watchKafka(ctx, p)
		}()
		defer func() { cancel(); <-done }()

		rec := &ingestv1.RawRecord{SourceId: "web-01", ReceivedAt: timestamppb.Now(), Payload: []byte("Failed password")}
		if err := pub.Publish(ctx, rec, nil); err != nil {
			t.Fatal(err)
		}
		// expect so /healthz và /readyz sau khi đồng hồ đã đi tới; kafka rỗng: thân không nhắc tới.
		expect := func(at, kafkaState string) {
			t.Helper()
			synctest.Wait()
			if code, body := admin(t, checker, "/healthz"); code != http.StatusOK {
				t.Errorf("%s: /healthz = %d %s", at, code, body)
			}
			want := `{"status":"ready"}`
			if kafkaState != "" {
				want = `{"status":"ready","dependencies":{"kafka":"` + kafkaState + `"}}`
			}
			if code, body := admin(t, checker, "/readyz"); code != http.StatusOK || body != want {
				t.Errorf("%s: /readyz = %d %s, muốn 200 %s", at, code, body, want)
			}
		}

		time.Sleep(29 * time.Second)
		expect("29 s", "")
		time.Sleep(3 * time.Second)
		expect("32 s", "down")
		time.Sleep(28 * time.Second)
		expect("60 s", "down")

		kafka.answer()
		time.Sleep(2 * time.Second)
		expect("sau khi Kafka trả lời", "up")
	})
}
