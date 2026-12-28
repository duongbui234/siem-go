//go:build integration

package ingest_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	collogspb "go.opentelemetry.io/proto/slim/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/slim/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/slim/otlp/logs/v1"
	resourcepb "go.opentelemetry.io/proto/slim/otlp/resource/v1"
	"google.golang.org/protobuf/proto"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: vào là HTTPS của cổng thật, ra là ingest.raw. Kafka bị cắt bằng testkit.Dialer, không dừng broker của lab.

// durableRecords là số bản ghi mỗi lô của bài.
const durableRecords = 500

// durableDoor là một giao thức của cửa HTTP được thử bằng cùng một kịch bản đứt Kafka.
type durableDoor struct {
	path    string
	header  map[string]string // header thêm ngoài Idempotency-Key, gồm Authorization
	channel ingestv1.Channel
	// host là thuộc tính vỏ mà mọi bản ghi phải mang, dưới tên name.
	name, host string
	// body dựng thân gồm một bản ghi cho mỗi payload.
	body func(t *testing.T, payloads []string) []byte
	// accepted, refused kiểm thân trả lời của 200 và 503.
	accepted, refused func(reply string) bool
}

// TestHEC_200OnlyAfterDurable_INV01: xem testDurable.
func TestHEC_200OnlyAfterDurable_INV01(t *testing.T) {
	t.Parallel()
	testDurable(t, durableDoor{
		path:    "/services/collector/event",
		header:  map[string]string{"Authorization": "Splunk " + durableToken},
		channel: ingestv1.Channel_CHANNEL_SPLUNK_HEC,
		name:    "host", host: "may-gui",
		body: func(_ *testing.T, payloads []string) []byte {
			var b bytes.Buffer
			for _, p := range payloads {
				fmt.Fprintf(&b, `{"event":%q,"host":"may-gui"}`, p)
			}
			return b.Bytes()
		},
		accepted: func(reply string) bool { return reply == `{"text":"Success","code":0}` },
		refused:  func(reply string) bool { return strings.Contains(reply, `"code":9`) },
	})
}

// TestOTLP_200OnlyAfterDurable_INV01: xem testDurable.
func TestOTLP_200OnlyAfterDurable_INV01(t *testing.T) {
	t.Parallel()
	testDurable(t, durableDoor{
		path:    "/v1/logs",
		header:  map[string]string{"Authorization": "Bearer " + durableToken, "Content-Type": "application/x-protobuf"},
		channel: ingestv1.Channel_CHANNEL_OTLP_HTTP,
		name:    "resource.host.name", host: "may-gui",
		body: func(t *testing.T, payloads []string) []byte {
			t.Helper()
			str := func(s string) *commonpb.AnyValue {
				return &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: s}}
			}
			scope := &logspb.ScopeLogs{}
			for _, p := range payloads {
				scope.LogRecords = append(scope.LogRecords, &logspb.LogRecord{Body: str(p)})
			}
			b, err := proto.Marshal(&collogspb.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{{
				Resource:  &resourcepb.Resource{Attributes: []*commonpb.KeyValue{{Key: "host.name", Value: str("may-gui")}}},
				ScopeLogs: []*logspb.ScopeLogs{scope},
			}}})
			if err != nil {
				t.Fatal(err)
			}
			return b
		},
		accepted: func(reply string) bool { return reply == "" },
		refused:  func(reply string) bool { return reply != "" }, // google.rpc.Status
	})
}

const durableToken = "sgo_token-cua-bai-ben" //nolint:gosec // G101: token bịa của bài thử

// batchPayloads là payload của lô n, mỗi cái khác nhau trên toàn bài.
func batchPayloads(n int) []string {
	out := make([]string, durableRecords)
	for i := range out {
		out[i] = fmt.Sprintf("lô %d sự kiện %d", n, i)
	}
	return out
}

// post gửi lô thứ n tới đường của door, trả mã HTTP, thân trả lời và Retry-After.
func (g *gateway) post(t *testing.T, client *http.Client, door durableDoor, n int, body []byte) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	url := strings.TrimSuffix(g.httpURL(t, "https"), "/ingest") + door.path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range door.header {
		req.Header.Set(name, value)
	}
	req.Header.Set("Idempotency-Key", fmt.Sprintf("lo-%d", n))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST lô %d: %v", n, err)
	}
	defer func() { _ = resp.Body.Close() }()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, strings.TrimSpace(string(got)), resp.Header.Get("Retry-After")
}

// testDurable: đường tới Kafka đứt khi lô đang chờ xác nhận, rồi nối lại. Mọi bản ghi của mọi lô đã trả 200 nằm đủ
// trong ingest.raw (INV-01); lô không được xác nhận là 503 kèm Retry-After, không bao giờ 200; gửi lại đúng lô đó thì
// vào đủ, mỗi bản ghi vẫn một event_id dù đã ghi hai lần (INV-11).
//
// Cắt bằng CutReplyAfter(0): yêu cầu ghi còn tới được broker nhưng không câu trả lời nào về, đúng ca "không biết đã
// ghi chưa", và cắt rơi vào giữa lô mà không phải đoán thời điểm.
func testDurable(t *testing.T, door durableDoor) {
	t.Helper()
	topic := testkit.Topic(t, 3)
	kafka := testkit.NewDialer(t)
	gw := startGateway(t, testkit.NewPKI(t), options{topic: topic, kafka: kafka})
	gw.dir.addToken(durableToken, "bastion")
	client := gw.httpsClient(t)

	accepted := map[string]bool{} // payload của mọi lô đã trả 200
	send := func(n int) int {
		t.Helper()
		payloads := batchPayloads(n)
		code, reply, retry := gw.post(t, client, door, n, door.body(t, payloads))
		switch {
		case code == http.StatusOK && door.accepted(reply):
			for _, p := range payloads {
				accepted[p] = true
			}
		case code == http.StatusServiceUnavailable && door.refused(reply) && retry != "":
		default:
			t.Fatalf("lô %d: %d %q (Retry-After %q), muốn 200 hoặc 503", n, code, reply, retry)
		}
		return code
	}
	// until gửi lô n tới khi được 200: sau khi nối lại, phép đo hàng đợi cần vài giây mới mở cửa.
	until := func(n int) {
		t.Helper()
		deadline := time.Now().Add(60 * time.Second)
		for send(n) != http.StatusOK {
			if time.Now().After(deadline) {
				t.Fatalf("lô %d vẫn chưa được nhận sau 60 s", n)
			}
			time.Sleep(500 * time.Millisecond) // thăm dò có hạn
		}
	}

	for n := range 3 {
		until(n)
	}
	kafka.CutReplyAfter(0)
	refused := []int{3, 4}
	for _, n := range refused {
		if code := send(n); code != http.StatusServiceUnavailable {
			t.Fatalf("lô %d khi không xác nhận nào về: %d, muốn 503", n, code)
		}
	}
	kafka.Restore()
	until(5)

	// Mọi thứ đã được 200 phải đọc được, trước khi gửi lại lô nào.
	ids := map[string]string{} // payload → event_id
	readUntil := durableReader(t, topic, door, ids)
	readUntil(accepted)

	for _, n := range refused {
		until(n)
	}
	readUntil(accepted)
	if want := 6 * durableRecords; len(accepted) != want {
		t.Errorf("đã nhận %d bản ghi khác nhau, muốn %d", len(accepted), want)
	}
	for p := range ids {
		if !accepted[p] {
			t.Errorf("ingest.raw có bản ghi không lô nào gửi: %q", p)
			break
		}
	}
}

// durableReader trả một hàm đọc tiếp topic tới khi thấy đủ mọi payload của want, ghi event_id của từng payload vào
// ids, kiểm phần chung của từng bản ghi và kiểm một payload không bao giờ mang hai event_id. Đọc theo payload chứ
// không theo số lượng, vì lô gửi lại có thể đã nằm sẵn một bản.
func durableReader(t *testing.T, topic string, door durableDoor, ids map[string]string) func(want map[string]bool) {
	t.Helper()
	cl := testkit.Consumer(t, topic)
	return func(want map[string]bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		missing := func() (n int) {
			for p := range want {
				if ids[p] == "" {
					n++
				}
			}
			return n
		}
		for missing() > 0 {
			fetches := cl.PollFetches(ctx)
			if ctx.Err() != nil {
				t.Fatalf("đọc %s: còn thiếu %d bản ghi đã được trả 200 sau 60 s", topic, missing())
			}
			fetches.EachError(func(_ string, _ int32, err error) { t.Fatalf("fetch %s: %v", topic, err) })
			for _, r := range fetches.Records() {
				rec := decode(t, r)
				if rec.GetSourceId() != "bastion" || rec.GetChannel() != door.channel || rec.GetAttributes()[door.name] != door.host {
					t.Fatalf("bản ghi: nguồn %q, kênh %v, thuộc tính %v", rec.GetSourceId(), rec.GetChannel(), rec.GetAttributes())
				}
				payload, id := string(rec.GetPayload()), string(rec.GetEventId())
				if old := ids[payload]; old != "" && old != id {
					t.Fatalf("payload %q có hai event_id", payload)
				}
				ids[payload] = id
			}
		}
	}
}
