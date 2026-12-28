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

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: vào là HTTPS của cổng thật, ra là ingest.raw. Kafka bị cắt bằng testkit.Dialer, không dừng broker của lab.

// hecEvents là số sự kiện mỗi lô của bài.
const hecEvents = 500

// hecBatch dựng thân lô thứ n: các đối tượng nối nhau, và mã sự kiện mà mỗi đối tượng phải mang trong Kafka.
func hecBatch(n int) (body []byte, want []string) {
	for i := range hecEvents {
		object := []byte(fmt.Sprintf(`{"event":"lô %d sự kiện %d","host":"may-gui"}`, n, i))
		id := ids.HTTPEventID(testInstall, "bastion", fmt.Sprintf("hec-%d", n), uint64(i), object)
		body, want = append(body, object...), append(want, string(id[:]))
	}
	return body, want
}

// postHEC gửi thân lô thứ n tới /services/collector/event của g, trả mã HTTP, thân trả lời và Retry-After.
func (g *gateway) postHEC(t *testing.T, client *http.Client, token string, n int, body []byte) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	url := strings.TrimSuffix(g.httpURL(t, "https"), "/ingest") + "/services/collector/event"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Splunk "+token)
	req.Header.Set("Idempotency-Key", fmt.Sprintf("hec-%d", n))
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

// Đường tới Kafka đứt khi lô đang chờ xác nhận, rồi nối lại: mọi sự kiện của mọi lô đã trả 200 nằm đủ trong ingest.raw
// (INV-01), lô không được xác nhận là 503 code 9 kèm Retry-After, không bao giờ 200, và gửi lại đúng lô đó thì vào đủ
// với cùng event_id.
//
// Cắt bằng CutReplyAfter(0): yêu cầu ghi còn tới được broker nhưng không câu trả lời nào về, đúng ca "không biết đã
// ghi chưa", và cắt rơi vào giữa lô mà không phải đoán thời điểm.
func TestHEC_200OnlyAfterDurable_INV01(t *testing.T) {
	t.Parallel()
	const token = "sgo_token-cua-bai-hec" //nolint:gosec // G101: token bịa của bài thử
	topic := testkit.Topic(t, 3)
	kafka := testkit.NewDialer(t)
	gw := startGateway(t, testkit.NewPKI(t), options{topic: topic, kafka: kafka})
	gw.dir.addToken(token, "bastion")
	client := gw.httpsClient(t)

	accepted := map[string]bool{} // event_id của mọi lô đã trả 200
	var refused []int             // lô chưa được trả 200
	send := func(n int) int {
		t.Helper()
		body, want := hecBatch(n)
		code, reply, retry := gw.postHEC(t, client, token, n, body)
		switch {
		case code == http.StatusOK && reply == `{"text":"Success","code":0}`:
			for _, id := range want {
				accepted[id] = true
			}
		case code == http.StatusServiceUnavailable && strings.Contains(reply, `"code":9`) && retry != "":
		default:
			t.Fatalf("lô %d: %d %s (Retry-After %q), muốn 200 code 0 hoặc 503 code 9", n, code, reply, retry)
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
	for _, n := range []int{3, 4} {
		if code := send(n); code != http.StatusServiceUnavailable {
			t.Fatalf("lô %d khi không xác nhận nào về: %d, muốn 503", n, code)
		}
		refused = append(refused, n)
	}
	kafka.Restore()
	until(5)

	// Mọi thứ đã được 200 phải đọc được, trước khi gửi lại lô nào.
	seen := map[string]bool{}
	readUntil := hecReader(t, topic, seen)
	readUntil(accepted)

	for _, n := range refused {
		until(n)
	}
	readUntil(accepted)
	if want := 6 * hecEvents; len(accepted) != want {
		t.Errorf("đã nhận %d event_id khác nhau, muốn %d", len(accepted), want)
	}
	for id := range seen {
		if !accepted[id] {
			t.Errorf("ingest.raw có sự kiện không lô nào gửi: %x", id)
			break
		}
	}
}

// hecReader trả một hàm đọc tiếp topic tới khi thấy đủ mọi event_id của want, ghi mọi mã đã thấy vào seen và kiểm
// phần chung của từng bản ghi. Đọc theo mã chứ không theo số lượng, vì lô gửi lại có thể đã nằm sẵn một bản.
func hecReader(t *testing.T, topic string, seen map[string]bool) func(want map[string]bool) {
	t.Helper()
	cl := testkit.Consumer(t, topic)
	return func(want map[string]bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		missing := func() (n int) {
			for id := range want {
				if !seen[id] {
					n++
				}
			}
			return n
		}
		for missing() > 0 {
			fetches := cl.PollFetches(ctx)
			if ctx.Err() != nil {
				t.Fatalf("đọc %s: còn thiếu %d sự kiện đã được trả 200 sau 60 s", topic, missing())
			}
			fetches.EachError(func(_ string, _ int32, err error) { t.Fatalf("fetch %s: %v", topic, err) })
			for _, r := range fetches.Records() {
				rec := decode(t, r)
				if rec.GetSourceId() != "bastion" || rec.GetChannel() != ingestv1.Channel_CHANNEL_SPLUNK_HEC || rec.GetAttributes()["host"] != "may-gui" {
					t.Fatalf("bản ghi: nguồn %q, kênh %v, thuộc tính %v", rec.GetSourceId(), rec.GetChannel(), rec.GetAttributes())
				}
				seen[string(rec.GetEventId())] = true
			}
		}
	}
}
