//go:build integration

package ingest_test

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// smallTopic tạo topic một partition chỉ giữ 8 MB, để một bài đầy được nó trong vài giây.
func smallTopic(t *testing.T) string {
	t.Helper()
	name := testkit.Topic(t, 1)
	retention, segment := "8000000", "1048576"
	for _, c := range []kadm.AlterConfig{{Name: "retention.bytes", Value: &retention}, {Name: "segment.bytes", Value: &segment}} {
		if _, err := testkit.Admin(t).AlterTopicConfigs(t.Context(), []kadm.AlterConfig{c}, name); err != nil {
			t.Fatalf("đặt %s: %v", c.Name, err)
		}
	}
	// Broker nào cũng phải thấy trần mới trước khi phép đo hỏi: hỏi trúng broker còn trần cũ thì hàng đợi
	// trông như trống.
	waitFor(t, "trần 8 MB có hiệu lực", func() bool {
		resp, err := testkit.Admin(t).DescribeTopicConfigs(t.Context(), name)
		if err != nil || len(resp) != 1 {
			return false
		}
		for _, c := range resp[0].Configs {
			if c.Key == "retention.bytes" {
				return c.MaybeValue() == retention
			}
		}
		return false
	})
	return name
}

// noise trả một lô n dòng, mỗi dòng size ký tự ngẫu nhiên nên nén gần như không nhỏ đi.
func noise(n, size int) []byte {
	var b strings.Builder
	raw := make([]byte, size*3/4)
	for range n {
		_, _ = rand.Read(raw) // crypto/rand.Read không bao giờ trả lỗi
		b.WriteString(base64.RawStdEncoding.EncodeToString(raw))
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// TestQueue_ResumeBelow80: normalizer đứng thì hàng đợi đầy dần, và cửa nhận tự dừng trước khi Kafka phải
// xoá gì: HTTP trả 503, kết nối syslog đang mở đứng yên mà không đứt. Nhóm đọc đuổi kịp thì cả hai tự nhận
// tiếp, không ai phải khởi động lại, và dòng gửi qua kết nối cũ trong lúc dừng vẫn tới nơi.
func TestQueue_ResumeBelow80(t *testing.T) {
	t.Parallel()
	pki := testkit.NewPKI(t)
	web := pki.Client(t, "web-01", time.Now().Add(time.Hour))
	topic, group := smallTopic(t), testkit.Name(t, "reader")
	g := startGateway(t, pki, options{topic: topic, reader: group}, source{id: "web-01", cert: web})
	const token = "sgo_queue-token-cua-bai-thu" //nolint:gosec // G101: token bịa của bài thử
	g.dir.addToken(token, "bastion")
	conn, err := g.dial(t, &web)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	line := func(i int) {
		t.Helper()
		if _, err := conn.Write(octet(syslog("web-01", i, 0))); err != nil {
			t.Fatalf("gửi qua kết nối syslog: %v", err)
		}
	}
	line(0)
	g.waitAcked(t, "web-01", 1, 10*time.Second)

	accepted := 0
	for full := false; !full; {
		if accepted > 40 {
			t.Fatalf("đã nhận %d lô 512 KB vào một partition 8 MB mà không dừng", accepted)
		}
		code, body := g.postIngest(t, token, fmt.Sprintf("b-%d", accepted), noise(32, 16<<10))
		switch {
		case code == http.StatusOK:
			accepted++
		case code == http.StatusServiceUnavailable && strings.Contains(body, "queue is nearly full"):
			full = true
		default:
			t.Fatalf("lô %d: %d %s", accepted, code, body)
		}
	}
	if ratio := g.metric(t, "siem_queue_fill_ratio", map[string]string{"topic": topic}); ratio < 0.85 || ratio > 1 {
		t.Errorf("lúc dừng, mức đầy = %v; muốn khoảng 0,9 và dưới 1", ratio)
	}

	// Vòng đọc đã qua lượt hỏi và đang chờ ở socket từ lúc còn chỗ, nên khung kế tiếp vẫn được nhận. Từ khung
	// sau đó thì không: nó nằm trong bộ đệm TCP.
	line(1)
	g.waitAcked(t, "web-01", 2, 10*time.Second)
	line(2)
	hold := time.Now()
	for time.Since(hold) < 12*time.Second { // qua ít nhất một lần đo mới mà nhóm chưa đọc gì
		if code, body := g.postIngest(t, token, "b-hold", []byte("a\n")); code != http.StatusServiceUnavailable {
			t.Fatalf("chưa ai đọc mà cửa đã mở lại: %d %s", code, body)
		}
		time.Sleep(500 * time.Millisecond)
	}
	if n := g.acked("web-01"); n != 2 {
		t.Errorf("cửa syslog đã đọc thêm lúc hàng đợi đầy: %d bản ghi, muốn 2", n)
	}

	ends, err := testkit.Admin(t).ListEndOffsets(t.Context(), topic)
	if err != nil {
		t.Fatal(err)
	}
	if err := testkit.Admin(t).CommitAllOffsets(t.Context(), group, ends.Offsets()); err != nil {
		t.Fatalf("nhóm đọc chốt tới cuối topic: %v", err)
	}
	waitFor(t, "cửa HTTP nhận lại", func() bool {
		code, _ := g.postIngest(t, token, "b-again", []byte("a\n"))
		return code == http.StatusOK
	})
	g.waitAcked(t, "web-01", 3, 10*time.Second)
	if starts, err := testkit.Admin(t).ListStartOffsets(t.Context(), topic); err != nil || starts[topic][0].Offset != 0 {
		t.Errorf("offset đầu = %+v, %v; muốn 0: Kafka không được xoá gì khi chưa ai đọc", starts[topic][0], err)
	}
}
