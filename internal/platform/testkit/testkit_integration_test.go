//go:build integration

package testkit_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kmsg"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// viewOf hỏi thẳng MỘT broker xem nó biết gì về topic, rồi trả về chỗ còn thiếu; chuỗi rỗng là
// đủ. Test này tự hỏi thay vì tin hàm chờ của testkit: nó kiểm đúng lời hứa của hàm đó, nên không
// được dùng chung mã với nó.
//
// Hỏi từng broker vì mỗi broker giữ một bản metadata riêng, được cập nhật sau bộ điều khiển một
// khoảng; hỏi "cụm" thì franz-go chỉ hỏi một broker bất kỳ, và đó chính là kẽ hở của TD-22.
func viewOf(ctx context.Context, b brokerAsker, topic string, partitions, replicas int) string {
	req := kmsg.NewPtrMetadataRequest()
	rt := kmsg.NewMetadataRequestTopic()
	rt.Topic = &topic
	req.Topics = append(req.Topics, rt)
	req.AllowAutoTopicCreation = false

	resp, err := b.Request(ctx, req)
	if err != nil {
		return fmt.Sprintf("không trả lời: %v", err)
	}
	meta, ok := resp.(*kmsg.MetadataResponse)
	if !ok || len(meta.Topics) != 1 {
		return fmt.Sprintf("trả lời lạ: %T", resp)
	}
	got := meta.Topics[0]
	if got.ErrorCode != 0 {
		return fmt.Sprintf("topic mang mã lỗi %d", got.ErrorCode)
	}
	if len(got.Partitions) != partitions {
		return fmt.Sprintf("thấy %d partition, muốn %d", len(got.Partitions), partitions)
	}
	for _, p := range got.Partitions {
		if p.Leader < 0 || len(p.Replicas) != replicas || len(p.ISR) != replicas {
			return fmt.Sprintf("partition %d: bản chính %d, %d bản sao, %d đang đồng bộ", p.Partition, p.Leader, len(p.Replicas), len(p.ISR))
		}
	}
	return ""
}

// brokerAsker là phần của *kgo.Broker mà viewOf cần: gửi một yêu cầu tới đúng broker đó.
type brokerAsker interface {
	Request(context.Context, kmsg.Request) (kmsg.Response, error)
}

// Topic mà testkit trả về dùng được ngay ở mọi broker (TD-22). 200 lần liền vì khoảng hở chỉ vài
// chục mili giây và không phải lần nào cũng trúng.
func TestTopic_VisibleOnEveryBroker(t *testing.T) {
	// SeedBrokers cho một tay cầm tới từng địa chỉ broker đã cấu hình; lab khai đủ cả ba.
	brokers := testkit.Producer(t).SeedBrokers()
	if len(brokers) != len(testkit.KafkaBrokers()) {
		t.Fatalf("SeedBrokers: %d broker, muốn %d", len(brokers), len(testkit.KafkaBrokers()))
	}
	const partitions, replicas = 3, 3
	missed := 0
	for i := range 200 {
		topic := testkit.Topic(t, partitions)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		for n, b := range brokers {
			if gap := viewOf(ctx, b, topic, partitions, replicas); gap != "" {
				missed++
				t.Errorf("lần %d, broker %s: %s", i, testkit.KafkaBrokers()[n], gap)
			}
		}
		cancel()
		if missed >= 5 {
			t.Fatalf("dừng sớm sau %d lần thiếu", missed)
		}
	}
}
