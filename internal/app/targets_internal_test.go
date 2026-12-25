package app

import (
	"testing"

	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
)

// TestQueue_StopsOnLowDisk_INV10: ổ của Kafka gần hết thì chỉ cửa nhận dừng. normalizer mà dừng theo thì
// phần đã nhận không vào kho, và ổ không bao giờ vơi. Bài này canh chỗ ghép; đóng dưới 5 GB và mở lại từ 6 GB
// là TestFill_LowDisk_INV10, còn câu trả lời của cửa HTTP là TestQueue_HTTPAnswersBeforeBody.
func TestQueue_StopsOnLowDisk_INV10(t *testing.T) {
	t.Parallel()
	d := Deps{Config: config.Config{Kafka: config.Kafka{Brokers: []string{"127.0.0.1:1"}, TopicPrefix: "p-"}}, Topics: kafkax.NewNames("p-")}
	for _, c := range []struct {
		name          string
		got           kafkax.FillConfig
		topic, reader string
		disk          bool
	}{
		{"ingest", ingestQueue(d), "p-ingest.raw", "p-normalizer", true},
		{"normalizer", normalizerQueue(d), "p-events.norm", "p-event-sink", false},
	} {
		if c.got.Topic != c.topic || len(c.got.Readers) != 1 || c.got.Readers[0] != c.reader || c.got.Disk != c.disk {
			t.Errorf("%s canh topic %q, nhóm %v, ổ đĩa %v; muốn %q, [%s], %v", c.name, c.got.Topic, c.got.Readers, c.got.Disk, c.topic, c.reader, c.disk)
		}
	}
}
