package app

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/notify"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
)

// TestTell_SameReasons: lý do đi từ monitor sang notify là một chuỗi, nên trình biên dịch không giữ cho hai bên khớp nhau. Lệch thì notify không nhận ra lý do và mọi thư đều nói "mới mở".
func TestTell_SameReasons(t *testing.T) {
	t.Parallel()
	for from, to := range map[string]string{monitor.WhyOpen: notify.WhyOpen, monitor.WhyUrgent: notify.WhyUrgent, monitor.WhyRemind: notify.WhyRemind} {
		if from != to {
			t.Errorf("monitor nói %q, notify hiểu %q", from, to)
		}
	}
}

// TestReceivedAt: mốc "kho đã đủ tới" tính theo lúc cửa nhận nhận log. normalizer vừa đọc bù một giờ tồn đọng thì bản ghi của nó ở events.norm có giờ Kafka là bây giờ; lấy giờ đó thì mọi nguồn trông như đã im một giờ. Bản ghi không đọc được thì đành theo giờ Kafka.
func TestReceivedAt(t *testing.T) {
	t.Parallel()
	written := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	received := written.Add(-time.Hour)
	value, err := proto.Marshal(&eventv1.NormalizedEvent{ReceivedAt: timestamppb.New(received)})
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		value []byte
		want  time.Time
	}{
		"đọc bù":              {value, received},
		"không phải protobuf": {[]byte{0xff}, written},
		"không ghi giờ nhận":  {nil, written},
	} {
		if got := receivedAt(&kafkax.Record{Value: tt.value, Timestamp: written}); !got.Equal(tt.want) {
			t.Errorf("%s: %s, muốn %s", name, got, tt.want)
		}
	}
}
