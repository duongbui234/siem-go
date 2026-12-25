package kafkax

import (
	"context"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
)

// Bước kiểm lúc khởi động từ chối topic yếu hơn spec, mỗi dòng lỗi nêu tên topic, giá trị đang có
// và giá trị cần (LLD 02 mục 3.5, F-14). Giá trị mạnh hơn spec thì cho qua: tiến trình không được
// từ chối chạy chỉ vì người vận hành giữ lâu hơn hay thêm bản sao. Các hàng "chấp nhận" giữ điều đó.
func TestTopicCheck_RejectsWeakTopic_F14(t *testing.T) {
	t.Parallel()
	spec := TopicSpec{
		Name: "events.norm", Partitions: 12, Replicas: 3, MinInSync: 2,
		RetentionBytes: 80_000_000, Retention: 7 * 24 * time.Hour, SegmentBytes: 10_000_000,
	}
	good := map[string]string{
		"cleanup.policy": "delete", "max.message.bytes": "1048576", "min.insync.replicas": "2",
		"retention.bytes": "80000000", "retention.ms": "604800000", "segment.bytes": "10000000",
		"unclean.leader.election.enable": "false", "flush.messages": "9223372036854775807",
	}
	// state trả một topic đúng spec, rồi ghi đè các mục trong changes.
	state := func(partitions, replicas int, changes map[string]string) topicState {
		configs := maps.Clone(good)
		maps.Copy(configs, changes)
		return topicState{partitions: partitions, replicas: replicas, configs: configs}
	}
	ok := func(changes map[string]string) topicState { return state(12, 3, changes) }
	flush := spec
	flush.FlushEach = true
	forever := spec
	forever.Retention = Forever

	tests := []struct {
		name string
		spec TopicSpec
		have topicState
		want string // các dòng lỗi nối bằng xuống dòng; rỗng là chấp nhận
	}{
		{name: "chấp nhận: đúng spec", spec: spec, have: ok(nil)},
		{name: "chấp nhận: thêm bản sao", spec: spec, have: state(12, 5, nil)},
		{
			name: "chấp nhận: giữ lâu hơn và không giới hạn dung lượng", spec: spec,
			have: ok(map[string]string{"retention.ms": "1209600000", "retention.bytes": "-1"}),
		},
		{name: "chấp nhận: đòi nhiều bản sao đồng bộ hơn", spec: spec, have: ok(map[string]string{"min.insync.replicas": "3"})},
		{name: "chấp nhận: trần bản ghi lớn hơn", spec: spec, have: ok(map[string]string{"max.message.bytes": "2097152"})},
		{name: "chấp nhận: đoạn khác cỡ", spec: spec, have: ok(map[string]string{"segment.bytes": "1073741824"})},
		{
			name: "một bản sao", spec: spec, have: state(12, 1, nil),
			want: "topic events.norm: replication factor is 1, need at least 3",
		},
		{
			name: "ISR tối thiểu 1", spec: spec, have: ok(map[string]string{"min.insync.replicas": "1"}),
			want: "topic events.norm: min.insync.replicas is 1, need at least 2; siemctl migrate up fixes it",
		},
		{
			name: "ISR tối thiểu nhiều hơn số bản sao", spec: spec, have: ok(map[string]string{"min.insync.replicas": "4"}),
			want: "topic events.norm: min.insync.replicas is 4, but it has only 3 replicas; siemctl migrate up fixes it",
		},
		{
			name: "ít partition", spec: spec, have: state(3, 3, nil),
			want: "topic events.norm: has 3 partitions, need 12",
		},
		{
			name: "nhiều partition", spec: spec, have: state(48, 3, nil),
			want: "topic events.norm: has 48 partitions, need 12",
		},
		{
			name: "giữ thiếu dung lượng", spec: spec, have: ok(map[string]string{"retention.bytes": "1000"}),
			want: "topic events.norm: retention.bytes is 1000, need at least 80000000; siemctl migrate up fixes it",
		},
		{
			name: "giữ thiếu thời gian", spec: spec, have: ok(map[string]string{"retention.ms": "3600000"}),
			want: "topic events.norm: retention.ms is 3600000, need at least 604800000; siemctl migrate up fixes it",
		},
		{name: "chấp nhận: không xoá theo giờ", spec: forever, have: ok(map[string]string{"retention.ms": "-1"})},
		{
			name: "còn xoá theo giờ", spec: forever, have: ok(nil),
			want: "topic events.norm: retention.ms is 604800000, need -1 (no limit); siemctl migrate up fixes it",
		},
		{
			name: "compact", spec: spec, have: ok(map[string]string{"cleanup.policy": "compact"}),
			want: "topic events.norm: cleanup.policy is compact, need delete; siemctl migrate up fixes it",
		},
		{
			name: "cho bầu leader chưa đồng bộ", spec: spec, have: ok(map[string]string{"unclean.leader.election.enable": "true"}),
			want: "topic events.norm: unclean.leader.election.enable is true, need false; siemctl migrate up fixes it",
		},
		{
			name: "trần bản ghi nhỏ", spec: spec, have: ok(map[string]string{"max.message.bytes": "1000"}),
			want: "topic events.norm: max.message.bytes is 1000, need at least 1048576; siemctl migrate up fixes it",
		},
		{
			name: "một máy mà không fsync từng bản ghi", spec: flush, have: ok(nil),
			want: "topic events.norm: flush.messages is 9223372036854775807, need 1; siemctl migrate up fixes it",
		},
		{
			name: "mục Kafka không trả", spec: spec, have: ok(map[string]string{"retention.ms": ""}),
			want: "topic events.norm: retention.ms is unknown, need at least 604800000; siemctl migrate up fixes it",
		},
		{
			name: "nhiều chỗ yếu thì nêu hết", spec: spec, have: state(3, 1, map[string]string{"min.insync.replicas": "1"}),
			want: strings.Join([]string{
				"topic events.norm: has 3 partitions, need 12",
				"topic events.norm: replication factor is 1, need at least 3",
				"topic events.norm: min.insync.replicas is 1, need at least 2; siemctl migrate up fixes it",
			}, "\n"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := checkTopic(tt.spec, tt.have)
			got := ""
			if err != nil {
				got = err.Error()
			}
			if got != tt.want {
				t.Errorf("checkTopic = %q, muốn %q", got, tt.want)
			}
		})
	}
}

// Trước khi topic được kiểm: Produce từ chối ngay (người gọi đưa ctx không huỷ được thì không treo),
// còn ProduceSync và Poll chờ tới hết ctx. Không lời gọi nào cần broker thật.
func TestClients_BlockedUntilVerified_F14(t *testing.T) {
	t.Parallel()
	cfg := Config{Brokers: []string{"127.0.0.1:1"}, Ready: make(chan struct{})}
	p, err := NewProducer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)

	var got error
	p.Produce(context.WithoutCancel(t.Context()), &kgo.Record{Topic: "t"}, func(_ *kgo.Record, err error) { got = err })
	if !errors.Is(got, ErrNotVerified) {
		t.Errorf("Produce trước khi kiểm: done nhận %v, muốn ErrNotVerified ngay", got)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := p.ProduceSync(ctx, &kgo.Record{Topic: "t"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("ProduceSync trước khi kiểm = %v, muốn chờ tới hết hạn", err)
	}

	c, err := NewConsumer(cfg, "g", "t")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(context.WithoutCancel(t.Context())) })
	pctx, pcancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer pcancel()
	if recs, err := c.Poll(pctx); len(recs) != 0 || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Poll trước khi kiểm = %d bản ghi, %v; muốn chờ tới hết hạn", len(recs), err)
	}
	hctx, hcancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer hcancel()
	if recs, err := c.PollHeld(hctx); len(recs) != 0 || err != nil {
		t.Errorf("PollHeld trước khi kiểm = %d bản ghi, %v; muốn rỗng, không lỗi", len(recs), err)
	}
}
