package kafkax

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/twmb/franz-go/pkg/kgo"
)

// fetched dựng một lần đọc của partition 0 của topic "t" gồm các bản ghi ở offsets, giờ của offset n là 1000+n mili giây.
func fetched(offsets ...int64) kgo.Fetches {
	recs := make([]*kgo.Record, len(offsets))
	for i, o := range offsets {
		recs[i] = &kgo.Record{Topic: "t", Offset: o, Timestamp: time.UnixMilli(1000 + o)}
	}
	return kgo.Fetches{{Topics: []kgo.FetchTopic{{Topic: "t", Partitions: []kgo.FetchPartition{{Records: recs}}}}}}
}

// TestConsumer_NoteOffsets_INV06: đoạn mất là chỗ offset nhảy so với chỗ đang chờ, dù chỗ chờ đến từ nhóm lúc được giao
// partition hay từ lần đọc trước; liền mạch, hay chưa biết chỗ chờ, thì không có đoạn nào.
func TestConsumer_NoteOffsets_INV06(t *testing.T) {
	t.Parallel()
	at := func(offset int64, metadata string) *Position {
		return &Position{Topic: "t", Offset: offset, Metadata: metadata}
	}
	lost := func(records int64, from, to int64) Lost {
		l := Lost{Topic: "t", Records: records, To: time.UnixMilli(to)}
		if from != 0 {
			l.From = time.UnixMilli(from)
		}
		return l
	}
	tests := []struct {
		name  string
		start *Position // vị trí nhóm lúc được giao; nil là nhóm chưa commit lần nào
		polls []kgo.Fetches
		want  []Lost
	}{
		{name: "nhóm mới, đầu topic đã bị xoá thì không biết", polls: []kgo.Fetches{fetched(5, 6)}},
		{name: "đọc tiếp đúng chỗ đã commit", start: at(3, "1002"), polls: []kgo.Fetches{fetched(3, 4), fetched(5)}},
		{name: "xoá trước khi đọc lại", start: at(3, "1002"), polls: []kgo.Fetches{fetched(7, 8)}, want: []Lost{lost(4, 1002, 1007)}},
		{name: "commit không mang giờ", start: at(3, ""), polls: []kgo.Fetches{fetched(7)}, want: []Lost{lost(4, 0, 1007)}},
		{name: "nhảy giữa hai lần đọc", polls: []kgo.Fetches{fetched(0, 1), fetched(4)}, want: []Lost{lost(2, 1001, 1004)}},
		{name: "đọc lại chỗ cũ không phải mất", start: at(3, "1002"), polls: []kgo.Fetches{fetched(3, 4), fetched(3, 4)}},
		{
			name: "lần đọc rỗng không dời chỗ chờ", start: at(3, "1002"), polls: []kgo.Fetches{fetched(), fetched(4)},
			want: []Lost{lost(1, 1002, 1004)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := &Consumer{expect: map[topicPartition]Position{}}
			if tt.start != nil {
				c.expect[topicPartition{"t", 0}] = *tt.start
			}
			for _, f := range tt.polls {
				c.noteOffsets(f)
			}
			if diff := cmp.Diff(tt.want, c.TakeLost()); diff != "" {
				t.Errorf("TakeLost (-muốn +nhận):\n%s", diff)
			}
			if again := c.TakeLost(); again != nil {
				t.Errorf("TakeLost lần hai = %+v, muốn rỗng", again)
			}
		})
	}
}
