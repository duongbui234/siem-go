package kafkax

import (
	"errors"
	"fmt"
	"testing"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
)

// answer dựng phần trả lời fetch của một broker cho topic "t": mã topic và n bản ghi.
func answer(id byte, n int) kgo.Fetch {
	p := kgo.FetchPartition{Records: make([]*kgo.Record, n)}
	for i := range p.Records {
		p.Records[i] = &kgo.Record{Topic: "t"}
	}
	t := kgo.FetchTopic{Topic: "t", Partitions: []kgo.FetchPartition{p}}
	if id != 0 {
		t.TopicID = [16]byte{id}
	}
	return kgo.Fetch{Topics: []kgo.FetchTopic{t}}
}

// Mã topic đi cùng bản ghi: broker không trả mã, hay trả mã khác mã đã thấy, thì cả lần đọc bị bỏ
// và người gọi phải dừng. Câu trả lời không có bản ghi thì không nói gì về mã.
func TestSplit_TopicID(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		polls   []kgo.Fetches // đọc lần lượt; mọi lần trước lần cuối phải không lỗi
		wantN   int           // số bản ghi của lần đọc cuối
		wantErr error         // lỗi của lần đọc cuối
		wantID  byte          // 0: TopicID phải trả ok = false
	}{
		{name: "lần đầu nhớ mã", polls: []kgo.Fetches{{answer(1, 2)}}, wantN: 2, wantID: 1},
		{name: "cùng mã từ hai broker", polls: []kgo.Fetches{{answer(1, 1), answer(1, 1)}}, wantN: 2, wantID: 1},
		{name: "broker không trả mã", polls: []kgo.Fetches{{answer(0, 1)}}, wantErr: ErrNoTopicID},
		{name: "đổi mã giữa hai lần đọc", polls: []kgo.Fetches{{answer(1, 1)}, {answer(2, 1)}}, wantErr: ErrTopicRecreated, wantID: 1},
		{name: "hai broker hai mã trong một lần", polls: []kgo.Fetches{{answer(1, 1), answer(2, 1)}}, wantErr: ErrTopicRecreated, wantID: 1},
		{name: "câu trả lời rỗng không mã", polls: []kgo.Fetches{{answer(1, 1)}, {answer(0, 0)}}, wantID: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := &Consumer{topicIDs: map[string][16]byte{}, expect: map[topicPartition]Position{}}
			var recs []*kgo.Record
			var err error
			for i, f := range tt.polls {
				recs, err = c.split(f)
				if i < len(tt.polls)-1 && err != nil {
					t.Fatalf("lần đọc %d: %v", i+1, err)
				}
			}
			if !errors.Is(err, tt.wantErr) || len(recs) != tt.wantN {
				t.Errorf("split = %d bản ghi, %v; muốn %d, %v", len(recs), err, tt.wantN, tt.wantErr)
			}
			if Unusable(err) != (tt.wantErr != nil) {
				t.Errorf("Unusable(%v) = %v", err, Unusable(err))
			}
			id, ok := c.TopicID("t")
			if ok != (tt.wantID != 0) || id[0] != tt.wantID {
				t.Errorf("TopicID = %v, %v; muốn mã %d", id, ok, tt.wantID)
			}
		})
	}
}

// UNKNOWN_TOPIC_ID thành ErrTopicRecreated và errclass xếp nó vào Bug. kerr coi mã này là tạm thời,
// nên để nguyên thì vòng thử lại của writer chạy mãi.
func TestRecreated(t *testing.T) {
	t.Parallel()
	got := recreated(fmt.Errorf("write: %w", kerr.UnknownTopicID))
	if !errors.Is(got, ErrTopicRecreated) || errclass.Of(got) != errclass.Bug || !Unusable(got) {
		t.Errorf("recreated(UNKNOWN_TOPIC_ID) = %v, lớp %v", got, errclass.Of(got))
	}
	if other := kerr.NotLeaderForPartition; recreated(other) != error(other) { //nolint:errorlint // đúng giá trị cũ, không bọc thêm
		t.Errorf("recreated(%v) = %v, muốn giữ nguyên", other, recreated(other))
	}
}
