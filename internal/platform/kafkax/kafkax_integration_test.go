//go:build integration

package kafkax_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"

	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: kafkax trên Kafka thật của lab.

func records(topic string, n int) []*kgo.Record {
	recs := make([]*kgo.Record, n)
	for i := range n {
		recs[i] = &kgo.Record{Topic: topic, Key: []byte("acme|web01"), Value: fmt.Appendf(nil, "rec-%d", i)}
	}
	return recs
}

func values(recs []*kgo.Record) []string {
	out := make([]string, len(recs))
	for i, r := range recs {
		out[i] = string(r.Value)
	}
	return out
}

// pollN đọc tới khi đủ n bản ghi hoặc hết hạn.
func pollN(t *testing.T, c *kafkax.Consumer, n int) []*kgo.Record {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var got []*kgo.Record
	for len(got) < n {
		recs, err := c.Poll(ctx)
		if err != nil {
			t.Fatalf("Poll sau %d/%d bản ghi: %v", len(got), n, err)
		}
		got = append(got, recs...)
	}
	return got
}

func newConsumer(t *testing.T, group, topic string) *kafkax.Consumer {
	t.Helper()
	c, err := kafkax.NewConsumer(kafkax.Config{Brokers: testkit.KafkaBrokers(), ClientID: "kafkax-test"}, group, topic)
	if err != nil {
		t.Fatalf("NewConsumer: %v", err)
	}
	return c
}

// ProduceSync chỉ trả nil khi mọi bản ghi đã được xác nhận, nên consumer đọc thấy đủ, đúng thứ tự.
func TestProduceSyncThenConsume(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	p, err := kafkax.NewProducer(kafkax.Config{Brokers: testkit.KafkaBrokers(), ClientID: "kafkax-test"})
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	defer p.Close()
	if err := p.ProduceSync(t.Context(), records(topic, 3)...); err != nil {
		t.Fatalf("ProduceSync: %v", err)
	}

	c := newConsumer(t, testkit.Name(t, "group"), topic)
	defer c.Close(context.Background())
	got := values(pollN(t, c, 3))
	if diff := cmp.Diff([]string{"rec-0", "rec-1", "rec-2"}, got); diff != "" {
		t.Errorf("bản ghi đọc được (-muốn +nhận):\n%s", diff)
	}
}

// Consumer không tự commit: sau khi khởi động lại, nhóm đọc tiếp ngay sau bản ghi cuối đã
// Commit, không đọc lại bản đã commit và không bỏ qua bản chưa commit (F-04).
func TestConsumerResumesAfterCommittedOffset(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	group := testkit.Name(t, "group")
	p, err := kafkax.NewProducer(kafkax.Config{Brokers: testkit.KafkaBrokers()})
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	defer p.Close()
	if err := p.ProduceSync(t.Context(), records(topic, 4)...); err != nil {
		t.Fatalf("ProduceSync: %v", err)
	}

	first := newConsumer(t, group, topic)
	got := pollN(t, first, 4)
	if err := first.Commit(t.Context(), got[1]); err != nil { // đã xử lý xong rec-0, rec-1
		t.Fatalf("Commit: %v", err)
	}
	first.Close(t.Context())

	second := newConsumer(t, group, topic)
	defer second.Close(context.Background())
	if diff := cmp.Diff([]string{"rec-2", "rec-3"}, values(pollN(t, second, 2))); diff != "" {
		t.Errorf("sau khi khởi động lại (-muốn +nhận):\n%s", diff)
	}
}

// Broker không tới được: ProduceSync trả lỗi khi ctx hết hạn, không treo.
func TestProduceSyncUnreachableReturnsError(t *testing.T) {
	t.Parallel()
	p, err := kafkax.NewProducer(kafkax.Config{Brokers: []string{"127.0.0.1:1"}})
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	defer p.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := p.ProduceSync(ctx, records("nowhere", 1)...); err == nil {
		t.Errorf("ProduceSync tới broker không tồn tại = nil, muốn lỗi")
	}
}

// Ghi trước khi topic có rồi mới tạo topic: bản ghi nằm chờ và vẫn tới, không bị bỏ. Đây là ca
// của broker chưa biết topic vừa tạo, và của topic bị xoá một lúc: bỏ bản ghi ở đó là mất log đã
// nhận (TD-22, LLD 02 mục 3.6).
//
// Chờ 5 giây vì mặc định của franz-go bỏ bản ghi sau bốn lần metadata không thấy topic, đo được
// khoảng 1 giây trên lab: chờ quá ngắn thì bài xanh cả khi producer vẫn bỏ.
func TestProducer_UnknownTopicThenCreated(t *testing.T) {
	t.Parallel()
	topic := testkit.Name(t, "test")
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	done := make(chan error, 1) // đủ chỗ cho kết quả, để goroutine của franz-go không kẹt khi bài bỏ sớm
	newProducer(t).Produce(ctx, records(topic, 1)[0], func(_ *kgo.Record, err error) { done <- err })

	start := time.Now()
	select {
	case err := <-done:
		t.Fatalf("sau %v bản ghi đã có kết quả (%v) dù topic chưa tồn tại", time.Since(start), err)
	case <-time.After(5 * time.Second):
	}
	testkit.CreateTopic(t, topic, 1)

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("bản ghi thất bại sau khi topic có: %v", err)
		}
	case <-ctx.Done():
		t.Fatalf("topic đã có mà bản ghi chưa được xác nhận: %v", ctx.Err())
	}
}

// Topic không có và sẽ không có: huỷ ctx thì ProduceSync thôi chờ và trả lỗi. Producer không còn tự
// bỏ bản ghi vì thiếu topic, nên đây là đường ra của người gọi; tắt êm của normalizer và event-sink
// dựa vào nó. ProduceSync chạy ở goroutine riêng để bài đỏ ngay thay vì treo khi lời hứa này sai.
func TestProducer_UnknownTopicStopsOnCancel(t *testing.T) {
	t.Parallel()
	p := newProducer(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	start := time.Now() // bấm trước khi hẹn giờ huỷ: bấm sau thì máy bận làm số đo ngắn hơn hẹn
	time.AfterFunc(2*time.Second, cancel)
	done := make(chan error, 1)
	go func() { done <- p.ProduceSync(ctx, records(testkit.Name(t, "missing"), 1)...) }()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("ProduceSync vào topic không có = %v, muốn context.Canceled", err)
		}
		if took := time.Since(start); took < 2*time.Second {
			t.Errorf("trả về sau %v, trước khi ctx bị huỷ", took)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("ctx đã huỷ mà ProduceSync vẫn chờ topic")
	}
}

// Close sau một Poll chưa Commit (rebalance đang bị chặn) trả về trong hạn của ctx, không treo:
// tắt êm của target phụ thuộc vào điều này.
func TestCloseAfterUncommittedPollIsBounded(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	p, err := kafkax.NewProducer(kafkax.Config{Brokers: testkit.KafkaBrokers()})
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	defer p.Close()
	if err := p.ProduceSync(t.Context(), records(topic, 1)...); err != nil {
		t.Fatalf("ProduceSync: %v", err)
	}
	c := newConsumer(t, testkit.Name(t, "group"), topic)
	pollN(t, c, 1)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start := time.Now()
	c.Close(ctx)
	if elapsed := time.Since(start); elapsed > 6*time.Second {
		t.Errorf("Close mất %v, muốn trong hạn 5s của ctx", elapsed)
	}
}

func TestNewWithoutBrokers(t *testing.T) {
	t.Parallel()
	if _, err := kafkax.NewProducer(kafkax.Config{}); !errors.Is(err, kafkax.ErrNoBrokers) {
		t.Errorf("NewProducer(không broker) = %v, muốn ErrNoBrokers", err)
	}
	if _, err := kafkax.NewConsumer(kafkax.Config{}, "g", "t"); !errors.Is(err, kafkax.ErrNoBrokers) {
		t.Errorf("NewConsumer(không broker) = %v, muốn ErrNoBrokers", err)
	}
}

func newProducer(t *testing.T) *kafkax.Producer {
	t.Helper()
	p, err := kafkax.NewProducer(kafkax.Config{Brokers: testkit.KafkaBrokers(), ClientID: "kafkax-test"})
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	t.Cleanup(p.Close)
	return p
}

// holdN đọc bằng PollHeld tới khi đủ n bản ghi; rebalance vẫn bị giữ khi trả về.
func holdN(t *testing.T, c *kafkax.Consumer, n int) []*kgo.Record {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	var got []*kgo.Record
	for len(got) < n {
		if time.Now().After(deadline) {
			t.Fatalf("PollHeld mới được %d/%d bản ghi sau 30 s", len(got), n)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		recs, err := c.PollHeld(ctx)
		cancel()
		if err != nil {
			t.Fatalf("PollHeld: %v", err)
		}
		got = append(got, recs...)
	}
	return got
}

// Event Sink ghi dải của lô vào metadata trước INSERT rồi có thể chết: thành
// viên kế tiếp phải đọc được đúng metadata đó, và đọc lại từ đúng offset đã commit.
func TestCommitPositions_MetadataSurvivesRestart(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	group := testkit.Name(t, "group")
	if err := newProducer(t).ProduceSync(t.Context(), records(topic, 4)...); err != nil {
		t.Fatalf("ProduceSync: %v", err)
	}

	first := newConsumer(t, group, topic)
	holdN(t, first, 4)
	if pos, ok := first.Committed(topic, 0); ok {
		t.Errorf("Committed khi nhóm chưa commit lần nào = %+v, muốn không có", pos)
	}
	want := kafkax.Position{Topic: topic, Partition: 0, Offset: 1, Metadata: "siem-sink-batch/1|1|3"}
	if err := first.CommitPositions(t.Context(), []kafkax.Position{want}); err != nil {
		t.Fatalf("CommitPositions: %v", err)
	}
	if got, ok := first.Committed(topic, 0); !ok || got != want {
		t.Errorf("Committed ngay sau commit = %+v, %v, muốn %+v", got, ok, want)
	}
	first.Close(t.Context())

	second := newConsumer(t, group, topic)
	defer second.Close(context.Background())
	if diff := cmp.Diff([]string{"rec-1", "rec-2", "rec-3"}, values(holdN(t, second, 3))); diff != "" {
		t.Errorf("thành viên sau đọc lại (-muốn +nhận):\n%s", diff)
	}
	if got, ok := second.Committed(topic, 0); !ok || got != want {
		t.Errorf("Committed của thành viên sau = %+v, %v, muốn %+v", got, ok, want)
	}
	// Commit không metadata xoá khai báo cũ, không để lại giá trị mặc định của thư viện.
	done := kafkax.Position{Topic: topic, Partition: 0, Offset: 4}
	if err := second.CommitPositions(t.Context(), []kafkax.Position{done}); err != nil {
		t.Fatalf("CommitPositions: %v", err)
	}
	second.Close(t.Context())

	third := newConsumer(t, group, topic)
	defer third.Close(context.Background())
	if err := newProducer(t).ProduceSync(t.Context(), records(topic, 1)...); err != nil {
		t.Fatalf("ProduceSync: %v", err)
	}
	holdN(t, third, 1)
	if got, ok := third.Committed(topic, 0); !ok || got != done {
		t.Errorf("Committed của thành viên thứ ba = %+v, %v, muốn %+v", got, ok, done)
	}
}

// Thành viên thứ hai vào nhóm giữa lúc thành viên đầu giữ một lô: partition chưa được chuyển, và
// commit của lô đang giữ vẫn được nhận. Buông ra thì hai bên chia nhau, không bản ghi nào bị đọc
// hai lần hay bị bỏ qua.
func TestPollHeld_BlocksRebalanceUntilAllowed(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 2)
	group := testkit.Name(t, "group")
	// Chọn partition bằng tay để chắc chắn cả hai partition đều có bản ghi.
	p := testkit.Producer(t, kgo.RecordPartitioner(kgo.ManualPartitioner()))
	produce := func(prefix string) {
		t.Helper()
		var recs []*kgo.Record
		for part := range int32(2) {
			for i := range 3 {
				recs = append(recs, &kgo.Record{Topic: topic, Partition: part, Value: fmt.Appendf(nil, "%s-%d-%d", prefix, part, i)})
			}
		}
		if err := p.ProduceSync(t.Context(), recs...).FirstErr(); err != nil {
			t.Fatalf("ProduceSync: %v", err)
		}
	}
	produce("a")
	first := newConsumer(t, group, topic)
	defer first.Close(context.Background())
	held := holdN(t, first, 6)
	last := map[int32]int64{}
	for _, r := range held {
		last[r.Partition] = max(last[r.Partition], r.Offset)
	}

	second := newConsumer(t, group, topic)
	defer second.Close(context.Background())
	reads := make(chan []string, 100) // đủ cho mọi lô của test, để vòng đọc không bao giờ bị chặn
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	loop := func(c *kafkax.Consumer) {
		for ctx.Err() == nil {
			recs, err := c.Poll(ctx)
			if err == nil && len(recs) > 0 {
				err = c.Commit(ctx, recs...)
			} else {
				c.AllowRebalance()
			}
			if ctx.Err() == nil && err != nil {
				t.Errorf("vòng đọc: %v", err)
				return
			}
			if len(recs) > 0 {
				reads <- values(recs)
			}
		}
	}
	go loop(second)

	select {
	case r := <-reads:
		t.Fatalf("thành viên thứ hai đọc được %v trong lúc thành viên đầu còn giữ lô", r)
	case <-time.After(4 * time.Second): // đủ để JoinGroup của thành viên hai tới coordinator và heartbeat (3 s) báo cho thành viên đầu
	}
	var pos []kafkax.Position
	for part, off := range last {
		pos = append(pos, kafkax.Position{Topic: topic, Partition: part, Offset: off + 1})
	}
	if err := first.CommitPositions(t.Context(), pos); err != nil {
		t.Fatalf("CommitPositions khi có rebalance đang chờ: %v", err)
	}
	first.AllowRebalance()
	go loop(first)

	produce("b")
	got := map[string]int{}
	timeout := time.After(30 * time.Second)
	for len(got) < 6 {
		select {
		case r := <-reads:
			for _, v := range r {
				got[v]++
			}
		case <-timeout:
			t.Fatalf("sau 30 s mới đọc được %v", got)
		}
	}
	want := map[string]int{"b-0-0": 1, "b-0-1": 1, "b-0-2": 1, "b-1-0": 1, "b-1-1": 1, "b-1-2": 1}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("bản ghi đọc sau khi chia lại (-muốn +nhận):\n%s", diff)
	}
}

// Bị nhóm loại trong lúc giữ lô: commit phải báo ErrFenced để người gọi bỏ lô, không được coi là
// lỗi tạm thời rồi ghi tiếp partition của người khác.
func TestCommitPositions_FencedAfterEviction(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	group := testkit.Name(t, "group")
	if err := newProducer(t).ProduceSync(t.Context(), records(topic, 2)...); err != nil {
		t.Fatalf("ProduceSync: %v", err)
	}
	c := newConsumer(t, group, topic)
	defer c.Close(context.Background())
	holdN(t, c, 2)
	evict(t, group)

	err := c.CommitPositions(t.Context(), []kafkax.Position{{Topic: topic, Offset: 2}})
	if !errors.Is(err, kafkax.ErrFenced) {
		t.Errorf("CommitPositions sau khi bị loại = %v, muốn ErrFenced", err)
	}
	if pos, ok := c.Committed(topic, 0); ok {
		t.Errorf("Committed sau commit bị từ chối = %+v, muốn không có", pos)
	}
}

// evict xoá mọi thành viên khỏi nhóm từ bên ngoài, giống broker làm khi hết session timeout.
func evict(t *testing.T, group string) {
	t.Helper()
	cl := testkit.Producer(t)
	described, err := testkit.Admin(t).DescribeGroups(t.Context(), group)
	if err != nil {
		t.Fatalf("DescribeGroups: %v", err)
	}
	req := kmsg.NewPtrLeaveGroupRequest()
	req.Group = group
	for _, m := range described[group].Members {
		member := kmsg.NewLeaveGroupRequestMember()
		member.MemberID = m.MemberID
		req.Members = append(req.Members, member)
	}
	resp, err := req.RequestWith(t.Context(), cl)
	if err == nil {
		err = kerr.ErrorForCode(resp.ErrorCode)
	}
	if err != nil || len(req.Members) == 0 {
		t.Fatalf("loại %d thành viên khỏi %s: %v", len(req.Members), group, err)
	}
}
