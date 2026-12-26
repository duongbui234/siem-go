//go:build integration

package kafkax_test

import (
	"context"
	"crypto/rand"
	"errors"
	"maps"
	"net"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/offsets"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// filled tạo topic một partition mang n bản ghi ở offset 0 tới n-1, giá trị là chính offset, và trả mẫu
// Slice của nó để bài điền dải.
func filled(t *testing.T, n int) kafkax.Slice {
	t.Helper()
	topic := testkit.Topic(t, 1)
	recs := make([]*kgo.Record, n)
	for i := range recs {
		recs[i] = &kgo.Record{Topic: topic, Value: []byte(strconv.Itoa(i))}
	}
	if err := testkit.Producer(t).ProduceSync(t.Context(), recs...).FirstErr(); err != nil {
		t.Fatalf("produce: %v", err)
	}
	b, err := inspector(t, kafkax.Config{Brokers: testkit.KafkaBrokers()}).Bounds(t.Context(), topic, time.Time{})
	if err != nil {
		t.Fatalf("Bounds: %v", err)
	}
	return kafkax.Slice{Topic: topic, TopicID: b.TopicID}
}

// read đọc hết dải [from, to) của s và trả các offset nhận được. Bài hỏng nếu quá 15 giây: ReadRange phải
// tự biết đã hết, không nhờ hạn chờ 30 giây của nó.
func read(t *testing.T, s kafkax.Slice, from, to int64) []int64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	s.Range = offsets.Range{From: from, To: to}
	var got []int64
	for r, err := range kafkax.ReadRange(ctx, kafkax.Config{Brokers: testkit.KafkaBrokers()}, s) {
		if err != nil {
			t.Fatalf("ReadRange %s: %v", s.Range, err)
		}
		if string(r.Value) != strconv.FormatInt(r.Offset, 10) {
			t.Errorf("offset %d mang giá trị %q", r.Offset, r.Value)
		}
		got = append(got, r.Offset)
	}
	return got
}

// seq trả các số từ from tới trước to.
func seq(from, to int64) []int64 {
	var out []int64
	for o := from; o < to; o++ {
		out = append(out, o)
	}
	return out
}

// TestReadRange_StopsAtEnd: đúng các bản ghi của dải, không hơn, và tự dừng: ở giữa topic, ở cuối topic
// khi không còn bản ghi nào để thấy là đã qua, và khi offset cuối của dải là dấu kết giao dịch.
func TestReadRange_StopsAtEnd(t *testing.T) {
	t.Parallel()
	s := filled(t, 100)
	tx := testkit.Producer(t, kgo.TransactionalID(testkit.Name(t, "tx")))
	if err := tx.BeginTransaction(); err != nil {
		t.Fatal(err)
	}
	for o := range int64(3) {
		if err := tx.ProduceSync(t.Context(), &kgo.Record{Topic: s.Topic, Value: []byte(strconv.FormatInt(100+o, 10))}).FirstErr(); err != nil {
			t.Fatalf("produce trong giao dịch: %v", err)
		}
	}
	if err := tx.EndTransaction(t.Context(), kgo.TryCommit); err != nil { // dấu kết nằm ở offset 103
		t.Fatalf("kết giao dịch: %v", err)
	}
	for _, c := range []struct {
		name     string
		from, to int64
		want     []int64
	}{
		{"giữa topic", 20, 30, seq(20, 30)},
		{"một bản ghi", 7, 8, seq(7, 8)},
		{"tới trước giao dịch", 90, 100, seq(90, 100)},
		{"kết thúc ở dấu giao dịch, cũng là cuối topic", 98, 104, seq(98, 103)},
		{"chỉ có dấu giao dịch", 103, 104, nil},
		{"dải rỗng", 5, 5, nil},
	} {
		if diff := cmp.Diff(c.want, read(t, s, c.from, c.to)); diff != "" {
			t.Errorf("%s (-muốn +được):\n%s", c.name, diff)
		}
	}
}

// trim xoá mọi bản ghi dưới offset to của partition 0, như Kafka làm khi hết hạn hay hết chỗ.
func trim(t *testing.T, topic string, to int64) {
	t.Helper()
	var at kadm.Offsets
	at.Add(kadm.Offset{Topic: topic, At: to})
	if _, err := testkit.Admin(t).DeleteRecords(t.Context(), at); err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}
}

// readTrimmed đọc hết dải của s, và trả các offset nhận được cùng quãng [From, Start) của từng *Trimmed.
// each được gọi ở mỗi bản ghi.
func readTrimmed(t *testing.T, s kafkax.Slice, each func(offset int64)) (got []int64, trimmed []offsets.Range) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	for r, err := range kafkax.ReadRange(ctx, kafkax.Config{Brokers: testkit.KafkaBrokers()}, s) {
		if gone, ok := errors.AsType[*kafkax.Trimmed](err); ok {
			trimmed = append(trimmed, offsets.Range{From: gone.From, To: gone.Start})
			continue
		}
		if err != nil {
			t.Fatalf("ReadRange %s: %v", s.Range, err)
		}
		got = append(got, r.Offset)
		each(r.Offset)
	}
	return got, trimmed
}

// TestReadRange_TrimmedHead: Kafka đã xoá phần đầu thì người gọi nhận *Trimmed mang đúng quãng đã mất, tới
// offset đầu còn giữ, đúng một lần, rồi vẫn nhận phần còn lại.
func TestReadRange_TrimmedHead(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name             string
		trimTo, from, to int64
		trimmed          []offsets.Range
		want             []int64
	}{
		{"dải nằm trên chỗ xoá", 40, 40, 50, nil, seq(40, 50)},
		{"mất phần đầu", 40, 30, 50, []offsets.Range{{From: 30, To: 40}}, seq(40, 50)},
		{"mất cả dải", 40, 10, 20, []offsets.Range{{From: 10, To: 40}}, nil},
		{"topic không còn bản ghi nào", 100, 90, 100, []offsets.Range{{From: 90, To: 100}}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s := filled(t, 100)
			s.Range = offsets.Range{From: c.from, To: c.to}
			trim(t, s.Topic, c.trimTo)
			got, trimmed := readTrimmed(t, s, func(int64) {})
			if diff := cmp.Diff(c.trimmed, trimmed); diff != "" {
				t.Errorf("quãng đã mất (-muốn +được):\n%s", diff)
			}
			if diff := cmp.Diff(c.want, got); diff != "" {
				t.Errorf("bản ghi (-muốn +được):\n%s", diff)
			}
		})
	}
}

// TestReadRange_TrimmedWhileReading: Kafka xoá tới offset 50 ngay khi người gọi vừa nhận bản ghi đầu tiên.
// Bản ghi to và không nén được để client chỉ kịp lấy trước một phần: đọc tới đâu là tuỳ lúc, nhưng chỗ đứt
// phải được nói ra, và từ 50 trở đi không thiếu gì.
func TestReadRange_TrimmedWhileReading(t *testing.T) {
	t.Parallel()
	const n = 60
	s := kafkax.Slice{Topic: testkit.Topic(t, 1), To: n}
	producer := testkit.Producer(t)
	for range n {
		value := make([]byte, 200_000)
		_, _ = rand.Read(value)
		if err := producer.ProduceSync(t.Context(), &kgo.Record{Topic: s.Topic, Value: value}).FirstErr(); err != nil {
			t.Fatalf("produce: %v", err)
		}
	}
	b, err := inspector(t, kafkax.Config{Brokers: testkit.KafkaBrokers()}).Bounds(t.Context(), s.Topic, time.Time{})
	if err != nil {
		t.Fatalf("Bounds: %v", err)
	}
	s.TopicID = b.TopicID
	got, trimmed := readTrimmed(t, s, func(o int64) {
		if o == 0 {
			trim(t, s.Topic, 50)
		}
	})
	head := int64(len(got)) - 10 // phần đọc kịp trước chỗ đứt
	if diff := cmp.Diff([]offsets.Range{{From: head, To: 50}}, trimmed); diff != "" {
		t.Errorf("quãng đã mất (-muốn +được):\n%s", diff)
	}
	if head < 1 || head >= 50 || !slices.Equal(got, slices.Concat(seq(0, head), seq(50, n))) {
		t.Errorf("bản ghi = %v; muốn một đoạn liền từ 0, rồi đủ [50, 60)", got)
	}
}

// TestReadRange_PastEnd: dải nằm quá cuối topic là lỗi, không phải "đã đi hết dải": coi nó là hết thì người
// gọi ghi nhận những offset chưa hề có là không có bản ghi.
func TestReadRange_PastEnd(t *testing.T) {
	t.Parallel()
	s := filled(t, 5)
	s.Range = offsets.Range{From: 8, To: 12}
	var errs []error
	for r, err := range kafkax.ReadRange(t.Context(), kafkax.Config{Brokers: testkit.KafkaBrokers()}, s) {
		if r != nil {
			t.Errorf("đưa ra bản ghi ở offset %d", r.Offset)
		}
		errs = append(errs, err)
	}
	if len(errs) != 1 || !errors.Is(errs[0], kerr.OffsetOutOfRange) {
		t.Errorf("lỗi = %v, muốn đúng một lỗi OFFSET_OUT_OF_RANGE", errs)
	}
}

// TestReadRange_DoesNotMoveGroup: đọc lại một dải mà nhóm event-sink đã đi qua thì offset đã chốt của
// nhóm vẫn nguyên, và không có thành viên nào vào nhóm.
func TestReadRange_DoesNotMoveGroup(t *testing.T) {
	t.Parallel()
	s := filled(t, 50)
	group := testkit.Name(t, "read")
	cfg := kafkax.Config{Brokers: testkit.KafkaBrokers()}
	c, err := kafkax.NewConsumer(cfg, group, s.Topic)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if _, err := c.PollHeld(ctx); err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if err := c.CommitPositions(ctx, []kafkax.Position{{Topic: s.Topic, Offset: 40}}); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	c.Close(ctx)

	i := inspector(t, cfg)
	if diff := cmp.Diff(seq(10, 20), read(t, s, 10, 20)); diff != "" {
		t.Errorf("đọc lại (-muốn +được):\n%s", diff)
	}
	if got := committed(t, i, group, s.Topic); !maps.Equal(got, map[int32]int64{0: 40}) {
		t.Errorf("offset đã chốt sau khi đọc lại = %v, muốn {0: 40}", got)
	}
	groups, err := testkit.Admin(t).DescribeGroups(t.Context(), group)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(groups[group].Members); n != 0 {
		t.Errorf("nhóm có %d thành viên, muốn 0", n)
	}
}

// TestReadRange_BreakClosesClient: người gọi bỏ ngang thì mọi kết nối của client đọc đều đóng. Đối soát bỏ
// ngang mỗi khi ghi kho lỗi, nên rò ở đây là rò mỗi 5 phút.
func TestReadRange_BreakClosesClient(t *testing.T) {
	t.Parallel()
	s := filled(t, 20)
	s.Range = offsets.Range{From: 0, To: 20}
	var open, opened atomic.Int64
	var d net.Dialer
	cfg := kafkax.Config{Brokers: testkit.KafkaBrokers(), Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		open.Add(1)
		opened.Add(1)
		return &countedConn{Conn: c, open: &open}, nil
	}}
	for r, err := range kafkax.ReadRange(t.Context(), cfg, s) {
		if err != nil {
			t.Fatalf("ReadRange: %v", err)
		}
		if r.Offset == 3 {
			break
		}
	}
	if opened.Load() == 0 {
		t.Fatal("không kết nối nào đi qua bộ đếm: bài không đo gì")
	}
	for deadline := time.Now().Add(10 * time.Second); open.Load() != 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("còn %d/%d kết nối mở sau khi break", open.Load(), opened.Load())
		}
	}
}

// countedConn trừ bộ đếm khi đóng, đúng một lần.
type countedConn struct {
	net.Conn
	open   *atomic.Int64
	closed atomic.Bool
}

// Close đóng kết nối thật và trừ bộ đếm.
func (c *countedConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.open.Add(-1)
	}
	return c.Conn.Close()
}

// TestReadRange_Errors: mỗi ca đưa ra đúng một lỗi, không bản ghi nào, rồi dừng.
func TestReadRange_Errors(t *testing.T) {
	t.Parallel()
	s := filled(t, 5)
	s.Range = offsets.Range{From: 0, To: 5}
	other := s
	other.TopicID[0] ^= 0xff
	brokers := testkit.KafkaBrokers()
	for _, c := range []struct {
		name  string
		cfg   kafkax.Config
		slice kafkax.Slice
		want  error
	}{
		{"topic đã bị tạo lại", kafkax.Config{Brokers: brokers}, other, kafkax.ErrTopicRecreated},
		{"không có broker trong cấu hình", kafkax.Config{}, s, kafkax.ErrNoBrokers},
		{"Kafka chết", kafkax.Config{Brokers: []string{"127.0.0.1:1"}}, s, context.DeadlineExceeded},
		{"topic chưa được kiểm", kafkax.Config{Brokers: brokers, Ready: make(chan struct{})}, s, context.DeadlineExceeded},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			var errs []error
			for r, err := range kafkax.ReadRange(ctx, c.cfg, c.slice) {
				if r != nil {
					t.Errorf("đưa ra bản ghi ở offset %d", r.Offset)
				}
				errs = append(errs, err)
			}
			if len(errs) != 1 || !slices.ContainsFunc(errs, func(err error) bool { return errors.Is(err, c.want) }) {
				t.Errorf("lỗi = %v, muốn đúng một lỗi %v", errs, c.want)
			}
		})
	}
}

// TestOldestUnread: giờ của bản ghi cũ nhất chưa chốt, trên mọi partition. Nhóm chưa chốt gì thì tính từ đầu topic, phần Kafka đã xoá thì bỏ qua, đọc hết thì là "không có", và topic không có là lỗi chứ không phải "đã đọc hết".
func TestOldestUnread(t *testing.T) {
	t.Parallel()
	topic, group := testkit.Topic(t, 2), testkit.Name(t, "oldest")
	base := time.Now().Add(-time.Hour).Truncate(time.Millisecond)
	put := func(partition int32, minutes ...int) {
		t.Helper()
		for _, m := range minutes {
			rec := &kgo.Record{Topic: topic, Partition: partition, Value: []byte("x"), Timestamp: base.Add(time.Duration(m) * time.Minute)}
			if err := testkit.Producer(t, kgo.RecordPartitioner(kgo.ManualPartitioner())).ProduceSync(t.Context(), rec).FirstErr(); err != nil {
				t.Fatal(err)
			}
		}
	}
	commit := func(p0, p1 int64) {
		t.Helper()
		var o kadm.Offsets
		o.AddOffset(topic, 0, p0, -1)
		o.AddOffset(topic, 1, p1, -1)
		if err := testkit.Admin(t).CommitAllOffsets(t.Context(), group, o); err != nil {
			t.Fatal(err)
		}
	}
	cfg := kafkax.Config{Brokers: testkit.KafkaBrokers()}
	insp := inspector(t, cfg)
	committed(t, insp, group, topic) // chờ Kafka cử broker giữ nhóm mới
	want := func(what string, minute int) {
		t.Helper()
		at, ok, err := kafkax.OldestUnread(t.Context(), insp, cfg, group, topic, nil)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if ok != (minute >= 0) || ok && !at.Equal(base.Add(time.Duration(minute)*time.Minute)) {
			t.Errorf("%s: %v, %v; muốn phút %d", what, at, ok, minute)
		}
	}

	want("topic rỗng", -1)
	put(0, 10, 20, 30)
	put(1, 5, 25)
	want("nhóm chưa chốt gì", 5)
	commit(1, 1)
	want("đã đọc một bản ghi ở mỗi partition", 20)
	commit(3, 1)
	want("một partition đã đọc hết", 25)
	commit(3, 2)
	want("đọc hết", -1)
	commit(0, 2)
	trim(t, topic, 2)
	want("Kafka đã xoá hai bản ghi đầu", 30)

	// Giờ do người gọi đọc trong bản ghi thắng giờ Kafka.
	received := base.Add(-24 * time.Hour)
	if at, ok, err := kafkax.OldestUnread(t.Context(), insp, cfg, group, topic, func(*kafkax.Record) time.Time { return received }); err != nil || !ok || !at.Equal(received) {
		t.Errorf("giờ trong bản ghi: %v, %v, %v; muốn %v", at, ok, err, received)
	}
	if _, _, err := kafkax.OldestUnread(t.Context(), insp, cfg, group, topic+"-khong-co", nil); err == nil {
		t.Error("topic không có: muốn lỗi")
	}
}
