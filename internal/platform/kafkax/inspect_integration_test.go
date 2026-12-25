//go:build integration

package kafkax_test

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// inspector tạo Inspector đóng khi bài kết thúc.
func inspector(t *testing.T, cfg kafkax.Config) *kafkax.Inspector {
	t.Helper()
	i, err := kafkax.NewInspector(cfg)
	if err != nil {
		t.Fatalf("NewInspector: %v", err)
	}
	t.Cleanup(i.Close)
	return i
}

// committed hỏi offset đã chốt, hỏi lại khi broker báo lỗi tạm thời: nhóm có tên mới tinh thì Kafka
// có thể chưa kịp cử broker giữ nó. Mã sản phẩm cũng xử lý như vậy, ở nhịp kế của việc gọi nó.
func committed(t *testing.T, i *kafkax.Inspector, group, topic string) map[int32]int64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	for {
		got, err := i.Committed(ctx, group, topic)
		if err == nil {
			return got
		}
		if errclass.Of(err) != errclass.Transient || ctx.Err() != nil {
			t.Fatalf("Committed: %v", err)
		}
		time.Sleep(100 * time.Millisecond) // nhịp thăm dò có hạn, không phải chờ cho đủ lâu
	}
}

// Đi hết đường: topic trống, ghi 5 bản ghi, nhóm chốt 3. "Chưa chốt" phải vắng mặt chứ không phải
// 0, vì đối soát bỏ qua partition chưa chốt và coi 0 là "đã đọc hết tới 0".
func TestInspector_BoundsAndCommitted(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 2)
	group := testkit.Name(t, "inspect")
	cfg := kafkax.Config{Brokers: testkit.KafkaBrokers()}
	i := inspector(t, cfg)

	empty, err := i.Bounds(t.Context(), topic, time.Time{})
	if err != nil {
		t.Fatalf("Bounds topic trống: %v", err)
	}
	if empty.TopicID == ([16]byte{}) {
		t.Error("TopicID toàn số 0")
	}
	if diff := cmp.Diff(map[int32]int64{0: 0, 1: 0}, empty.End); diff != "" {
		t.Errorf("End của topic trống (-muốn +nhận):\n%s", diff)
	}
	if none := committed(t, i, group, topic); len(none) != 0 {
		t.Errorf("Committed của nhóm chưa có = %v, muốn rỗng", none)
	}

	p, err := kafkax.NewProducer(cfg)
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	t.Cleanup(p.Close)
	recs := records(topic, 5) // cùng khoá nên cùng một partition
	if err := p.ProduceSync(t.Context(), recs...); err != nil {
		t.Fatalf("ProduceSync: %v", err)
	}
	busy := recs[0].Partition
	c := newConsumer(t, group, topic)
	t.Cleanup(func() { c.Close(t.Context()) })
	if err := c.Commit(t.Context(), pollN(t, c, 5)[:3]...); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	got, err := i.Bounds(t.Context(), topic, time.Time{})
	if err != nil {
		t.Fatalf("Bounds: %v", err)
	}
	want := kafkax.Bounds{TopicID: empty.TopicID, Start: map[int32]int64{0: 0, 1: 0}, End: map[int32]int64{busy: 5, 1 - busy: 0}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Bounds (-muốn +nhận):\n%s", diff)
	}
	if diff := cmp.Diff(map[int32]int64{busy: 3}, committed(t, i, group, topic)); diff != "" {
		t.Errorf("Committed (-muốn +nhận):\n%s", diff)
	}
}

// Since phải trỏ đúng bản ghi đầu tiên từ mốc trở đi, kể cả hai đầu: mốc trước mọi bản ghi, và mốc sau
// mọi bản ghi. Đối soát lấy nó làm trần 6 ngày; trỏ quá sớm là đọc bù thứ kho đã xoá đúng hạn.
func TestInspector_Since(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	cfg := kafkax.Config{Brokers: testkit.KafkaBrokers()}
	i := inspector(t, cfg)
	p, err := kafkax.NewProducer(cfg)
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	t.Cleanup(p.Close)
	now := time.Now().Truncate(time.Millisecond)
	recs := records(topic, 4)
	for n, age := range []time.Duration{9 * 24 * time.Hour, 7 * 24 * time.Hour, 2 * 24 * time.Hour, 0} {
		recs[n].Timestamp = now.Add(-age)
		if err := p.ProduceSync(t.Context(), recs[n]); err != nil {
			t.Fatalf("ProduceSync: %v", err)
		}
	}
	for _, c := range []struct {
		name  string
		since time.Time
		want  map[int32]int64
	}{
		{"sáu ngày trước", now.Add(-6 * 24 * time.Hour), map[int32]int64{0: 2}},
		{"đúng giờ của một bản ghi", now.Add(-7 * 24 * time.Hour), map[int32]int64{0: 1}},
		{"trước mọi bản ghi", now.Add(-30 * 24 * time.Hour), map[int32]int64{0: 0}},
		{"sau mọi bản ghi", now.Add(time.Hour), map[int32]int64{0: 4}},
		{"không hỏi", time.Time{}, nil},
	} {
		b, err := i.Bounds(t.Context(), topic, c.since)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if diff := cmp.Diff(c.want, b.Since); diff != "" {
			t.Errorf("%s: Since (-muốn +nhận):\n%s", c.name, diff)
		}
	}
}

// Một broker từ chối kết nối: partition nó dẫn đầu thì vắng mặt và có lỗi, các partition kia vẫn có đủ số.
// Trả rỗng hết thì một broker hỏng làm mù cả số đo tồn đọng lẫn phép đo hàng đợi. Broker "hỏng" bằng cách
// lái đường quay số vào một cổng không ai nghe, vì lab dùng chung.
func TestInspector_OneBrokerRefuses(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 6)
	brokers, err := testkit.Admin(t).ListBrokers(t.Context())
	if err != nil {
		t.Fatalf("ListBrokers: %v", err)
	}
	whole, err := inspector(t, kafkax.Config{Brokers: testkit.KafkaBrokers()}).Sizes(t.Context(), topic)
	if err != nil {
		t.Fatalf("Sizes khi mọi broker sống: %v", err)
	}
	dead := whole.Leader[0]
	alive := map[int32]int64{} // topic trống nên cỡ và offset đều là 0
	for p, leader := range whole.Leader {
		if leader != dead {
			alive[p] = 0
		}
	}
	var down string
	for _, b := range brokers {
		if b.NodeID == dead {
			down = net.JoinHostPort(b.Host, strconv.Itoa(int(b.Port)))
		}
	}
	if down == "" || len(alive) == 0 || len(alive) == 6 {
		t.Fatalf("broker %d ở %q dẫn đầu %d trong 6 partition: bài không thử được điều nó nói", dead, down, 6-len(alive))
	}
	i := inspector(t, kafkax.Config{Brokers: testkit.KafkaBrokers(), Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == down {
			addr = "127.0.0.1:1"
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}})

	s, err := i.Sizes(t.Context(), topic)
	if diff := cmp.Diff(alive, s.Bytes); diff != "" || err == nil {
		t.Errorf("Sizes: lỗi %v; Bytes (-muốn +nhận):\n%s", err, diff)
	}
	b, err := i.Bounds(t.Context(), topic, time.Now().Add(-time.Hour))
	if err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Errorf("Bounds: lỗi %v; muốn một lỗi nói vì sao thiếu, không thì đối soát tưởng đã kiểm đủ", err)
	}
	for name, got := range map[string]map[int32]int64{"Start": b.Start, "End": b.End, "Since": b.Since} {
		if diff := cmp.Diff(alive, got); diff != "" {
			t.Errorf("%s (-muốn +nhận):\n%s", name, diff)
		}
	}
}

// Topic không có thì phải là lỗi, không phải biên rỗng: biên rỗng làm đối soát tưởng không có gì để
// kiểm.
func TestInspector_UnknownTopic(t *testing.T) {
	t.Parallel()
	i := inspector(t, kafkax.Config{Brokers: testkit.KafkaBrokers()})
	if b, err := i.Bounds(t.Context(), testkit.Name(t, "missing"), time.Time{}); err == nil {
		t.Errorf("Bounds topic không có = %+v, muốn lỗi", b)
	}
}
