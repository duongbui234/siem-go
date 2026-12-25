//go:build integration

package kafkax_test

import (
	"bytes"
	"context"
	"log/slog"
	"math"
	"math/rand/v2"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// queueRetention là retention.bytes của topic trong các bài ở tệp này: bằng cỡ thật của bản cài khai 1
// EPS, để một bài chỉ phải ghi vài MB.
const queueRetention = 16_000_000

// queueTopic tạo topic có trần dung lượng và đoạn như sản phẩm, xoá khi bài xong. Tạo kèm cấu hình ngay,
// thay vì tạo rồi sửa, để không broker nào kịp trả lời trần cũ.
func queueTopic(t *testing.T, partitions int32) string {
	t.Helper()
	name := testkit.Name(t, "queue")
	adm := testkit.Admin(t)
	retention, segment := strconv.Itoa(queueRetention), strconv.Itoa(queueRetention/8)
	resp, err := adm.CreateTopic(t.Context(), partitions, 3, map[string]*string{"retention.bytes": &retention, "segment.bytes": &segment}, name)
	if err == nil {
		err = resp.Err
	}
	if err != nil {
		t.Fatalf("tạo topic %s: %v", name, err)
	}
	t.Cleanup(func() {
		if _, err := adm.DeleteTopics(context.Background(), name); err != nil {
			t.Logf("xoá topic %s: %v", name, err)
		}
	})
	testkit.WaitTopic(t, name, partitions, 3)
	return name
}

// lines sinh n bản ghi như dòng log thật: phần đầu giống nhau nên nén được, phần sau thì không. size là
// cỡ gần đúng của một bản ghi trước khi nén.
func lines(rnd *rand.Rand, topic string, n, size int) []*kafkax.Record {
	recs := make([]*kafkax.Record, n)
	for i := range recs {
		v := bytes.Repeat([]byte("sshd[1]: Failed password for root "), size/68+1)
		for len(v) < size {
			v = append(v, byte(rnd.IntN(256))) //nolint:gosec // G115: dưới 256
		}
		recs[i] = &kafkax.Record{Topic: topic, Value: v}
	}
	return recs
}

// queue là một Fill đang chạy trên Kafka thật, cùng producer mang Hook của nó và công tắc của riêng đường
// hỏi số đo: cắt công tắc thì ghi vẫn được mà đo thì không.
type queue struct {
	*kafkax.Fill
	reg  *prometheus.Registry
	prod *kafkax.Producer
	link *testkit.Dialer
	stop func() // tắt êm phép đo, như khi tiến trình nhận SIGTERM; gọi lại lần nữa thì không sao
}

// startQueue dựng queue cho topic với nhóm đọc group, và chờ tới lần đo đầu tiên. dir là chỗ giữ mẫu đo qua lần khởi động lại, rỗng là không giữ.
func startQueue(t *testing.T, topic, group, dir string) queue {
	t.Helper()
	q := queue{reg: prometheus.NewRegistry(), link: testkit.NewDialer(t)}
	var err error
	q.Fill, err = kafkax.NewFill(kafkax.FillConfig{
		Kafka: kafkax.Config{Brokers: testkit.KafkaBrokers(), Dial: q.link.Dial},
		Topic: topic, Readers: []string{group}, Dir: dir,
	}, slog.New(slog.DiscardHandler), q.reg)
	if err != nil {
		t.Fatalf("NewFill: %v", err)
	}
	q.prod, err = kafkax.NewProducer(kafkax.Config{Brokers: testkit.KafkaBrokers()}, q.Hook())
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	t.Cleanup(q.prod.Close)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- q.Run(ctx) }()
	q.stop = sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Fill.Run = %v, muốn nil khi ctx huỷ", err)
		}
	})
	t.Cleanup(q.stop)
	if ok, why := q.Open(); ok {
		t.Errorf("Open trước lần đo đầu tiên = true (%s)", why)
	}
	first, stop := context.WithTimeout(t.Context(), time.Minute) // hai nhịp hỏng đầu vẫn còn dư
	defer stop()
	if err := q.Wait(first); err != nil {
		t.Fatalf("chưa đo được lần nào sau một phút: %v", err)
	}
	return q
}

// metric trả một số đo không có nhãn nào ngoài topic; NaN khi vắng.
func (q queue) metric(t *testing.T, name string) float64 {
	t.Helper()
	families, err := q.reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	for _, f := range families {
		if f.GetName() == name {
			return f.GetMetric()[0].GetGauge().GetValue()
		}
	}
	return math.NaN()
}

// Bốn câu hỏi mà phép đo cần, trên một topic có một partition bận và một partition trống. Topic không có
// thì phải là lỗi: "không byte nào" sẽ đọc là hàng đợi trống.
func TestInspector_Sizes(t *testing.T) {
	t.Parallel()
	topic := queueTopic(t, 2)
	cfg := kafkax.Config{Brokers: testkit.KafkaBrokers()}
	i := inspector(t, cfg)
	p, err := kafkax.NewProducer(cfg)
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	t.Cleanup(p.Close)
	before := time.Now().Add(-time.Second)
	recs := records(topic, 5) // cùng khoá nên cùng một partition
	if err := p.ProduceSync(t.Context(), recs...); err != nil {
		t.Fatalf("ProduceSync: %v", err)
	}
	busy := recs[0].Partition

	s, err := i.Sizes(t.Context(), topic)
	if err != nil {
		t.Fatalf("Sizes: %v", err)
	}
	if s.Bytes[busy] <= 61 || s.Bytes[1-busy] != 0 || len(s.Bytes) != 2 {
		t.Errorf("Bytes = %v, muốn partition %d có dữ liệu và partition kia là 0", s.Bytes, busy)
	}
	if s.Usable <= 0 {
		t.Errorf("Usable = %d, muốn chỗ trống của ổ đĩa", s.Usable)
	}
	if len(s.Leader) != 2 || slices.Contains([]int32{s.Leader[0], s.Leader[1]}, 0) { // broker của lab là 1, 2, 3
		t.Errorf("Leader = %v", s.Leader)
	}
	if n, err := i.RetentionBytes(t.Context(), topic); err != nil || n != queueRetention {
		t.Errorf("RetentionBytes = %d, %v; muốn %d", n, err, queueRetention)
	}
	oldest, err := i.Oldest(t.Context(), topic)
	if err != nil {
		t.Fatalf("Oldest: %v", err)
	}
	if at, ok := oldest[busy]; len(oldest) != 1 || !ok || at.Before(before) || at.After(time.Now().Add(time.Second)) {
		t.Errorf("Oldest = %v, muốn chỉ partition %d với giờ vừa ghi", oldest, busy)
	}

	missing := testkit.Name(t, "missing")
	if s, err := i.Sizes(t.Context(), missing); err == nil {
		t.Errorf("Sizes topic không có = %+v, muốn lỗi", s)
	}
	if n, err := i.RetentionBytes(t.Context(), missing); err == nil {
		t.Errorf("RetentionBytes topic không có = %d, muốn lỗi", n)
	}
}

// Số byte Hook đếm phải khớp cỡ Kafka báo, sai không quá 1%: mọi phép tính lúc mất số đo dựa vào nó. Lô
// nhỏ và lô to thử riêng, vì ở lô nhỏ phần đầu lô, thứ franz-go không báo, chiếm gần một phần ba. Cắt
// đường hỏi rồi mới ghi, nên con số Fill đưa ra chỉ có thể đến từ Hook.
func TestFill_OwnBytesMatchKafka(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name          string
		batches, size int
		lines         int // số bản ghi mỗi lần gửi
	}{
		{name: "lô một dòng ngắn", batches: 200, lines: 1, size: 100},
		{name: "lô to", batches: 40, lines: 150, size: 1500},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			topic := queueTopic(t, 3)
			q := startQueue(t, topic, testkit.Name(t, "reader"), "")
			q.link.Cut()
			rnd := rand.New(rand.NewPCG(9, 1)) //nolint:gosec // G404: dữ liệu thử, cần lặp lại được
			for range tt.batches {
				if err := q.prod.ProduceSync(t.Context(), lines(rnd, topic, tt.lines, tt.size)...); err != nil {
					t.Fatalf("ProduceSync: %v", err)
				}
			}
			s, err := inspector(t, kafkax.Config{Brokers: testkit.KafkaBrokers()}).Sizes(t.Context(), topic)
			if err != nil {
				t.Fatalf("Sizes: %v", err)
			}
			kafka := float64(max(s.Bytes[0], s.Bytes[1], s.Bytes[2]))
			// Hook chạy trên goroutine của thư viện nên có thể tới sau khi ProduceSync đã trả về.
			var own float64
			for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
				if own = q.metric(t, "siem_queue_fill_ratio") * queueRetention; math.Abs(own-kafka) <= kafka/100 {
					break
				}
			}
			t.Logf("tự đếm %.0f byte, Kafka báo %.0f byte (%v)", own, kafka, s.Bytes)
			if kafka == 0 || math.Abs(own-kafka) > kafka/100 {
				t.Errorf("tự đếm %.0f byte, Kafka báo %.0f: lệch quá 1%%", own, kafka)
			}
		})
	}
}

// Cả đường đi trên Kafka thật: một phần đã đọc, rồi mất hẳn số đo, rồi lũ. Người ghi phải dừng khi phần
// chưa đọc còn dưới retention.bytes, là lúc Kafka chưa được phép xoá đoạn nào chưa đọc. Hỏi lại được và
// nhóm đã đọc hết thì Wait trả về.
func TestFill_StopsRealWriter_INV01(t *testing.T) {
	t.Parallel()
	topic, group := queueTopic(t, 1), testkit.Name(t, "reader")
	q := startQueue(t, topic, group, "")
	insp := inspector(t, kafkax.Config{Brokers: testkit.KafkaBrokers()})
	size := func() int64 {
		s, err := insp.Sizes(t.Context(), topic)
		if err != nil {
			t.Fatalf("Sizes: %v", err)
		}
		return s.Bytes[0]
	}
	rnd := rand.New(rand.NewPCG(9, 2)) //nolint:gosec // G404: dữ liệu thử, cần lặp lại được
	total := 0
	write := func() {
		if err := q.prod.ProduceSync(t.Context(), lines(rnd, topic, 100, 2000)...); err != nil {
			t.Fatalf("ProduceSync: %v", err)
		}
		total += 100
	}
	for range 20 {
		write()
	}
	read := size() // mọi thứ tới đây sẽ được đọc
	c := newConsumer(t, group, topic)
	t.Cleanup(func() { c.Close(context.Background()) })
	if err := c.Commit(t.Context(), pollN(t, c, total)...); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	// Chờ một lần đo thấy nhóm đã đọc hết: mức đầy về gần 0.
	for deadline := time.Now().Add(time.Minute); q.metric(t, "siem_queue_fill_ratio") > 0.01; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("nhóm đã đọc hết mà mức đầy vẫn là %.2f", q.metric(t, "siem_queue_fill_ratio"))
		}
	}

	q.link.Cut()
	for deadline := time.Now().Add(2 * time.Minute); ; {
		if ok, _ := q.Open(); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("ghi hai phút mà Fill chưa đóng")
		}
		write()
	}
	unread := float64(size()-read) / queueRetention
	_, why := q.Open()
	t.Logf("đóng khi phần chưa đọc là %.1f%% retention.bytes: %s", unread*100, why)
	if unread < 0.85 || unread >= 1 {
		t.Errorf("đóng khi phần chưa đọc là %.1f%% retention.bytes, muốn quanh 90%% và dưới 100%%", unread*100)
	}
	if got := q.metric(t, "siem_queue_stopped"); got != 1 {
		t.Errorf("siem_queue_stopped = %v khi đang đóng, muốn 1", got)
	}

	q.link.Restore()
	if err := c.Commit(t.Context(), pollN(t, c, total-2000)...); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	reopen, stop := context.WithTimeout(t.Context(), time.Minute)
	defer stop()
	if err := q.Wait(reopen); err != nil {
		t.Errorf("đo lại được và nhóm đã đọc hết mà Wait vẫn chờ: %v", err)
	}
	b, err := insp.Bounds(t.Context(), topic, time.Time{})
	if err != nil {
		t.Fatalf("Bounds: %v", err)
	}
	if diff := cmp.Diff(map[int32]int64{0: int64(total)}, b.End); diff != "" {
		t.Errorf("End (-muốn +nhận):\n%s", diff)
	}
}

// TestFill_RemembersAcrossRestart_INV01 là TD-38 trên Kafka thật: phần đã đọc là hàng vạn dòng ngắn, phần chưa đọc là vài chục dòng rất dài. Phép đo bật lại mà không có trí nhớ thì
// tưởng hàng đợi gần trống; có trí nhớ thì nói đúng ngay ở lần đo đầu tiên, và một đợt lũ sau đó, không lần đo nào nữa, vẫn bị chặn kịp.
func TestFill_RemembersAcrossRestart_INV01(t *testing.T) {
	t.Parallel()
	topic, group, dir := queueTopic(t, 1), testkit.Name(t, "reader"), t.TempDir()
	insp := inspector(t, kafkax.Config{Brokers: testkit.KafkaBrokers()})
	size := func() float64 {
		s, err := insp.Sizes(t.Context(), topic)
		if err != nil {
			t.Fatalf("Sizes: %v", err)
		}
		return float64(s.Bytes[0])
	}
	rnd := rand.New(rand.NewPCG(38, 1)) //nolint:gosec // G404: dữ liệu thử, cần lặp lại được
	write := func(q queue, n, each int) {
		if err := q.prod.ProduceSync(t.Context(), lines(rnd, topic, n, each)...); err != nil {
			t.Fatalf("ProduceSync: %v", err)
		}
	}

	before := startQueue(t, topic, group, dir)
	const short = 20_000
	write(before, short, 100)
	c := newConsumer(t, group, topic)
	t.Cleanup(func() { c.Close(context.Background()) })
	if err := c.Commit(t.Context(), pollN(t, c, short)...); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	read := size()
	for range 40 {
		write(before, 1, 400_000)
	}
	unread := (size() - read) / queueRetention
	before.stop()

	blind := startQueue(t, topic, group, "")
	if got := blind.metric(t, "siem_queue_fill_ratio"); got > unread/2 {
		t.Errorf("đối chứng: không có trí nhớ mà nói %.1f%%, thật %.1f%%; bài không thử được điều nó nói", got*100, unread*100)
	}
	blind.stop()

	after := startQueue(t, topic, group, dir)
	after.link.Cut()
	got := after.metric(t, "siem_queue_fill_ratio")
	t.Logf("chưa đọc %.1f%%; bật lại không trí nhớ nói %.1f%%, có trí nhớ nói %.1f%%", unread*100, blind.metric(t, "siem_queue_fill_ratio")*100, got*100)
	if got < unread || got > unread+0.1 { // mẫu chứa chỗ đang đọc được tính cả, nên luôn dư một chút
		t.Errorf("có trí nhớ mà nói %.1f%%, thật %.1f%%", got*100, unread*100)
	}
	for deadline := time.Now().Add(2 * time.Minute); ; {
		if ok, _ := after.Open(); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("ghi hai phút mà Fill chưa đóng")
		}
		write(after, 100, 2000)
	}
	if stopped := (size() - read) / queueRetention; stopped < 0.85 || stopped >= 1 {
		t.Errorf("đóng khi phần chưa đọc là %.1f%%, muốn quanh 90%% và dưới 100%%", stopped*100)
	}
}
