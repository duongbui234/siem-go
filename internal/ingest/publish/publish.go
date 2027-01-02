// Package publish ghi RawRecord vào ingest.raw qua một hàng đợi có hai trần byte, và đếm bản ghi
// đã nhận chỉ sau khi Kafka xác nhận (LLD 02 mục 3.7).
//
// Hai bất biến của gói:
//   - Không đệm vô hạn (INV-10): mỗi nguồn giữ tối đa PerSource byte, cả tiến trình tối đa Total
//     byte. Đầy thì Publish trả ErrBackpressure, PublishWait chặn; kết nối TCP/TLS chặn ở đó tức
//     là ngừng đọc socket, và nguồn tự chậm lại theo cửa sổ TCP. Cửa HTTP xin chỗ cho cả yêu cầu
//     bằng Admit và bị từ chối thay vì chờ (xem Batch). Trần riêng của nguồn để một nguồn ồn chỉ
//     làm nghẽn chính nó; trần chung để bộ nhớ không lớn theo số nguồn.
//   - "Đã nhận" nghĩa là đã bền: bộ đếm theo (nguồn, giờ) chỉ tăng trong callback xác nhận
//     của Kafka (acks=all), để F-04 so được với số event_id trong kho.
package publish

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/proto"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
)

// LineOverhead là số byte tính thêm cho mỗi dòng đang giữ, ngoài cỡ của chính nó: phong bì
// RawRecord, bản ghi của franz-go, callback. Không tính thì một lô toàn dòng ngắn tốn bộ nhớ gấp
// nhiều lần con số đang đếm (LLD 03 mục 3.7).
const LineOverhead = 512

const (
	// DefaultSourceQueueBytes là trần hàng đợi của một nguồn.
	DefaultSourceQueueBytes = 8 << 20
	// DefaultTotalQueueBytes là trần hàng đợi của cả tiến trình.
	DefaultTotalQueueBytes = 64 << 20
)

// ErrBackpressure nghĩa là một trong hai trần đã đầy; Publish không chặn.
var ErrBackpressure = errors.New("ingest queue full")

// Sender gửi một bản ghi Kafka không chờ xác nhận và gọi done khi có kết quả; kafkax.Producer
// thoả. Lỗi tạm thời phải được Sender tự thử lại: done(err) chỉ cho lỗi vĩnh viễn, và cho
// TryProduce khi bộ đệm đầy.
type Sender interface {
	// Produce chặn khi bộ đệm của producer đầy, tới khi có chỗ hay ctx huỷ. Cửa syslog dùng.
	Produce(ctx context.Context, rec *kafkax.Record, done func(*kafkax.Record, error))
	// TryProduce không chờ chỗ trong bộ đệm. Cửa HTTP dùng.
	TryProduce(rec *kafkax.Record, done func(*kafkax.Record, error))
}

// Limits là hai trần của hàng đợi, byte. Mỗi dòng tính là cỡ của nó cộng LineOverhead: cửa syslog
// lấy cỡ của RawRecord đã mã hoá, cửa HTTP lấy cỡ của thân. Giá trị ≤ 0 nghĩa là mặc định.
type Limits struct {
	PerSource int64
	Total     int64
}

// WithDefaults trả l với mọi trần ≤ 0 đã thay bằng mặc định.
func (l Limits) WithDefaults() Limits {
	if l.PerSource <= 0 {
		l.PerSource = DefaultSourceQueueBytes
	}
	if l.Total <= 0 {
		l.Total = DefaultTotalQueueBytes
	}
	return l
}

// Publisher ghi bản ghi của mọi nguồn vào một topic. Dùng chung giữa các goroutine được.
type Publisher struct {
	send    Sender
	topic   string
	limits  Limits
	counter *AckCounter
	m       metrics

	// mu bảo vệ các trường dưới và mọi trường của queue.
	mu sync.Mutex
	// sources giữ hàng đợi của từng nguồn đã từng gửi. Bảng nguồn có trần 10.000 dòng và không nguồn
	// nào bị xoá, nên map không lớn mãi.
	sources map[string]*queue
	// used là tổng byte đang giữ của mọi nguồn: bản ghi chờ Kafka và chỗ đã xin cho yêu cầu HTTP.
	used int64
	// inflight là số bản ghi đã giao cho Kafka mà chưa có kết quả. Stalled đọc số này chứ không
	// đọc used: chỗ đã xin cho một thân đang đọc chậm không nói gì về Kafka.
	inflight int
	// totalFree được Broadcast mỗi khi có byte được trả, cho người chờ trần chung.
	totalFree *sync.Cond
	// lastProgress là lần cuối Kafka trả kết quả, hoặc lúc bắt đầu có bản ghi chờ kết quả.
	lastProgress time.Time
}

// queue là phần hàng đợi của một nguồn.
type queue struct {
	used int64
	// free được Broadcast mỗi khi nguồn này được trả byte.
	free *sync.Cond
}

// New tạo Publisher ghi vào topic. Metric đăng ký vào reg; trùng tên là lỗi.
func New(send Sender, topic string, limits Limits, reg prometheus.Registerer) (*Publisher, error) {
	p := &Publisher{
		send:    send,
		topic:   topic,
		limits:  limits.WithDefaults(),
		counter: newAckCounter(),
		m:       newMetrics(),
		sources: map[string]*queue{},
	}
	p.totalFree = sync.NewCond(&p.mu)
	if err := p.m.register(reg, p.counter); err != nil {
		return nil, err
	}
	return p, nil
}

// Counter trả bộ đếm đã nhận theo (nguồn, giờ).
func (p *Publisher) Counter() *AckCounter { return p.counter }

// Publish đưa rec vào hàng đợi rồi gửi; trả ErrBackpressure ngay khi một trong hai trần đầy.
// done (có thể nil) được gọi đúng một lần khi Kafka xác nhận (nil) hoặc bản ghi thất bại hẳn,
// ở goroutine của producer nên done không được chặn. Bản ghi đã vào hàng đợi vẫn được gửi khi
// ctx bị huỷ sau đó: huỷ ctx là ngừng nhận thêm, không phải bỏ phần đã nhận.
func (p *Publisher) Publish(ctx context.Context, rec *ingestv1.RawRecord, done func(error)) error {
	return p.publish(ctx, rec, done, false)
}

// PublishWait như Publish nhưng chặn tới khi có chỗ ở cả hai trần hoặc ctx bị huỷ (trả lỗi
// của ctx). Kết nối TCP/TLS gọi hàm này: chặn ở đây là ngừng đọc socket (backpressure TCP).
func (p *Publisher) PublishWait(ctx context.Context, rec *ingestv1.RawRecord, done func(error)) error {
	return p.publish(ctx, rec, done, true)
}

// publish là thân chung của Publish và PublishWait: mã hoá, giữ chỗ, gửi, và trả chỗ trong
// callback của Kafka. Mỗi bản ghi là một dòng, nên nó giữ cỡ đã mã hoá cộng LineOverhead.
func (p *Publisher) publish(ctx context.Context, rec *ingestv1.RawRecord, done func(error), block bool) error {
	value, err := proto.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal raw record: %w", err)
	}
	about := describe(rec)
	size := int64(len(value)) + LineOverhead
	if err := p.reserve(ctx, about.source, size, block); err != nil {
		return err
	}
	start := time.Now()
	// Không đặt khoá: franz-go dồn vào một partition tới 64 KiB rồi đổi, nên một kết nối lớn
	// trải ra mọi partition và normalizer chia được việc. Thứ tự theo nguồn không cần giữ: thời
	// điểm của sự kiện nằm trong bản ghi, không suy từ thứ tự đọc.
	kr := &kafkax.Record{Topic: p.topic, Value: value}
	p.send.Produce(context.WithoutCancel(ctx), kr, func(_ *kafkax.Record, err error) {
		p.release(about.source, size)
		p.observe(about, start, err)
		if done != nil {
			done(err)
		}
	})
	return nil
}

// sentRecord là phần của một bản ghi còn cần sau khi đã mã hoá. Callback chỉ giữ chừng này, để
// payload của bản ghi gốc không nằm trong bộ nhớ tới lúc Kafka trả lời.
type sentRecord struct {
	source     string
	channel    ingestv1.Channel
	receivedAt time.Time
	payload    int
}

// describe lấy sentRecord của rec.
func describe(rec *ingestv1.RawRecord) sentRecord {
	return sentRecord{
		source:     rec.GetSourceId(),
		channel:    rec.GetChannel(),
		receivedAt: rec.GetReceivedAt().AsTime(),
		payload:    len(rec.GetPayload()),
	}
}

// observe ghi số đo và bộ đếm cho một bản ghi vừa có kết quả từ Kafka; chung cho cả hai cửa. Chỉ
// bản được xác nhận vào bộ đếm đã nhận (F-04).
func (p *Publisher) observe(r sentRecord, start time.Time, err error) {
	if err != nil {
		p.m.publishErrors.Inc()
		return
	}
	p.counter.add(r.source, r.receivedAt)
	p.m.records.WithLabelValues(r.source, r.channel.String()).Inc()
	p.m.bytes.Add(float64(r.payload))
	p.m.ackSeconds.Observe(time.Since(start).Seconds())
}

// reserve giữ size byte cho nguồn source. Một trần đang rỗng thì nhận bản ghi dù nó lớn hơn
// trần: nếu không, bản ghi đó không bao giờ vào được và kết nối treo mãi.
//
// Người chờ ngủ trên sync.Cond của đúng trần đang chặn mình: trần của nguồn chỉ nới khi chính
// nguồn đó được trả byte, trần chung nới khi bất kỳ nguồn nào được trả. Thức dậy thì xét lại cả
// hai, vì goroutine khác có thể đã lấy chỗ trước. Cái mất: mỗi lần trả byte đánh thức mọi
// goroutine đang chờ trần chung; số đó tối đa bằng số kết nối, và chỉ xảy ra khi Kafka đã chậm.
// Kênh đóng-rồi-tạo-lại cũng làm được, nhưng phải tự đếm người chờ.
func (p *Publisher) reserve(ctx context.Context, source string, size int64, block bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	q := p.queue(source)
	for waited := false; ; {
		var full *sync.Cond
		switch {
		case q.used > 0 && q.used+size > p.limits.PerSource:
			full = q.free
		case p.used > 0 && p.used+size > p.limits.Total:
			full = p.totalFree
		default:
			p.take(source, q, size)
			p.sending(1)
			return nil
		}
		if !waited {
			waited = true
			p.m.throttled.WithLabelValues(source).Inc()
			if !block {
				return ErrBackpressure
			}
			// sync.Cond không biết ctx. Đăng ký một lần cho cả lời gọi: ctx huỷ thì đánh thức
			// để vòng này thấy ctx.Err. Hàm đó lấy mu trước khi Broadcast, nên nó không chạy
			// được giữa lúc ta kiểm ctx.Err và lúc Wait nhả khoá: không lỡ tín hiệu.
			stop := context.AfterFunc(ctx, func() {
				p.mu.Lock()
				defer p.mu.Unlock()
				q.free.Broadcast()
				p.totalFree.Broadcast()
			})
			defer stop() // chạy trước Unlock; stop không chờ hàm kia nên không tự khoá
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		full.Wait()
	}
}

// queue trả hàng đợi của source, tạo khi chưa có. Gọi khi đang giữ mu.
func (p *Publisher) queue(source string) *queue {
	q := p.sources[source]
	if q == nil {
		q = &queue{free: sync.NewCond(&p.mu)}
		p.sources[source] = q
	}
	return q
}

// take cộng size byte vào cả hai phần đếm. Gọi khi đang giữ mu.
func (p *Publisher) take(source string, q *queue, size int64) {
	q.used += size
	p.used += size
	p.m.queueBytes.WithLabelValues(source).Set(float64(q.used))
	p.m.totalBytes.Set(float64(p.used))
}

// giveSource trả size byte khỏi phần của source và đánh thức người chờ trần đó. Gọi khi đang giữ
// mu.
func (p *Publisher) giveSource(source string, size int64) {
	q := p.sources[source]
	q.used -= size
	p.m.queueBytes.WithLabelValues(source).Set(float64(q.used))
	q.free.Broadcast()
}

// giveTotal trả size byte khỏi phần của tiến trình và đánh thức người chờ trần chung. Gọi khi đang
// giữ mu.
func (p *Publisher) giveTotal(size int64) {
	p.used -= size
	p.m.totalBytes.Set(float64(p.used))
	p.totalFree.Broadcast()
}

// sending ghi nhận n bản ghi sắp giao cho Kafka. Thời gian rảnh trước đó không tính là Kafka treo.
// Gọi khi đang giữ mu.
func (p *Publisher) sending(n int) {
	if p.inflight == 0 {
		p.lastProgress = time.Now()
	}
	p.inflight += n
}

// answered ghi nhận Kafka đã trả kết quả một bản ghi. Gọi khi đang giữ mu.
func (p *Publisher) answered() {
	p.inflight--
	p.lastProgress = time.Now()
}

// release trả chỗ của một bản ghi đã vào bằng reserve. Callback của Kafka gọi nó đúng một lần cho
// mỗi bản.
func (p *Publisher) release(source string, size int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.answered()
	p.giveSource(source, size)
	p.giveTotal(size)
}

// Held trả số byte đang giữ của mọi nguồn: bản ghi chờ Kafka, và chỗ đã xin cho yêu cầu HTTP kể cả khi thân
// chưa đọc xong. Phép đo hàng đợi cộng số này vào phần chưa đọc, nên mọi thứ đã hứa nhận đều được tính
// (LLD 05 mục 3.7). Rẻ, gọi ở mỗi yêu cầu được.
func (p *Publisher) Held() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.used
}

// Pending trả số bản ghi đã giao cho Kafka mà chưa có kết quả, và số byte đang giữ (như Held). Gateway ghi hai số này vào lỗi
// khi tắt mà hàng đợi chưa xả hết: không bản ghi nào trong đó từng được trả 200, nhưng với syslog và UDP thì chúng mất.
func (p *Publisher) Pending() (records int, bytes int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.inflight, p.used
}

// Stalled báo có bản ghi đang chờ mà Kafka không trả kết quả nào trong after tính tới now.
// Gateway dùng nó để báo Kafka "down" khi không ghi được quá 30 s.
func (p *Publisher) Stalled(now time.Time, after time.Duration) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.inflight > 0 && now.Sub(p.lastProgress) > after
}

// Acked báo Kafka đã xác nhận ít nhất một bản ghi từ khi Publisher được tạo. Gateway dùng nó để
// không nói Kafka "up" trước khi từng ghi được gì.
func (p *Publisher) Acked() bool {
	p.counter.mu.Lock()
	defer p.counter.mu.Unlock()
	return len(p.counter.counts) > 0
}

// AckCounter đếm bản ghi đã được Kafka xác nhận theo (nguồn, giờ UTC của received_at) (F-04).
// Xuất qua /metrics thành siem_ingest_acked_records_total{source,hour}. Dùng chung giữa các
// goroutine được.
type AckCounter struct {
	// mu bảo vệ các trường dưới
	mu     sync.Mutex
	counts map[HourKey]uint64
}

// HourKey là một ô đếm: nguồn và đầu giờ UTC.
type HourKey struct {
	Source string
	Hour   time.Time
}

// counterRetention là thời gian giữ một ô đếm: đủ để E2E và đối soát đọc giờ vừa qua,
// đủ ngắn để số chuỗi metric không tăng mãi.
const counterRetention = 48 * time.Hour

// newAckCounter tạo bộ đếm rỗng.
func newAckCounter() *AckCounter { return &AckCounter{counts: map[HourKey]uint64{}} }

// add cộng một bản ghi vào ô (source, giờ của receivedAt).
func (c *AckCounter) add(source string, receivedAt time.Time) {
	k := HourKey{Source: source, Hour: receivedAt.UTC().Truncate(time.Hour)}
	c.mu.Lock()
	c.counts[k]++
	c.mu.Unlock()
}

// Snapshot trả bản sao các ô đếm hiện có.
func (c *AckCounter) Snapshot() map[HourKey]uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.counts)
}

var ackedDesc = prometheus.NewDesc(
	"siem_ingest_acked_records_total",
	"Records acknowledged by Kafka, by source and UTC hour of received_at (F-04).",
	[]string{"source", "hour"}, nil,
)

// Describe thuộc prometheus.Collector.
func (c *AckCounter) Describe(ch chan<- *prometheus.Desc) { ch <- ackedDesc }

// Collect thuộc prometheus.Collector; bỏ các ô cũ hơn counterRetention.
func (c *AckCounter) Collect(ch chan<- prometheus.Metric) {
	cutoff := time.Now().Add(-counterRetention)
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, v := range c.counts {
		if k.Hour.Before(cutoff) {
			delete(c.counts, k)
			continue
		}
		ch <- prometheus.MustNewConstMetric(ackedDesc, prometheus.CounterValue, float64(v), k.Source, k.Hour.Format(time.RFC3339))
	}
}

// metrics là các số đo của cửa ghi. Nhãn source bị trần số nguồn của bảng nguồn giới hạn.
type metrics struct {
	records       *prometheus.CounterVec
	bytes         prometheus.Counter
	ackSeconds    prometheus.Histogram
	throttled     *prometheus.CounterVec
	publishErrors prometheus.Counter
	queueBytes    *prometheus.GaugeVec
	totalBytes    prometheus.Gauge
}

// newMetrics tạo các số đo, chưa đăng ký.
func newMetrics() metrics {
	return metrics{
		records: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_ingest_records_total",
			Help: "Records acknowledged by Kafka.",
		}, []string{"source", "channel"}),
		bytes: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "siem_ingest_bytes_total",
			Help: "Payload bytes of records acknowledged by Kafka.",
		}),
		ackSeconds: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "siem_ingest_ack_seconds",
			Help:    "Time from handing a record to the producer until Kafka acknowledged it.",
			Buckets: prometheus.ExponentialBuckets(0.001, 2, 16),
		}),
		throttled: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_ingest_throttled_total",
			Help: "Times a record or a batch found its source queue or the process queue full.",
		}, []string{"source"}),
		publishErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "siem_ingest_publish_errors_total",
			Help: "Records the producer failed permanently; they were not acknowledged.",
		}),
		queueBytes: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "siem_ingest_queue_bytes",
			Help: "Bytes held for records not yet acknowledged and requests being read, by source.",
		}, []string{"source"}),
		totalBytes: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "siem_ingest_queue_total_bytes",
			Help: "Bytes held for records not yet acknowledged and requests being read, all sources.",
		}),
	}
}

// register đăng ký mọi số đo và bộ đếm c vào reg.
func (m metrics) register(reg prometheus.Registerer, c *AckCounter) error {
	for _, col := range []prometheus.Collector{m.records, m.bytes, m.ackSeconds, m.throttled, m.publishErrors, m.queueBytes, m.totalBytes, c} {
		if err := reg.Register(col); err != nil {
			return fmt.Errorf("register ingest metric: %w", err)
		}
	}
	return nil
}
