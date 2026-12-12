// Package publish ghi RawRecord vào ingest.raw qua hàng đợi có giới hạn theo tenant, và đếm
// bản ghi đã nhận chỉ sau khi Kafka xác nhận (LLD 06-4 mục 3, 6; HLD mục 8.1, 8.13).
//
// Hai bất biến của gói:
//   - Không đệm vô hạn: mỗi tenant có một hàng đợi giới hạn byte. Đầy thì Publish trả
//     ErrBackpressure, PublishWait chặn; kết nối TCP/TLS chặn ở đó tức là ngừng đọc socket,
//     và nguồn tự chậm lại theo cửa sổ TCP. Hàng đợi tách theo tenant để tenant này không
//     chiếm chỗ của tenant khác.
//   - "Đã nhận" nghĩa là đã bền: bộ đếm theo (tenant, giờ) chỉ tăng trong callback xác nhận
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
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"

	ingestv1 "github.com/duongbui234/mini-siem/gen/siem/ingest/v1"
)

// DefaultQueueBytes là giới hạn hàng đợi của một tenant (06-4 mục 3, 8 MiB).
const DefaultQueueBytes = 8 << 20

// ErrBackpressure nghĩa là hàng đợi của tenant đã đầy; Publish không chặn.
var ErrBackpressure = errors.New("tenant queue full")

// Sender gửi một bản ghi Kafka không chờ và gọi done khi có kết quả; kafkax.Producer thoả.
// Lỗi tạm thời phải được Sender tự thử lại: done(err) chỉ cho lỗi vĩnh viễn.
type Sender interface {
	Produce(ctx context.Context, rec *kgo.Record, done func(*kgo.Record, error))
}

// Publisher ghi bản ghi của mọi tenant vào một topic.
type Publisher struct {
	send    Sender
	topic   string
	limit   int64
	counter *AckCounter
	m       metrics

	// mu bảo vệ các trường dưới
	mu           sync.Mutex
	queues       map[string]*queue
	inflight     int64     // tổng byte đang chờ xác nhận của mọi tenant
	lastProgress time.Time // lần cuối Kafka trả kết quả, hoặc lúc hàng đợi bắt đầu có bản ghi
}

type queue struct {
	used    int64
	waiters int
	space   chan struct{} // đóng khi có chỗ trống và có người chờ, rồi thay bằng kênh mới
}

// New tạo Publisher ghi vào topic. queueBytes ≤ 0 nghĩa là DefaultQueueBytes. Metric đăng ký
// vào reg; trùng tên là lỗi.
func New(send Sender, topic string, queueBytes int64, reg prometheus.Registerer) (*Publisher, error) {
	if queueBytes <= 0 {
		queueBytes = DefaultQueueBytes
	}
	p := &Publisher{
		send:    send,
		topic:   topic,
		limit:   queueBytes,
		counter: newAckCounter(),
		m:       newMetrics(),
		queues:  map[string]*queue{},
	}
	if err := p.m.register(reg, p.counter); err != nil {
		return nil, err
	}
	return p, nil
}

// Counter trả bộ đếm đã nhận theo (tenant, giờ).
func (p *Publisher) Counter() *AckCounter { return p.counter }

// Publish đưa rec vào hàng đợi của tenant rồi gửi; trả ErrBackpressure ngay khi hàng đợi đầy.
// done (có thể nil) được gọi đúng một lần khi Kafka xác nhận (nil) hoặc bản ghi thất bại hẳn.
// Bản ghi đã nhận vào hàng đợi vẫn được gửi khi ctx bị huỷ sau đó: huỷ ctx là ngừng nhận
// thêm, không phải bỏ phần đã nhận.
func (p *Publisher) Publish(ctx context.Context, rec *ingestv1.RawRecord, done func(error)) error {
	return p.publish(ctx, rec, done, false)
}

// PublishWait như Publish nhưng chặn tới khi hàng đợi của tenant có chỗ hoặc ctx bị huỷ.
// Kết nối TCP/TLS gọi hàm này: chặn ở đây là ngừng đọc socket (backpressure TCP).
func (p *Publisher) PublishWait(ctx context.Context, rec *ingestv1.RawRecord, done func(error)) error {
	return p.publish(ctx, rec, done, true)
}

func (p *Publisher) publish(ctx context.Context, rec *ingestv1.RawRecord, done func(error), block bool) error {
	value, err := proto.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal raw record: %w", err)
	}
	tenant := rec.GetTenantId()
	size := int64(len(value))
	if err := p.reserve(ctx, tenant, size, block); err != nil {
		return err
	}
	receivedAt := rec.GetReceivedAt().AsTime()
	start := time.Now()
	kr := &kgo.Record{Topic: p.topic, Key: []byte(tenant + "|" + rec.GetSourceId()), Value: value}
	p.send.Produce(context.WithoutCancel(ctx), kr, func(_ *kgo.Record, err error) {
		p.release(tenant, size)
		if err != nil {
			p.m.publishErrors.Inc()
		} else {
			p.counter.add(tenant, receivedAt)
			p.m.records.WithLabelValues(tenant, rec.GetChannel().String()).Inc()
			p.m.bytes.Add(float64(len(rec.GetPayload())))
			p.m.ackSeconds.Observe(time.Since(start).Seconds())
		}
		if done != nil {
			done(err)
		}
	})
	return nil
}

// reserve giữ size byte trong hàng đợi của tenant. Một bản ghi lớn hơn cả giới hạn vẫn vào
// được khi hàng đợi rỗng, nếu không nó không bao giờ vào được và kết nối treo mãi.
func (p *Publisher) reserve(ctx context.Context, tenant string, size int64, block bool) error {
	throttled := false
	for {
		p.mu.Lock()
		q := p.queues[tenant]
		if q == nil {
			q = &queue{space: make(chan struct{})}
			p.queues[tenant] = q
		}
		if q.used == 0 || q.used+size <= p.limit {
			if p.inflight == 0 {
				p.lastProgress = time.Now() // thời gian rảnh trước đó không tính là Kafka treo
			}
			q.used += size
			p.inflight += size
			p.m.queueBytes.WithLabelValues(tenant).Set(float64(q.used))
			p.mu.Unlock()
			return nil
		}
		if !throttled {
			throttled = true
			p.m.throttled.WithLabelValues(tenant).Inc()
		}
		if !block {
			p.mu.Unlock()
			return ErrBackpressure
		}
		q.waiters++
		ch := q.space
		p.mu.Unlock()

		select {
		case <-ch:
		case <-ctx.Done():
			p.mu.Lock()
			q.waiters--
			p.mu.Unlock()
			return ctx.Err()
		}
		p.mu.Lock()
		q.waiters--
		p.mu.Unlock()
	}
}

func (p *Publisher) release(tenant string, size int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	q := p.queues[tenant]
	q.used -= size
	p.inflight -= size
	p.lastProgress = time.Now()
	p.m.queueBytes.WithLabelValues(tenant).Set(float64(q.used))
	if q.waiters > 0 {
		close(q.space)
		q.space = make(chan struct{})
	}
}

// Stalled báo có bản ghi đang chờ mà Kafka không trả kết quả nào trong after tính tới now.
// Gateway dùng nó để hạ /readyz khi Kafka không ghi được quá 30 s (06-4 mục 6).
func (p *Publisher) Stalled(now time.Time, after time.Duration) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.inflight > 0 && now.Sub(p.lastProgress) > after
}

// AckCounter đếm bản ghi đã được Kafka xác nhận theo (tenant, giờ UTC của received_at)
// (06-4 mục 8, F-04). Xuất qua /metrics thành siem_ingest_acked_records_total{tenant,hour}.
type AckCounter struct {
	// mu bảo vệ các trường dưới
	mu     sync.Mutex
	counts map[HourKey]uint64
}

// HourKey là một ô đếm: tenant và đầu giờ UTC.
type HourKey struct {
	Tenant string
	Hour   time.Time
}

// counterRetention là thời gian giữ một ô đếm: đủ để E2E và đối soát đọc giờ vừa qua,
// đủ ngắn để số chuỗi metric không tăng mãi.
const counterRetention = 48 * time.Hour

func newAckCounter() *AckCounter { return &AckCounter{counts: map[HourKey]uint64{}} }

func (c *AckCounter) add(tenant string, receivedAt time.Time) {
	k := HourKey{Tenant: tenant, Hour: receivedAt.UTC().Truncate(time.Hour)}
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
	"Records acknowledged by Kafka, by tenant and UTC hour of received_at (F-04).",
	[]string{"tenant", "hour"}, nil,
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
		ch <- prometheus.MustNewConstMetric(ackedDesc, prometheus.CounterValue, float64(v), k.Tenant, k.Hour.Format(time.RFC3339))
	}
}

type metrics struct {
	records       *prometheus.CounterVec
	bytes         prometheus.Counter
	ackSeconds    prometheus.Histogram
	throttled     *prometheus.CounterVec
	publishErrors prometheus.Counter
	queueBytes    *prometheus.GaugeVec
}

func newMetrics() metrics {
	return metrics{
		records: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_ingest_records_total",
			Help: "Records acknowledged by Kafka.",
		}, []string{"tenant", "channel"}),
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
			Help: "Times a record found its tenant queue full (backpressure).",
		}, []string{"tenant"}),
		publishErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "siem_ingest_publish_errors_total",
			Help: "Records the producer failed permanently; they were not acknowledged.",
		}),
		queueBytes: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "siem_ingest_queue_bytes",
			Help: "Bytes waiting for Kafka acknowledgement, by tenant.",
		}, []string{"tenant"}),
	}
}

func (m metrics) register(reg prometheus.Registerer, c *AckCounter) error {
	for _, col := range []prometheus.Collector{m.records, m.bytes, m.ackSeconds, m.throttled, m.publishErrors, m.queueBytes, c} {
		if err := reg.Register(col); err != nil {
			return fmt.Errorf("register ingest metric: %w", err)
		}
	}
	return nil
}
