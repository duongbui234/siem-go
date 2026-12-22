package kafkax

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
)

// lagTimeout là hạn đọc lag trong một lần scrape; nhỏ hơn scrape_timeout mặc định 10 s của
// Prometheus để Kafka chết không làm hỏng cả lần scrape.
const lagTimeout = 5 * time.Second

// lagCollector hỏi broker lag của một group mỗi lần scrape.
type lagCollector struct {
	adm   *kadm.Client
	group string
	desc  *prometheus.Desc
}

// RegisterLag đăng ký metric siem_kafka_consumer_lag_records của group (LLD 06-12 mục 3, 6).
// Lag đọc từ broker thay vì từ consumer: consumer đang kẹt thử lại thì không biết topic đã dài
// thêm, mà đó là lúc cần thấy lag nhất. Broker không trả lời trong hạn thì lần scrape đó không có
// mẫu lag, các metric khác vẫn ra.
//
// stop gỡ metric và đóng kết nối; gọi khi target đóng.
func RegisterLag(reg prometheus.Registerer, cfg Config, group string) (stop func(), err error) {
	if len(cfg.Brokers) == 0 {
		return nil, ErrNoBrokers
	}
	cl, err := kgo.NewClient(cfg.opts()...)
	if err != nil {
		return nil, fmt.Errorf("create kafka client for lag of group %s: %w", group, err)
	}
	c := &lagCollector{adm: kadm.NewClient(cl), group: group, desc: prometheus.NewDesc(
		"siem_kafka_consumer_lag_records",
		"Records between the committed offset of a consumer group and the end of the partition, read from the broker at scrape time.",
		// group là nhãn cố định của collector để hai target trong cùng tiến trình (-target=all)
		// đăng ký hai group khác nhau mà không bị coi là trùng metric.
		[]string{"topic", "partition"}, prometheus.Labels{"group": group},
	)}
	if err := reg.Register(c); err != nil {
		cl.Close()
		return nil, fmt.Errorf("register lag metric of group %s: %w", group, err)
	}
	return func() {
		reg.Unregister(c)
		cl.Close()
	}, nil
}

// Describe cài prometheus.Collector.
func (c *lagCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }

// Collect cài prometheus.Collector.
func (c *lagCollector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), lagTimeout)
	defer cancel()
	lags, err := c.adm.Lag(ctx, c.group)
	if err != nil {
		return
	}
	for _, g := range lags {
		if g.Error() != nil {
			continue
		}
		for topic, partitions := range g.Lag {
			for partition, l := range partitions {
				if l.Err != nil {
					continue
				}
				ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, float64(l.Lag),
					topic, strconv.Itoa(int(partition)))
			}
		}
	}
}
