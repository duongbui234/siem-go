package kafkax

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// lagTimeout là hạn đọc lag trong một lần scrape. Broker khoẻ trả lời trong vài mili giây. Kafka chết thì một client chưa
// có sẵn metadata thử lại tới hết hạn, và cả trang /metrics chờ theo, nên hạn phải thấp hơn hẳn scrape_timeout mặc định
// 10 s của Prometheus và hạn 5 s của nhiều công cụ kiểm: hạn 5 s đã làm bài collector đỏ ngay khi có nhóm đọc topic alert.
const lagTimeout = 2 * time.Second

// lagCollector hỏi broker lag của một group trên một topic mỗi lần scrape.
type lagCollector struct {
	insp         *Inspector
	group, topic string
	desc         *prometheus.Desc
}

// RegisterLag đăng ký metric siem_kafka_consumer_lag_records của group trên topic. Lag đọc từ broker
// qua insp thay vì từ consumer: consumer đang kẹt thử lại thì không biết topic đã dài thêm, mà đó là
// lúc cần thấy lag nhất. Broker không trả lời trong hạn thì lần scrape đó không có mẫu lag, các
// metric khác vẫn ra.
//
// unregister gỡ metric; gọi nó trước insp.Close. insp vẫn là của người gọi.
func RegisterLag(reg prometheus.Registerer, insp *Inspector, group, topic string) (unregister func(), err error) {
	c := &lagCollector{insp: insp, group: group, topic: topic, desc: prometheus.NewDesc(
		"siem_kafka_consumer_lag_records",
		"Records between the committed offset of a consumer group and the end of the partition, read from the broker at scrape time.",
		// group là nhãn cố định của collector để hai target trong cùng tiến trình (-target=all)
		// đăng ký hai group khác nhau mà không bị coi là trùng metric.
		[]string{"topic", "partition"}, prometheus.Labels{"group": group},
	)}
	if err := reg.Register(c); err != nil {
		return nil, fmt.Errorf("register lag metric of group %s: %w", group, err)
	}
	return func() { reg.Unregister(c) }, nil
}

// Describe cài prometheus.Collector.
func (c *lagCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }

// Collect cài prometheus.Collector: hỏi offset đã chốt trước, offset cuối sau, nên một lần chốt xen
// giữa chỉ làm lag trông lớn hơn, không bao giờ âm. Partition nhóm chưa chốt thì mọi bản ghi Kafka
// còn giữ đều là chưa đọc, vì consumer của gói này đọc từ đầu.
func (c *lagCollector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), lagTimeout)
	defer cancel()
	committed, err := c.insp.Committed(ctx, c.group, c.topic)
	if err != nil {
		return
	}
	b, _ := c.insp.Bounds(ctx, c.topic, time.Time{}) // partition hỏi hỏng thì vắng mẫu, phần còn lại vẫn đúng
	for p, end := range b.End {
		at, ok := committed[p]
		if !ok || at < b.Start[p] { // Kafka đã xoá qua chỗ nhóm chốt: phần đã xoá không đọc được nữa
			at = b.Start[p]
		}
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, float64(end-at), c.topic, strconv.Itoa(int(p)))
	}
}
