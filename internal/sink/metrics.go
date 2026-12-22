package sink

import (
	"errors"
	"fmt"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/mini-siem/internal/storage/chquery"
)

// metrics là metric của Event Sink (HLD mục 14, 06-5 mục 3.7). Không nhãn nào mang tenant hay định
// danh (quy-tac-code mục 10).
type metrics struct {
	rows         prometheus.Counter
	batchRows    prometheus.Histogram
	insertTime   prometheus.Histogram
	insertErrors *prometheus.CounterVec // kind
	dlq          *prometheus.CounterVec // topic, stage
}

// newMetrics tạo và đăng ký metric. watermarkLag được hỏi mỗi lần Prometheus thu.
func newMetrics(reg prometheus.Registerer, watermarkLag func() time.Duration) (*metrics, error) {
	m := &metrics{
		rows: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "siem_sink_rows_total",
			Help: "Rows accepted by ClickHouse, including rows of a replayed batch that it deduplicated.",
		}),
		batchRows: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "siem_sink_batch_rows",
			Help:    "Rows per successful INSERT.",
			Buckets: []float64{1, 10, 100, 1000, 5000, 10000, 25000, 50000},
		}),
		insertTime: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "siem_sink_insert_seconds",
			Help:    "Duration of each INSERT attempt, successful or not.",
			Buckets: []float64{0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30},
		}),
		insertErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_sink_insert_errors_total",
			Help: "Failed INSERT attempts by kind: ClickHouse error name, network, timeout or other.",
		}, []string{"kind"}),
		// Dùng chung với Normalizer: cùng tên, cùng Help, cùng nhãn.
		dlq: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_dlq_records_total",
			Help: "Records written to a dead letter topic, by topic and stage.",
		}, []string{"topic", "stage"}),
	}
	lag := prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "siem_sink_watermark_lag_seconds",
		Help: "Age of the last watermark acknowledged on sink.watermark.",
	}, func() float64 { return watermarkLag().Seconds() })

	var errs []error
	for _, c := range []prometheus.Collector{m.rows, m.batchRows, m.insertTime, m.insertErrors, lag} {
		errs = append(errs, reg.Register(c))
	}
	// -target=all: target đăng ký sau dùng lại collector đã có (quy-tac-code mục 10).
	if err := reg.Register(m.dlq); err != nil {
		dup, ok := errors.AsType[prometheus.AlreadyRegisteredError](err)
		if ok {
			m.dlq, ok = dup.ExistingCollector.(*prometheus.CounterVec)
		}
		if !ok {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("register event-sink metrics: %w", err)
	}
	return m, nil
}

func (m *metrics) inserted(rows int, took time.Duration, err error) {
	m.insertTime.Observe(took.Seconds())
	if err != nil {
		kind := "other"
		if e, ok := errors.AsType[*chquery.Error](err); ok {
			kind = e.Kind()
		}
		m.insertErrors.WithLabelValues(kind).Inc()
		return
	}
	m.rows.Add(float64(rows))
	m.batchRows.Observe(float64(rows))
}
