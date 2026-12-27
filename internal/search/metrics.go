package search

import (
	"fmt"

	"github.com/prometheus/client_golang/prometheus"
)

// metrics là số đo của câu tìm (LLD 08 mục 7).
type metrics struct {
	total    *prometheus.CounterVec // theo state và reason (mã lỗi)
	seconds  prometheus.Histogram
	running  prometheus.Gauge
	waiting  prometheus.Gauge // của cả bản cài: mọi bản api báo cùng một số
	rowsRead prometheus.Counter
}

// register dựng số đo và đăng ký chúng.
func (m *metrics) register(reg prometheus.Registerer) error {
	m.total = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "siem_searches_total", Help: "Searches finished, by final state and error code.",
	}, []string{"state", "reason"})
	m.seconds = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name: "siem_search_seconds", Help: "Time from claiming a search to recording its outcome.",
		Buckets: prometheus.ExponentialBuckets(0.05, 2, 11), // 50 ms tới 51 s, quá trần 30 s
	})
	m.running = prometheus.NewGauge(prometheus.GaugeOpts{Name: "siem_search_running", Help: "Searches this process is running."})
	m.waiting = prometheus.NewGauge(prometheus.GaugeOpts{Name: "siem_search_waiting", Help: "Searches waiting to run, across all api processes."})
	m.rowsRead = prometheus.NewCounter(prometheus.CounterOpts{Name: "siem_search_rows_read_total", Help: "Rows the event store read for searches."})
	for _, c := range []prometheus.Collector{m.total, m.seconds, m.running, m.waiting, m.rowsRead} {
		if err := reg.Register(c); err != nil {
			return fmt.Errorf("register a search metric: %w", err)
		}
	}
	return nil
}
