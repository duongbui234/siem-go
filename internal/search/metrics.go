package search

import (
	"fmt"

	"github.com/prometheus/client_golang/prometheus"
)

// metrics là số đo của câu tìm (LLD 08 mục 7).
type metrics struct {
	total    *prometheus.CounterVec // theo state và reason (mã lỗi)
	backtest *prometheus.CounterVec // lần thử luật đã kết thúc, theo state
	seconds  prometheus.Histogram
	running  prometheus.Gauge
	waiting  prometheus.Gauge // của cả bản cài: mọi bản api báo cùng một số
	rowsRead prometheus.Counter
}

// ended đếm một câu vừa tới trạng thái cuối state; lần thử luật được đếm thêm ở số đo riêng.
func (m *metrics) ended(kind string, state State, reason string) {
	m.total.WithLabelValues(string(state), reason).Inc()
	if kind == KindBacktest {
		m.backtest.WithLabelValues(string(state)).Inc()
	}
}

// register dựng số đo và đăng ký chúng.
func (m *metrics) register(reg prometheus.Registerer) error {
	m.total = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "siem_searches_total", Help: "Searches finished, by final state and error code.",
	}, []string{"state", "reason"})
	m.backtest = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "siem_search_backtests_total", Help: "Rule backtests finished, by final state.",
	}, []string{"state"})
	m.seconds = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name: "siem_search_seconds", Help: "Time from claiming a search to recording its outcome.",
		Buckets: prometheus.ExponentialBuckets(0.05, 2, 11), // 50 ms tới 51 s, quá trần 30 s
	})
	m.running = prometheus.NewGauge(prometheus.GaugeOpts{Name: "siem_search_running", Help: "Searches this process is running."})
	m.waiting = prometheus.NewGauge(prometheus.GaugeOpts{Name: "siem_search_waiting", Help: "Searches waiting to run, across all api processes."})
	m.rowsRead = prometheus.NewCounter(prometheus.CounterOpts{Name: "siem_search_rows_read_total", Help: "Rows the event store read for searches."})
	for _, c := range []prometheus.Collector{m.total, m.backtest, m.seconds, m.running, m.waiting, m.rowsRead} {
		if err := reg.Register(c); err != nil {
			return fmt.Errorf("register a search metric: %w", err)
		}
	}
	return nil
}
