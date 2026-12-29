package dashboard

import (
	"fmt"

	"github.com/prometheus/client_golang/prometheus"
)

// metrics là số đo của dashboard (LLD 11b mục 2.9).
type metrics struct {
	runs    *prometheus.CounterVec // lần tính đã kết thúc, theo result: done, failed
	seconds prometheus.Histogram   // thời gian một câu trên kho
	cache   *prometheus.CounterVec // cách một ô có số, theo how: hit, join, miss
	bytes   prometheus.Gauge       // cỡ ước lượng của các bảng đang cất
}

// register dựng số đo và đăng ký chúng.
func (m *metrics) register(reg prometheus.Registerer) error {
	m.runs = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "siem_dashboard_panel_runs_total", Help: "Panel queries this process finished, by result.",
	}, []string{"result"})
	m.seconds = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name: "siem_dashboard_panel_seconds", Help: "Time one panel query took on the event store.",
		Buckets: prometheus.ExponentialBuckets(0.05, 2, 11), // 50 ms tới 51 s, quá trần 30 s
	})
	m.cache = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "siem_dashboard_cache_total", Help: "Panel requests served from a kept result (hit), by waiting for a running query (join), or by starting one (miss).",
	}, []string{"how"})
	m.bytes = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "siem_dashboard_cache_bytes", Help: "Approximate size of the panel results this process keeps.",
	})
	for _, c := range []prometheus.Collector{m.runs, m.seconds, m.cache, m.bytes} {
		if err := reg.Register(c); err != nil {
			return fmt.Errorf("register dashboard metric: %w", err)
		}
	}
	return nil
}
