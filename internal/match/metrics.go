package match

import (
	"fmt"

	"github.com/prometheus/client_golang/prometheus"
)

// metrics là số đo của matcher (LLD 12 mục 8).
type metrics struct {
	events  prometheus.Counter
	skipped prometheus.Counter
	signals *prometheus.CounterVec // theo mã luật: số luật đang bật có trần, nên nhãn không phình
	rules   prometheus.Gauge
	batch   prometheus.Histogram
}

// newMetrics tạo và đăng ký số đo vào reg. Lỗi khi reg đã có số đo trùng tên: hai matcher trong một tiến trình là
// lỗi ghép target.
func newMetrics(reg prometheus.Registerer) (*metrics, error) {
	m := &metrics{
		events: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "siem_match_events_total", Help: "Events that were offered to the realtime rules.",
		}),
		skipped: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "siem_match_skipped_total",
			Help: "Records of events.norm that the matcher could not read; event-sink sends the same ones to the dead-letter topic.",
		}),
		signals: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_match_signals_total", Help: "Signals of realtime rules that Kafka has confirmed, by rule.",
		}, []string{"rule"}),
		rules: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "siem_match_rules", Help: "Realtime rules in the set used for the last batch.",
		}),
		batch: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name: "siem_match_batch_seconds", Help: "Time to match one batch and have its signals confirmed.",
			Buckets: prometheus.ExponentialBuckets(0.001, 4, 8), // 1 ms tới khoảng 16 s
		}),
	}
	for _, c := range []prometheus.Collector{m.events, m.skipped, m.signals, m.rules, m.batch} {
		if err := reg.Register(c); err != nil {
			return nil, fmt.Errorf("register matcher metrics: %w", err)
		}
	}
	return m, nil
}
