package match

import (
	"errors"
	"fmt"

	"github.com/prometheus/client_golang/prometheus"
)

// stageMatch là nhãn stage của siem_record_panics_total ở matcher.
const stageMatch = "match"

// metrics là số đo của matcher (LLD 12 mục 8).
type metrics struct {
	events  prometheus.Counter
	skipped prometheus.Counter
	signals *prometheus.CounterVec // theo mã luật: số luật đang bật có trần, nên nhãn không phình
	rules   prometheus.Gauge
	batch   prometheus.Histogram
	// dropped và disabled theo mã luật; panics dùng chung với normalizer khi -target=all.
	dropped  *prometheus.CounterVec
	disabled *prometheus.GaugeVec
	panics   *prometheus.CounterVec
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
		dropped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_match_dropped_total", Help: "Signals dropped by the per-rule limit of one minute, by rule.",
		}, []string{"rule"}),
		disabled: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "siem_match_disabled", Help: "Whether a realtime rule is disabled in this matcher (1) or not (0).",
		}, []string{"rule"}),
		// Tên và mô tả phải y như của normalize, để lần đăng ký sau dùng lại được collector đã có.
		panics: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_record_panics_total",
			Help: "Panics recovered while processing a single record, by stage. Each one is a bug to fix.",
		}, []string{"stage"}),
	}
	for _, c := range []prometheus.Collector{m.events, m.skipped, m.signals, m.rules, m.batch, m.dropped, m.disabled} {
		if err := reg.Register(c); err != nil {
			return nil, fmt.Errorf("register matcher metrics: %w", err)
		}
	}
	err := reg.Register(m.panics)
	if dup, ok := errors.AsType[prometheus.AlreadyRegisteredError](err); ok {
		existing, same := dup.ExistingCollector.(*prometheus.CounterVec)
		if !same {
			return nil, fmt.Errorf("register matcher metrics: %w", err)
		}
		m.panics, err = existing, nil
	}
	if err != nil {
		return nil, fmt.Errorf("register matcher metrics: %w", err)
	}
	return m, nil
}
