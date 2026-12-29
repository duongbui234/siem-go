package enrich

import (
	"fmt"

	"github.com/prometheus/client_golang/prometheus"
)

// Metrics là các số đo của GeoIP (LLD 11d mục 8). Nhãn db chỉ nhận "city" và "asn".
type Metrics struct {
	built          *prometheus.GaugeVec
	lookupErrors   *prometheus.CounterVec
	reloadFailures *prometheus.CounterVec
}

// NewMetrics đăng ký số đo vào reg. Tạo sẵn cả hai nhãn, để đồ thị và cảnh báo thấy số 0 thay vì không thấy gì.
func NewMetrics(reg prometheus.Registerer) (*Metrics, error) {
	m := &Metrics{
		built: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "siem_geoip_build_timestamp_seconds",
			Help: "Build time of the GeoIP database in use, 0 when there is none.",
		}, []string{"db"}),
		lookupErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_geoip_lookup_errors_total",
			Help: "Lookups that hit a corrupt part of a GeoIP database; the event went on without that data.",
		}, []string{"db"}),
		reloadFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_geoip_reload_failures_total",
			Help: "GeoIP files found on disk that were rejected as broken, of the wrong type or shrunk.",
		}, []string{"db"}),
	}
	for _, c := range []prometheus.Collector{m.built, m.lookupErrors, m.reloadFailures} {
		if err := reg.Register(c); err != nil {
			return nil, fmt.Errorf("register geoip metrics: %w", err)
		}
	}
	for _, kind := range Kinds {
		m.built.WithLabelValues(string(kind))
		m.lookupErrors.WithLabelValues(string(kind))
		m.reloadFailures.WithLabelValues(string(kind))
	}
	return m, nil
}
