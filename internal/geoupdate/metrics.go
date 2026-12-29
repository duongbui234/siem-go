package geoupdate

import (
	"fmt"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/enrich"
)

// Metrics là số đo của việc tải (LLD 11d mục 8).
type Metrics struct {
	downloads *prometheus.CounterVec
}

// NewMetrics đăng ký số đo vào reg và tạo sẵn mọi nhãn, để cảnh báo "không lần tải nào" thấy được số 0.
func NewMetrics(reg prometheus.Registerer) (*Metrics, error) {
	m := &Metrics{downloads: prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "siem_geoip_downloads_total",
		Help: "Monthly GeoIP downloads by database and result.",
	}, []string{"db", "result"})}
	if err := reg.Register(m.downloads); err != nil {
		return nil, fmt.Errorf("register geoip download metrics: %w", err)
	}
	for _, kind := range enrich.Kinds {
		for _, o := range []Outcome{Updated, NotPublished, Failed} {
			m.downloads.WithLabelValues(string(kind), string(o))
		}
	}
	return m, nil
}

// count đếm một kết quả; m nil thì không làm gì, cho lệnh chạy tay không có /metrics.
func (m *Metrics) count(kind enrich.Kind, o Outcome) {
	if m == nil {
		return
	}
	m.downloads.WithLabelValues(string(kind), string(o)).Inc()
}
