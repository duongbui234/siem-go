package tlsconf

import "github.com/prometheus/client_golang/prometheus"

// Port là tên một cổng có TLS, đúng chữ trong cột siem.cert_status.port và nhãn port của metric.
type Port string

const (
	// PortWeb là cổng web và REST của api.
	PortWeb Port = "web"
	// PortIngestHTTP là cửa HTTP của ingest.
	PortIngestHTTP Port = "ingest_http"
	// PortSyslogTLS là cửa syslog qua TLS của ingest.
	PortSyslogTLS Port = "syslog_tls"
)

// PortStatus là tình trạng chứng chỉ của một cổng.
type PortStatus struct {
	Port Port
	Status
}

// Of trả tình trạng lúc này của w cho từng cổng trong ports.
func (w *Watcher) Of(ports ...Port) []PortStatus {
	status := w.Status()
	out := make([]PortStatus, len(ports))
	for i, p := range ports {
		out[i] = PortStatus{Port: p, Status: status}
	}
	return out
}

// NotAfterMetric trả số đo siem_tls_cert_not_after_seconds của cổng port: hạn của chứng chỉ đang đưa, tính bằng giây
// Unix. Đọc lúc Prometheus hỏi, nên đổi chứng chỉ là số đổi theo mà không ai phải nhớ cập nhật. Đăng ký một lần cho
// mỗi cổng.
func (w *Watcher) NotAfterMetric(port Port) prometheus.Collector {
	return prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name:        "siem_tls_cert_not_after_seconds",
		Help:        "Unix time at which the TLS certificate this port serves expires.",
		ConstLabels: prometheus.Labels{"port": string(port)},
	}, func() float64 { return float64(w.Leaf().NotAfter.Unix()) })
}
