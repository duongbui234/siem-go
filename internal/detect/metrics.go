package detect

import (
	"errors"
	"fmt"

	"github.com/prometheus/client_golang/prometheus"
)

// Các giá trị của nhãn result ở siem_detect_runs_total (LLD 04 mục 7).
const (
	resultOK        = "ok"
	resultError     = "error"      // lần chạy hỏng, mốc đứng, sẽ thử lại
	resultLostLease = "lost_lease" // mất quyền giữa chừng hay không gia hạn được
	resultClockSkew = "clock_skew" // đồng hồ kho sự kiện lệch PostgreSQL
	resultLimit     = "limit"      // đã ghi, nhưng có cửa sổ bị bỏ vì quá trần
	resultTimeout   = "timeout"    // hết giờ hay hết bộ nhớ, mốc đứng
	resultPanic     = "panic"      // lần chạy panic, đã bắt được
)

// Metrics là các số đo của target jobs. Mọi trường an toàn khi ghi đồng thời.
type Metrics struct {
	markAge  *prometheus.GaugeVec
	runs     *prometheus.CounterVec
	duration *prometheus.HistogramVec
	alerts   *prometheus.CounterVec
	gaps     *prometheus.CounterVec
	stores   *prometheus.CounterVec
	disabled *prometheus.GaugeVec
	signals  *prometheus.CounterVec
}

// NewMetrics tạo các số đo và đăng ký vào reg; reg nil thì không đăng ký, cho người không cần đọc
// chúng. Trả lỗi khi một tên đã được đăng ký.
func NewMetrics(reg prometheus.Registerer) (*Metrics, error) {
	m := &Metrics{
		markAge: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "siem_detect_mark_age_seconds",
			Help: "Age of each rule's mark: how far behind ingest time the rule has been evaluated.",
		}, []string{"rule"}),
		runs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_detect_runs_total",
			Help: "Rule runs finished by this process, by result.",
		}, []string{"rule", "result"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "siem_detect_run_seconds",
			Help: "Duration of rule runs, from acquiring the lease to releasing it.",
			// Một lần chạy thường vài chục mili giây; chạy bù hay câu nặng tới hàng phút.
			Buckets: prometheus.ExponentialBuckets(0.05, 2, 12),
		}, []string{"rule"}),
		alerts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_alerts_total",
			Help: "Alerts created, updated or returned to new by rule runs.",
		}, []string{"rule", "outcome"}),
		gaps: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_detect_gaps_total",
			Help: "New spans that a rule could not evaluate, by reason.",
		}, []string{"rule", "reason"}),
		// Sai mật khẩu hay mất quyền không làm jobs thoát, nên đây là chỗ để đặt báo động.
		stores: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_detect_store_errors_total",
			Help: "Rule runs that failed on the event store, by the store's error kind.",
		}, []string{"kind"}),
		disabled: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "siem_detect_rule_disabled",
			Help: "1 when a rule was disabled after repeated timeouts and needs a new version.",
		}, []string{"rule"}),
		signals: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_rule_signals_total",
			Help: "New rule matches written to the event store as findings.",
		}, []string{"rule", "suppressed"}),
	}
	if reg == nil {
		return m, nil
	}
	var errs []error
	for _, c := range []prometheus.Collector{m.markAge, m.runs, m.duration, m.alerts, m.gaps, m.stores, m.disabled, m.signals} {
		errs = append(errs, reg.Register(c))
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("register jobs metrics: %w", err)
	}
	return m, nil
}
