package ingest

import (
	"cmp"
	"slices"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// Số lần chạm hạn mức theo nguồn (ADR-0068, LLD 15b mục 3.9). Như số lô và số gói UDP: ingest không nói chuyện với
// PostgreSQL (F-20), nên nó chỉ cộng trong bộ nhớ; app lấy ra theo nhịp rồi ghi, và việc nền quota-check mở sự cố.

// Cửa mà một lần chạm hạn mức xảy ra: nhãn door của metric và cột door của siem.quota_hits.
const (
	hitHTTP   = "http"   // một yêu cầu bị trả 429
	hitSyslog = "syslog" // một kết nối TLS hay TCP phải dừng đọc
	hitUDP    = "udp"    // một gói bị bỏ
)

// QuotaHit là số lần một nguồn chạm hạn mức ở một cửa kể từ lần lấy trước. Không có giờ: phút do PostgreSQL đặt lúc ghi,
// nên bộ nhớ không lớn lên khi PostgreSQL chết lâu (nhiều nhất ba mục mỗi nguồn), và lần chạm lúc đó vẫn được báo khi nó
// sống lại.
type QuotaHit struct {
	Source, Door  string // Door: "http", "syslog" hay "udp"
	Hits, Dropped int64  // Dropped là số gói UDP đã mất; cửa khác luôn 0
}

// hitKey là khoá cộng dồn.
type hitKey struct{ source, door string }

// quotaHits cộng QuotaHit theo (nguồn, cửa) và tăng metric cùng lúc. Dùng đồng thời được.
type quotaHits struct {
	limited *prometheus.CounterVec
	mu      sync.Mutex
	// mu bảo vệ trường dưới.
	n map[hitKey]QuotaHit
}

// newQuotaHits tạo bộ đếm, metric chưa đăng ký.
func newQuotaHits() *quotaHits {
	return &quotaHits{limited: prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "siem_ingest_quota_limited_total",
		Help: "Times a source went over its quota: an HTTP request answered 429, a syslog connection paused, or a UDP datagram dropped.",
	}, []string{"source", "door"})}
}

// add cộng hits lần chạm của nguồn source ở cửa door (hitHTTP, hitSyslog, hitUDP), trong đó dropped gói đã mất.
func (q *quotaHits) add(source, door string, hits, dropped int64) {
	q.limited.WithLabelValues(source, door).Add(float64(hits))
	q.merge([]QuotaHit{{Source: source, Door: door, Hits: hits, Dropped: dropped}})
}

// merge cộng hits vào phần đang giữ, không đụng tới metric: phần trả lại đã được metric đếm một lần rồi.
func (q *quotaHits) merge(hits []QuotaHit) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.n == nil {
		q.n = map[hitKey]QuotaHit{}
	}
	for _, h := range hits {
		k := hitKey{h.Source, h.Door}
		sum := q.n[k]
		q.n[k] = QuotaHit{Source: h.Source, Door: h.Door, Hits: sum.Hits + h.Hits, Dropped: sum.Dropped + h.Dropped}
	}
}

// take trả mọi số đang giữ, xếp theo nguồn rồi cửa, và đếm lại từ đầu; nil khi không có gì.
func (q *quotaHits) take() []QuotaHit {
	q.mu.Lock()
	held := q.n
	q.n = nil
	q.mu.Unlock()
	var out []QuotaHit
	for _, h := range held {
		out = append(out, h)
	}
	slices.SortFunc(out, func(a, b QuotaHit) int {
		return cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(a.Door, b.Door))
	})
	return out
}

// TakeQuotaHits trả số lần chạm hạn mức kể từ lần gọi trước, mỗi cặp (nguồn, cửa) một phần tử, rồi đếm lại từ đầu. Gọi
// được trong lúc Run đang chạy.
func (g *Gateway) TakeQuotaHits() []QuotaHit { return g.hits.take() }

// ReturnQuotaHits cộng trả lại phần đã lấy mà chưa ghi được, để lần lấy sau có chúng.
func (g *Gateway) ReturnQuotaHits(hits []QuotaHit) { g.hits.merge(hits) }
