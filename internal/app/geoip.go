package app

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/enrich"
	"github.com/duongbui234/siem-go/internal/geoupdate"
	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/platform/egress"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Nối GeoIP vào normalizer (LLD 11d mục 6): vòng thay tệp khi đang chạy, vòng tải hằng tháng và vòng ghi tình trạng cho
// việc geoip của jobs. normalize không nói chuyện với PostgreSQL và enrich không gọi mạng, nên cả ba vòng nằm ở đây.

// geoReportEvery là nhịp ghi tình trạng. monitor coi dòng cũ hơn 10 phút là không còn nói về bây giờ.
const geoReportEvery = time.Minute

// geoIP là phần GeoIP của target normalizer.
type geoIP struct {
	store   *enrich.Store
	updater *geoupdate.Updater // nil khi không tải
}

// newGeoIP mở hai tệp và, khi enrich.geoip.download bật, dựng việc tải cho những tệp siem-go quản. Tệp thiếu hay hỏng
// không phải lỗi ở đây (INV-15); lỗi chỉ đến từ cấu hình sai hay đăng ký số đo trùng.
func newGeoIP(d Deps) (geoIP, error) {
	enrichMetrics, err := enrich.NewMetrics(d.Metrics)
	if err != nil {
		return geoIP{}, err
	}
	city, asn := d.Config.GeoIPFiles()
	g := geoIP{store: enrich.Open(enrich.Files{City: city, ASN: asn}, d.Logger, enrichMetrics)}
	if !d.Config.Enrich.GeoIP.Download {
		return g, nil
	}
	downloadMetrics, err := geoupdate.NewMetrics(d.Metrics)
	if err != nil {
		return geoIP{}, err
	}
	allow, err := egress.ParseAllow(d.Config.Egress.Allow)
	if err != nil {
		return geoIP{}, &UsageError{Err: fmt.Errorf("egress.allow: %w", err)}
	}
	var files []geoupdate.File
	city, asn = d.Config.ManagedGeoIPFiles()
	for i, path := range [...]string{city, asn} {
		if path != "" {
			files = append(files, geoupdate.File{Kind: enrich.Kinds[i], Path: path})
		}
	}
	g.updater = geoupdate.New(geoupdate.Config{
		URL: d.Config.Enrich.GeoIP.URL, Files: files, Log: d.Logger, Metrics: downloadMetrics,
		HTTP: egress.New(egress.Config{Allow: allow, Timeout: geoupdate.Timeout}),
	})
	return g, nil
}

// start chạy các vòng nền và trả hàm dừng chúng: huỷ rồi chờ cả ba thoát. Người gọi gọi stop trước khi đóng db. Các vòng
// không theo ctx của Run mà theo stop, nên lúc normalizer đang xả nốt tệp vẫn được thay và tình trạng vẫn được ghi.
func (g geoIP) start(ctx context.Context, db *pgxpool.Pool, instance string, log *slog.Logger) (stop func()) {
	loop, cancel := context.WithCancel(context.WithoutCancel(ctx))
	var running sync.WaitGroup
	running.Go(func() { g.store.Watch(loop) })
	running.Go(func() { reportGeoIP(loop, db, instance, g.store.Status, log) })
	if g.updater != nil {
		running.Go(func() { g.updater.Run(loop) })
	}
	return func() {
		cancel()
		running.Wait()
	}
}

// reportGeoIP ghi tình trạng hai tệp của tiến trình instance vào siem.geoip_status: ngay lúc bắt đầu rồi mỗi phút, tới khi
// ctx bị huỷ. Ghi hỏng chỉ log: chuẩn hoá vẫn chạy khi PostgreSQL chết, lượt sau ghi lại. Chặn; người gọi chạy nó trong
// goroutine riêng.
func reportGeoIP(ctx context.Context, db *pgxpool.Pool, instance string, status func() []enrich.Status, log *slog.Logger) {
	ticker := time.NewTicker(geoReportEvery)
	defer ticker.Stop()
	for {
		if err := monitor.ReportGeoIP(ctx, db, instance, geoIPFiles(status())); err != nil && ctx.Err() == nil {
			log.WarnContext(ctx, "geoip status was not recorded; the next round tries again", logging.KeyError, err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// geoIPFiles đổi tình trạng của enrich sang kiểu mà monitor nhận.
func geoIPFiles(status []enrich.Status) []monitor.GeoIPFile {
	out := make([]monitor.GeoIPFile, len(status))
	for i, st := range status {
		out[i] = monitor.GeoIPFile{DB: string(st.Kind), Path: st.Path, Problem: string(st.Problem), Since: st.Since, Built: st.Built}
	}
	return out
}
