package app

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/tlsconf"
	"github.com/duongbui234/siem-go/internal/source"
)

// Nối chứng chỉ của ingest và api với việc certs (LLD 10 mục 3.4): hai target ghi cái đang đưa vào PostgreSQL, việc
// certs của jobs đọc lại. ingest không nói chuyện với PostgreSQL (F-20) và api không import monitor (F-01), nên vòng ghi
// nằm ở đây.

// certsReportEvery là nhịp ghi. monitor coi dòng cũ hơn 10 phút là không còn nói về bây giờ.
const certsReportEvery = time.Minute

// reportCerts ghi chứng chỉ mà tiến trình instance đang đưa: ngay lúc bắt đầu rồi mỗi phút, tới khi ctx bị huỷ. status
// rỗng ngay lượt đầu nghĩa là không cổng nào có TLS, và hàm trả về luôn. Ghi hỏng chỉ log: cổng vẫn phục vụ khi
// PostgreSQL chết, lượt sau ghi lại. Chặn; người gọi chạy nó trong goroutine riêng.
func reportCerts(ctx context.Context, db *pgxpool.Pool, instance string, status func() []tlsconf.PortStatus, log *slog.Logger) {
	ticker := time.NewTicker(certsReportEvery)
	defer ticker.Stop()
	for {
		ports := status()
		if len(ports) == 0 {
			return
		}
		if err := monitor.ReportCerts(ctx, db, instance, ports); err != nil && ctx.Err() == nil {
			log.WarnContext(ctx, "certificate status was not recorded; the next round tries again", logging.KeyError, err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// certSenders trả hàm hỏi các nguồn gửi qua một cổng, cho câu báo của việc certs: cửa nhận HTTP là nguồn có token, cửa
// syslog TLS là nguồn có chứng chỉ, danh tính đã thu hồi thì không tính. Cổng web không nhận log nên trả rỗng.
func certSenders(sources *source.Store) func(context.Context, tlsconf.Port) ([]string, error) {
	return func(ctx context.Context, port tlsconf.Port) ([]string, error) {
		var kind source.Kind
		switch port {
		case tlsconf.PortIngestHTTP:
			kind = source.KindToken
		case tlsconf.PortSyslogTLS:
			kind = source.KindCert
		case tlsconf.PortWeb:
			return nil, nil
		}
		identities, err := sources.Identities(ctx, kind)
		if err != nil {
			return nil, err
		}
		var out []string
		for _, id := range identities {
			// Identities đã xếp theo nguồn, nên bỏ trùng bằng cách so với cái vừa thêm.
			if id.RevokedAt.IsZero() && (len(out) == 0 || out[len(out)-1] != id.SourceID) {
				out = append(out, id.SourceID)
			}
		}
		return out, nil
	}
}
