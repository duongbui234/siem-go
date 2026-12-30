package app

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/lookup"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/retention"
)

// Tệp này nối tín hiệu của luật vào đường log: detect nói "lần khớp này cần ghi", normalize dựng sự kiện, và sự kiện đi
// qua events.norm như mọi log, nên kho, câu tìm, đối soát và bản lưu nhận nó mà không cần đường riêng.

// findingSink ghi tín hiệu thành sự kiện Detection Finding vào events.norm (detect.SignalSink). Dùng đồng thời được.
type findingSink struct {
	install uuid.UUID
	norm    *normWriter
}

var _ detect.SignalSink = (*findingSink)(nil)

// WriteSignals cài detect.SignalSink: trả nil chỉ khi Kafka đã xác nhận mọi tín hiệu. Lỗi của Kafka là
// *detect.SinkError. Chặn tới khi Kafka trả lời hay ctx bị huỷ.
func (s *findingSink) WriteSignals(ctx context.Context, signals []detect.Signal) error {
	err := s.norm.write(ctx, func(now time.Time, policy retention.Policy) []*eventv1.NormalizedEvent {
		events := make([]*eventv1.NormalizedEvent, len(signals))
		for i, sig := range signals {
			events[i] = normalize.BuildFinding(normalize.Finding{
				InstallID: s.install, SourceID: query.FindingsSource, UID: sig.ID, RuleID: sig.RuleID, RuleVersion: sig.RuleVersion,
				Title: sig.RuleName, SeverityID: uint32(sig.Severity), //nolint:gosec // G115: mức 1 tới 5
				Revision: sig.Revision, Count: sig.Count, WindowStart: sig.WindowStart, WindowEnd: sig.WindowEnd, At: sig.At,
				Entity: sig.Entity, Origin: sig.Origin, Exception: sig.Exception, Lookups: tableUses(sig.Lookups),
				FeedHits:   feedHitText(sig.FeedHits),
				ReceivedAt: now, Policy: policy,
			})
		}
		return events
	})
	if refused, ok := errors.AsType[*queueError](err); ok {
		return &detect.SinkError{Full: refused.full, Err: refused.err}
	}
	return err
}

// tableUses đổi các bảng tra của một tín hiệu thành chuỗi "tên@bản,…" ghi vào sự kiện của nó (unmapped.lookups), để người
// trực biết luật đã so với bản nào của danh sách. Không có bảng thì trả chuỗi rỗng.
func tableUses(uses []query.TableUse) string {
	parts := make([]string, len(uses))
	for i, u := range uses {
		parts[i] = u.Table + "@" + strconv.FormatInt(u.Version, 10)
	}
	return strings.Join(parts, ",")
}

// feedHitText viết các dòng danh sách tải đã khớp thành chữ ghi vào sự kiện của tín hiệu (unmapped.feed_hits), mỗi dòng
// "bảng khoá nguon=… ngay_them=…", cách nhau bằng "; ". Một chuỗi phẳng như unmapped.lookups, để tìm được bằng ký tự đại
// diện và đọc được ngay trên trang sự kiện. Không có dòng nào thì trả chuỗi rỗng.
func feedHitText(hits []detect.FeedHit) string {
	parts := make([]string, len(hits))
	for i, h := range hits {
		parts[i] = h.Table + " " + h.Key + " " + lookup.FeedSourcesColumn + "=" + h.Sources + " " + lookup.FeedAddedColumn + "=" + h.Added
	}
	return strings.Join(parts, "; ")
}
