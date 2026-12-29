package app

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/notify"
	"github.com/duongbui234/siem-go/internal/retention"
)

// Tệp này nối nhật ký kiểm toán vào đường log (LLD 10 mục 3.13): audit nói "những dòng này cần rời khỏi PostgreSQL",
// normalize dựng sự kiện, và sự kiện đi qua events.norm vào kho rồi vào bản lưu như mọi log.

// auditExportJob bọc bộ chép thành việc nền audit-export và đăng ký số đo siem_audit_export_lag_rows vào reg. Nhiều bản
// jobs cùng chạy được: lease cho mỗi lượt chỉ một bản làm, và mọi lần dời mốc đi qua Held.Tx (INV-14). Phần bọc nằm ở app
// vì gói audit không được biết lease: siemctl, api và auth đều đứng trên nó.
func auditExportJob(x audit.Exporter, reg prometheus.Registerer) (lease.Job, error) {
	lag := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "siem_audit_export_lag_rows",
		Help: "Audit log rows not yet copied out of PostgreSQL, as of the last run of the export job on any instance.",
	})
	if err := reg.Register(lag); err != nil {
		return lease.Job{}, fmt.Errorf("register audit export metric: %w", err)
	}
	return lease.Job{
		Name: audit.ExportJobName, Period: audit.ExportEvery, Retry: audit.ExportEvery,
		Run: func(ctx context.Context, h *lease.Held) (lease.Outcome, error) {
			step, err := x.Step(ctx, h.Tx)
			if err != nil {
				return lease.Outcome{}, err
			}
			out := lease.Outcome{Report: step.Report, Again: step.Again}
			for _, p := range step.Problems {
				out.Problems = append(out.Problems, lease.Problem(p))
			}
			return out, nil
		},
		Observe: func(s lease.Status) {
			if rep, ok := lease.ReportOf[audit.ExportReport](s); ok {
				lag.Set(float64(rep.Waiting))
			}
		},
	}, nil
}

// auditCopier ghi các dòng kiểm toán vào events.norm (audit.ExportConfig.Write). Dùng đồng thời được.
type auditCopier struct {
	install uuid.UUID
	norm    *normWriter
}

// write trả nil chỉ khi Kafka đã xác nhận mọi dòng. Mã sự kiện suy từ số thứ tự và băm của dòng (ADR-0049), nên chép lại
// một dòng không ra sự kiện thứ hai. Chặn tới khi Kafka trả lời hay ctx huỷ.
func (c *auditCopier) write(ctx context.Context, rows []audit.Record) error {
	// Đổi dạng trước khi hỏi Kafka: dòng không viết được thì lỗi phải nói vậy, không phải "Kafka không nhận".
	raw := make([][]byte, len(rows))
	for i, r := range rows {
		var err error
		if raw[i], err = r.Copy(); err != nil {
			return err
		}
	}
	return c.norm.write(ctx, func(now time.Time, policy retention.Policy) []*eventv1.NormalizedEvent {
		events := make([]*eventv1.NormalizedEvent, len(rows))
		for i, r := range rows {
			events[i] = normalize.BuildAudit(normalize.Audit{
				InstallID: c.install, SourceID: contract.AuditSource,
				EventID: ids.AuditEventID(c.install, uint64(r.Seq), r.Hash), //nolint:gosec // G115: seq từ 1 trở lên
				Seq:     r.Seq, At: r.At, Actor: r.Actor, Action: r.Action, Object: r.Object, OK: r.Result == audit.OK,
				ClientIP: r.ClientIP, RequestID: r.RequestID, Count: r.Folded(), Raw: raw[i], ReceivedAt: now, Policy: policy,
			})
		}
		return events
	})
}

// tellRestored là audit.ExportConfig.Restored trên hộp thư chờ của notify: một tin gấp cho mọi kênh đang bật, một lần cho
// mỗi lời khai.
func tellRestored(ctx context.Context, tx pgx.Tx, r audit.Restoration, by string) error {
	return notify.TellIssues(ctx, tx, []notify.Issue{{
		ID: r.ID(), Key: notify.KeyAuditRestored, Urgent: true, Opened: time.Now(), Why: notify.WhyEvent,
		Text: fmt.Sprintf("%s khai rằng PostgreSQL vừa được khôi phục từ bản sao lưu: nhật ký kiểm toán lùi về dòng %d", by, r.AfterSeq),
	}})
}

const (
	// placeEvery là quãng giữa hai lần hỏi địa chỉ của kho đối tượng: việc chép chạy mỗi 15 giây, mà địa chỉ hầu như không đổi.
	placeEvery   = 10 * time.Minute
	placeTimeout = 2 * time.Second
)

// copyPlace trả lời "bản sao kiểm toán cuối cùng nằm ở đâu" cho trang sức khoẻ, từ địa chỉ của bản lưu. Nó chỉ nhận ra
// chính máy này: một máy khác trong cùng phòng, hay một ổ đĩa mạng gắn từ máy này, thì nó không biết. Dùng đồng thời được.
type copyPlace struct {
	host    string // không có cổng; rỗng là chưa khai bản lưu
	resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	own     func() ([]net.Addr, error)

	mu    sync.Mutex
	last  audit.Place
	until time.Time // còn dùng last tới lúc này
}

// newCopyPlace dựng copyPlace cho bản lưu ở endpoint (host hay host:port); rỗng là chưa khai.
func newCopyPlace(endpoint string) *copyPlace {
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		host = endpoint
	}
	return &copyPlace{
		host: host, own: net.InterfaceAddrs,
		resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
	}
}

// at trả nơi bản sao nằm. Không phân giải được tên thì trả câu trả lời cũ, hay audit.PlaceUnknown khi chưa có: không biết
// thì không được nói là đã ở ngoài (INV-06). Chặn tối đa placeTimeout.
func (p *copyPlace) at(ctx context.Context) audit.Place {
	if p.host == "" {
		return audit.PlaceNone
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if time.Now().Before(p.until) {
		return p.last
	}
	p.until = time.Now().Add(placeEvery) // cả khi hỏng: một DNS chết không được thêm 2 giây vào mỗi lượt chép
	ctx, cancel := context.WithTimeout(ctx, placeTimeout)
	defer cancel()
	addrs, err := p.resolve(ctx, p.host)
	if err != nil || len(addrs) == 0 {
		return p.last
	}
	own, err := p.own()
	if err != nil {
		return p.last
	}
	here := func(a netip.Addr) bool {
		a = a.Unmap().WithZone("")
		return a.IsLoopback() || a.IsUnspecified() || slices.ContainsFunc(own, func(o net.Addr) bool {
			prefix, err := netip.ParsePrefix(o.String())
			return err == nil && prefix.Addr().Unmap() == a
		})
	}
	p.last = audit.PlaceElsewhere
	if slices.ContainsFunc(addrs, here) {
		p.last = audit.PlaceSameHost
	}
	return p.last
}
