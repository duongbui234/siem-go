package web

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Trang kiểm toán (LLD 09 mục 3.10): lọc theo người, việc và khoảng giờ, kèm kết quả kiểm chuỗi băm. Cần audit.read.

const (
	// auditPageRows là số dòng một trang.
	auditPageRows = 100
	// chainTimeout rộng hơn queryTimeout: kiểm chuỗi đọc cả bảng (đo ngày 28/12/2026: 62 ms cho 50.000 dòng).
	chainTimeout = 30 * time.Second
)

// AuditLog là phần đọc nhật ký mà trang cần. audit.Reader cài nó.
type AuditLog interface {
	Search(ctx context.Context, f audit.Filter) ([]audit.Row, error)
}

// Chain kiểm chuỗi băm. *audit.Checker cài nó, giữ kết quả một lúc.
type Chain interface {
	Check(ctx context.Context) (audit.Report, time.Time, error)
}

// auditData là dữ liệu của trang kiểm toán.
type auditData struct {
	// Form giữ nguyên chữ người dùng vừa gõ.
	Actor, Action, From, To string
	Notice                  string // vì sao bộ lọc không dùng được
	Broken                  string // khác rỗng: chuỗi gãy, hiện dải đỏ
	Chain                   string // kết quả kiểm khi chuỗi liền hay chưa kiểm được
	Rows                    []auditRow
	Older                   string // địa chỉ trang dòng cũ hơn; rỗng khi hết
}

// auditRow là một dòng nhật ký, mọi ô đã là chữ.
type auditRow struct {
	Seq                             int64
	At, Actor, Action, Object, From string
	Result, Detail                  string
	Denied                          bool
}

// auditPage là GET /audit. Bộ lọc nằm trong địa chỉ, nên gửi được cho người khác và chạy khi tắt JavaScript.
func (s *Site) auditPage(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	q := r.URL.Query()
	zone := localtime.Zone(who.TimeZone)
	data := auditData{Actor: q.Get("actor"), Action: q.Get("action"), From: q.Get("from"), To: q.Get("to")}
	filter := audit.Filter{
		Actor: strings.TrimSpace(data.Actor), Action: strings.TrimSpace(data.Action), Limit: auditPageRows + 1,
	}
	status := http.StatusOK
	for _, t := range []struct {
		text string
		out  *time.Time
	}{{data.From, &filter.From}, {data.To, &filter.To}} {
		if t.text == "" {
			continue
		}
		at, ok := parseLocal(t.text, zone)
		if !ok {
			data.Notice, status = "Giờ không đọc được. Chọn bằng ô giờ, hoặc gõ như 2026-12-28T09:00.", http.StatusBadRequest
		}
		*t.out = at
	}
	if before := q.Get("before"); before != "" {
		n, err := strconv.ParseInt(before, 10, 64)
		if err != nil || n < 1 {
			data.Notice, status = "Địa chỉ trang không hợp lệ.", http.StatusBadRequest
		}
		filter.Before = n
	}

	chainCtx, cancel := context.WithTimeout(r.Context(), chainTimeout)
	defer cancel()
	switch report, at, err := s.chain.Check(chainCtx); {
	case err != nil:
		if r.Context().Err() != nil {
			return
		}
		s.log.WarnContext(r.Context(), "audit chain check failed", logging.KeyRequestID, w.Header().Get("X-Request-Id"),
			logging.KeyError, err)
		data.Chain = "Chưa kiểm được chuỗi kiểm toán lúc này."
	case report.Broken != 0:
		data.Broken = "Chuỗi kiểm toán GÃY ở dòng " + strconv.FormatInt(report.Broken, 10) + ": " + chainReason(report.Reason) +
			". Kiểm lúc " + localtime.Format(at, zone) + "."
	default:
		data.Chain = "Chuỗi kiểm toán liền: " + strconv.FormatInt(report.Rows, 10) + " dòng, kiểm lúc " + localtime.Format(at, zone) + "."
	}

	if status == http.StatusOK {
		ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
		defer cancel()
		rows, err := s.audits.Search(ctx, filter)
		if err != nil {
			s.failed(w, r, err)
			return
		}
		if len(rows) > auditPageRows {
			rows = rows[:auditPageRows]
			older := url.Values{"before": {strconv.FormatInt(rows[len(rows)-1].Seq, 10)}}
			for key, v := range map[string]string{"actor": data.Actor, "action": data.Action, "from": data.From, "to": data.To} {
				if v != "" {
					older.Set(key, v)
				}
			}
			data.Older = "/audit?" + older.Encode()
		}
		for _, row := range rows {
			data.Rows = append(data.Rows, auditRow{
				Seq: row.Seq, At: localtime.Format(row.At, zone), Actor: row.Actor, Action: row.Action, Object: row.Object,
				From: row.ClientIP, Result: string(row.Result), Detail: row.Detail, Denied: row.Result == audit.Denied,
			})
		}
	}
	s.render(w, r, status, s.pages.audit, view{Title: "Kiểm toán", Who: who, Data: data})
}

// chainReason nói chỗ gãy bằng tiếng Việt; lời lạ thì giữ nguyên.
func chainReason(reason string) string {
	switch reason {
	case "the row is missing":
		return "dòng đó đã mất"
	case "it does not follow the row before it":
		return "nó không nối vào dòng trước"
	case "its content no longer matches its hash":
		return "nội dung không còn khớp mã băm"
	}
	return reason
}
