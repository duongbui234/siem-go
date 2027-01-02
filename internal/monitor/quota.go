package monitor

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/lease"
)

// Nguồn chạm hạn mức byte mỗi giây (ADR-0068, LLD 15b mục 3.9). Số lần chạm do ingest đếm và app ghi theo phút; việc ở
// đây chỉ đọc vài phút gần nhất. Một đợt là một sự cố: còn lần chạm nào trong cửa sổ thì sự cố còn mở, hết thì tự đóng.

// QuotaJobName là tên việc trong siem.job_state.
const QuotaJobName = "quota-check"

const (
	// quotaEvery là nhịp hỏi. Cộng nhịp ghi của ingest (15 giây) và nhịp gom sự cố thì từ lần chạm tới lúc mở khoảng 75 giây.
	quotaEvery = 30 * time.Second
	// quotaWindow là quãng nhìn lại: không chạm suốt chừng này thì đợt đã hết. Hai đợt cách nhau ngắn hơn là một sự cố.
	quotaWindow = 10 * time.Minute

	quotaKey = "quota:"
)

// QuotaSeen là số lần một nguồn chạm hạn mức trong cửa sổ.
type QuotaSeen struct {
	Source  string `json:"source"`
	Limit   int64  `json:"limit"`   // hạn mức hiện tại, byte mỗi giây
	HTTP    int64  `json:"http"`    // số yêu cầu bị trả 429
	Syslog  int64  `json:"syslog"`  // số lần kết nối syslog phải dừng
	Dropped int64  `json:"dropped"` // số gói UDP đã mất
}

// QuotaJob là việc nền mở sự cố quota:<nguồn> khi một nguồn gửi quá hạn mức. read trả các nguồn đã chạm trong quãng within
// vừa qua; lỗi của nó làm hỏng lượt, và sự cố của lượt trước đứng yên (INV-06). Báo cáo của lượt là chính các số đó.
func QuotaJob(read func(ctx context.Context, within time.Duration) ([]QuotaSeen, error)) lease.Job {
	return lease.Job{Name: QuotaJobName, Period: quotaEvery, Retry: quotaEvery, Run: func(ctx context.Context, _ *lease.Held) (lease.Outcome, error) {
		seen, err := read(ctx, quotaWindow)
		if err != nil {
			return lease.Outcome{}, fmt.Errorf("read quota hits: %w", err)
		}
		return lease.Outcome{Report: seen, Problems: quotaProblems(seen)}, nil
	}}
}

// quotaProblems đổi các nguồn đã chạm thành sự cố, mỗi nguồn một khoá. Gấp khi có gói UDP mất: người gửi không biết và
// không gửi lại. HTTP và syslog TCP thì người gửi được bảo chậm lại, nên câu báo chỉ nói tới hết phần siem-go biết: bên
// gửi có hàng đợi đầy thì tự nó bỏ.
func quotaProblems(seen []QuotaSeen) []lease.Problem {
	var out []lease.Problem
	for _, s := range seen {
		if s.HTTP == 0 && s.Syslog == 0 && s.Dropped == 0 {
			continue
		}
		text := fmt.Sprintf("nguồn %s gửi quá hạn mức %s mỗi giây", s.Source, byteText(s.Limit))
		if s.Dropped > 0 {
			text += fmt.Sprintf(": %d gói syslog UDP đã bị bỏ trong 10 phút qua và KHÔNG lấy lại được", s.Dropped)
		} else {
			text += "; người gửi đang bị bảo chậm lại (HTTP 429 hay ngừng đọc syslog), chưa có log nào bị bỏ ở phía siem-go"
		}
		text += fmt.Sprintf(". Nâng hạn mức bằng `siemctl source limit %s <byte mỗi giây>` nếu lượng log này là bình thường", s.Source)
		out = append(out, lease.Problem{Key: quotaKey + s.Source, Urgent: s.Dropped > 0, Text: text})
	}
	return out
}

// byteText viết một số byte cho người đọc, đơn vị thập phân như hạn mức được khai: 2000000 là "2 MB", 2500000 là "2,5 MB".
// Số không tròn tới hai chữ số lẻ thì làm tròn.
func byteText(n int64) string {
	unit, name := 1e3, "KB"
	switch {
	case n >= 1e9:
		unit, name = 1e9, "GB"
	case n >= 1e6:
		unit, name = 1e6, "MB"
	}
	v := strconv.FormatFloat(float64(n)/unit, 'f', 2, 64)
	v = strings.TrimSuffix(strings.TrimRight(v, "0"), ".")
	return strings.Replace(v, ".", ",", 1) + " " + name
}
