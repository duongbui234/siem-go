package monitor

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/lease"
)

// Cửa syslog UDP mất gói (LLD 10 mục 3.11, ticket 58). UDP không có sức ép ngược: mất thì người gửi không biết và không
// gửi lại, nên mất là chuyện phải báo chứ không chỉ là một số đo. Số gói do ingest đếm và ghi theo phút vào PostgreSQL;
// việc ở đây chỉ đọc tổng.

// UDPJobName là tên việc trong siem.job_state.
const UDPJobName = "udp-check"

const (
	// udpWindow là cửa sổ xét; udpSettle là phần gần đây nhất bị bỏ qua vì ingest ghi số mỗi phút một lần, nên phút vừa
	// hết có thể chưa tới bảng.
	udpWindow = 5 * time.Minute
	udpSettle = time.Minute
	// Chỉ xét khi tới socket từ udpBusyRate gói mỗi giây (trung bình cả cửa sổ) và mất từ 1/udpLossOneIn số đó, tức
	// 0,1%. Dưới tải đó, vài gói mất lúc khởi động lại đã vượt 0,1% và báo nhầm.
	udpBusyRate  = 1000
	udpLossOneIn = 1000

	udpLoss = "udp-loss:"
)

// UDPSeen là tổng số gói của một bản ingest trong cửa sổ.
type UDPSeen struct {
	Instance      string `json:"instance"`
	Received      int64  `json:"received"`       // đã đọc khỏi socket
	QueueDropped  int64  `json:"queue_dropped"`  // đã đọc mà không vào được ingest.raw
	KernelDropped int64  `json:"kernel_dropped"` // nhân bỏ trước khi đọc
}

// UDPJob là việc nền mở sự cố gấp khi một bản ingest mất gói syslog UDP quá ngưỡng. totals trả tổng theo bản của các phút
// trong [since, until); lỗi của nó làm hỏng lượt, và sự cố của lượt trước đứng yên (INV-06). Báo cáo của lượt là chính
// các tổng, để người vận hành xem được số mà câu báo dựa vào.
func UDPJob(totals func(ctx context.Context, since, until time.Time) ([]UDPSeen, error)) lease.Job {
	return lease.Job{Name: UDPJobName, Period: checkEvery, Retry: checkEvery, Run: func(ctx context.Context, _ *lease.Held) (lease.Outcome, error) {
		until := time.Now().Truncate(time.Minute).Add(-udpSettle)
		seen, err := totals(ctx, until.Add(-udpWindow), until)
		if err != nil {
			return lease.Outcome{}, fmt.Errorf("read syslog udp counts: %w", err)
		}
		return lease.Outcome{Report: seen, Problems: udpProblems(seen)}, nil
	}}
}

// udpProblems đổi tổng của cửa sổ thành sự cố, mỗi bản ingest một khoá. Số "đã tới socket" là gói đã đọc cộng gói nhân bỏ;
// gói mất là nhân bỏ cộng hàng đợi bỏ. Câu báo nói đúng tỉ lệ được đo ("trong số gói đã tới socket"): gói mất trên đường
// mạng trước khi tới máy không đếm được.
func udpProblems(seen []UDPSeen) []lease.Problem {
	var out []lease.Problem
	for _, s := range seen {
		arrived, lost := s.Received+s.KernelDropped, s.QueueDropped+s.KernelDropped
		rate := arrived / int64(udpWindow/time.Second)
		if rate < udpBusyRate || lost*udpLossOneIn < arrived {
			continue
		}
		percent := strings.Replace(fmt.Sprintf("%.2f%%", float64(lost)*100/float64(arrived)), ".", ",", 1)
		out = append(out, lease.Problem{Key: udpLoss + s.Instance, Urgent: true, Text: fmt.Sprintf(
			"syslog UDP ở %s mất %s số gói đã tới socket trong 5 phút, ở %d gói mỗi giây: %d gói bị nhân bỏ, %d gói không vào được hàng đợi",
			s.Instance, percent, rate, s.KernelDropped, s.QueueDropped)})
	}
	return out
}
