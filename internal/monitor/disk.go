package monitor

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/lease"
)

// Đĩa của kho còn đủ chỗ tới lúc nào (LLD 06 mục 3.5).

// DiskJobName là tên việc trong siem.job_state.
const DiskJobName = "disk-check"

const (
	diskEvery = 5 * time.Minute
	// Một mẫu mỗi giờ trong bảy ngày: 168 mẫu, khoảng 4 KB trong job_state.
	diskSampleEvery = time.Hour
	diskWindow      = 7 * 24 * time.Hour
	// diskEnough là quãng ngắn nhất cho ra một tốc độ: ngắn hơn một ngày thì giờ làm việc và giờ ngủ cho hai con số khác hẳn nhau.
	diskEnough = day
	// diskSoon là khi dự báo thành sự cố; diskLow là khi không cần dự báo nữa. Dưới 5 GB thì ingest ngừng nhận.
	diskSoon = 7 * day
	diskLow  = 15 * gigabyte

	day      = 24 * time.Hour
	gigabyte = 1_000_000_000
)

// DiskConfig là những gì việc canh đĩa cần; mọi trường bắt buộc.
type DiskConfig struct {
	DB lease.DB
	// Store trả cỡ của kho và chỗ trống trên ổ của nó, byte.
	Store func(ctx context.Context) (size, free int64, err error)
	// Days trả số ngày giữ log dài nhất đang dùng.
	Days func(ctx context.Context) (int, error)
	// KafkaFree trả chỗ trống trên ổ của Kafka, byte; -1 là không biết.
	KafkaFree func() int64
}

// DiskSample là cỡ của kho tại một lúc: giây Unix, rồi byte. Mảng thay cho struct để 168 mẫu trong JSON không lặp lại tên trường.
type DiskSample [2]int64

// at là lúc lấy mẫu.
func (s DiskSample) at() time.Time { return time.Unix(s[0], 0) }

// DiskReport là kết quả một lượt, lưu trong job_state. Nó cũng là trí nhớ của lượt sau: Samples.
type DiskReport struct {
	Size    int64        `json:"size"`
	Free    int64        `json:"free"`
	Days    int          `json:"days"`
	PerDay  *float64     `json:"per_day"` // byte mỗi ngày; null là chưa đo
	Samples []DiskSample `json:"samples"`
	Low     bool         `json:"low"` // đang dưới diskLow; lên quá thêm 1 GB mới thôi
	// KafkaFree là chỗ trống trên ổ của Kafka lần cuối đo được; null là chưa lần nào.
	KafkaFree *int64 `json:"kafka_free"`
}

// DiskJob là việc nền canh chỗ trống, năm phút một lần. Kho không trả lời thì lượt hỏng, và các mẫu cũ còn nguyên cho lượt sau.
func DiskJob(cfg DiskConfig) lease.Job {
	return lease.Job{Name: DiskJobName, Period: diskEvery, Retry: diskEvery, Run: func(ctx context.Context, _ *lease.Held) (lease.Outcome, error) {
		old, err := ReadDisk(ctx, cfg.DB)
		if err != nil {
			return lease.Outcome{}, err
		}
		size, free, err := cfg.Store(ctx)
		if err != nil {
			return lease.Outcome{}, fmt.Errorf("read disk usage of the event store: %w", err)
		}
		days, err := cfg.Days(ctx)
		if err != nil {
			return lease.Outcome{}, err
		}
		r := old.next(time.Now(), size, free, cfg.KafkaFree(), days)
		problems := r.problems(old.Low)
		r.Low = len(problems) > 0 && problems[0].Urgent
		return lease.Outcome{Report: r, Problems: problems}, nil
	}}
}

// ReadDisk đọc báo cáo của lượt tốt gần nhất. Chưa có lượt nào, hay báo cáo của một bản khác không đọc được, thì trả báo cáo rỗng: mất mẫu chỉ là phải đo lại một ngày.
func ReadDisk(ctx context.Context, db lease.DB) (DiskReport, error) {
	s, err := lease.ReadStatus(ctx, db, DiskJobName)
	if err != nil && !errors.Is(err, lease.ErrUnknownJob) {
		return DiskReport{}, err
	}
	r, _ := lease.ReportOf[DiskReport](s)
	return r, nil
}

// next là báo cáo của lượt lúc now, nối tiếp r. Mẫu ở tương lai bị bỏ: đồng hồ máy vừa lùi lại. kafkaFree là -1 khi không đo được, và khi đó số của lượt trước được giữ: coi "không biết" là "đủ chỗ" thì sự cố tự đóng đúng lúc Kafka chết vì hết đĩa (INV-06).
func (r DiskReport) next(now time.Time, size, free, kafkaFree int64, days int) DiskReport {
	out := DiskReport{Size: size, Free: free, Days: days, KafkaFree: r.KafkaFree}
	if kafkaFree >= 0 {
		out.KafkaFree = &kafkaFree
	}
	for _, s := range r.Samples {
		if age := now.Sub(s.at()); age >= 0 && age <= diskWindow {
			out.Samples = append(out.Samples, s)
		}
	}
	current := DiskSample{now.Unix(), size}
	if n := len(out.Samples); n == 0 || now.Sub(out.Samples[n-1].at()) >= diskSampleEvery {
		out.Samples = append(out.Samples, current)
	}
	if perDay := slope(out.Samples); !math.IsNaN(perDay) {
		out.PerDay = &perDay
	}
	return out
}

// slope là số byte thêm mỗi ngày, NaN khi các mẫu chưa trải đủ một ngày. Đường thẳng khớp nhất qua mọi mẫu, thay vì hiệu của mẫu cuối và mẫu đầu: kho tụt xuống mỗi lần xoá một ngày
// cũ và mỗi lần gộp part, và chỉ hai điểm thì con số tuỳ vào chúng rơi trước hay sau một lần tụt. Các mẫu không cần đều nhau: máy tắt qua đêm chỉ là một chỗ thưa.
func slope(samples []DiskSample) float64 {
	n := len(samples)
	if n < 2 || samples[n-1].at().Sub(samples[0].at()) < diskEnough {
		return math.NaN()
	}
	var meanX, meanY float64
	x := func(s DiskSample) float64 { return s.at().Sub(samples[0].at()).Hours() / 24 }
	for _, s := range samples {
		meanX += x(s) / float64(n)
		meanY += float64(s[1]) / float64(n)
	}
	var both, square float64
	for _, s := range samples {
		dx := x(s) - meanX
		both += dx * (float64(s[1]) - meanY)
		square += dx * dx
	}
	return both / square
}

// fullIn trả còn bao lâu thì đầy; 0 là không đầy, hay chưa đo. Kho chỉ lớn tới khi đủ hạn giữ: từ đó mỗi ngày thêm một ngày và bớt một ngày. Phần còn phải lớn thêm vừa chỗ trống thì
// không bao giờ đầy.
func (r DiskReport) fullIn() time.Duration {
	if r.PerDay == nil || *r.PerDay <= 0 || r.growth() <= float64(r.Free) {
		return 0
	}
	return time.Duration(float64(r.Free) / *r.PerDay * float64(day))
}

// growth là số byte kho còn lớn thêm tới khi đủ hạn giữ. Chỉ gọi khi đã đo.
func (r DiskReport) growth() float64 { return *r.PerDay*float64(r.Days) - float64(r.Size) }

// problems trả sự cố của báo cáo. Một khoá cho cả hai ổ và cả hai mức: ở kiểu một máy chúng là cùng một ổ. wasLow là lượt
// trước đã báo hết chỗ: khi đó phải hơn ngưỡng 1 GB mới thôi, để chỗ trống đứng quanh 15 GB không mở rồi đóng sự cố cả ngày.
func (r DiskReport) problems(wasLow bool) []lease.Problem {
	limit := int64(diskLow)
	if wasLow {
		limit += gigabyte
	}
	var low []string
	if r.Free < limit {
		low = append(low, "ổ của ClickHouse còn "+size(r.Free))
	}
	if r.KafkaFree != nil && *r.KafkaFree < limit {
		low = append(low, "ổ của Kafka còn "+size(*r.KafkaFree))
	}
	if len(low) > 0 {
		return []lease.Problem{{Key: "disk-low", Urgent: true, Text: strings.Join(low, ", ") + "; dưới 5 GB thì siem-go ngừng nhận log"}}
	}
	if in := r.fullIn(); in > 0 && in < diskSoon {
		return []lease.Problem{{Key: "disk-low", Text: r.String()}}
	}
	return nil
}

// String nói đĩa còn đủ bao lâu, cho sự cố và cho siemctl.
func (r DiskReport) String() string {
	head := fmt.Sprintf("Kho %s, ổ của nó còn trống %s", size(r.Size), size(r.Free))
	switch in := r.fullIn(); {
	case r.Days == 0:
		return "Đĩa của kho: chưa đo"
	case r.PerDay == nil:
		return head + "; mỗi ngày thêm bao nhiêu thì chưa đo, cần số liệu của một ngày"
	case *r.PerDay <= 0:
		return head + "; bảy ngày qua kho không lớn thêm"
	case in > 0:
		return fmt.Sprintf("%s; mỗi ngày thêm %s và giữ %d ngày thì đầy sau %d ngày", head, size(int64(*r.PerDay)), r.Days, int(in/day))
	default:
		return fmt.Sprintf("%s; mỗi ngày thêm %s, đủ chỗ cho %d ngày giữ log", head, size(int64(*r.PerDay)), r.Days)
	}
}

// size viết số byte cho người đọc: GB với hai chữ số lẻ, hay MB khi nhỏ hơn 1 GB.
func size(n int64) string {
	if n < gigabyte {
		return fmt.Sprintf("%d MB", n/1_000_000)
	}
	return strings.Replace(fmt.Sprintf("%.2f GB", float64(n)/gigabyte), ".", ",", 1)
}
