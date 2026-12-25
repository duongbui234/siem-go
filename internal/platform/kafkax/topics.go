package kafkax

import (
	"math"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/install"
)

// Danh sách năm topic của sản phẩm và cấu hình phải có (ADR-0021, LLD 02 mục 3.5). Đây là chỗ duy
// nhất giữ danh sách: `siemctl migrate up` tạo topic từ nó, bước kiểm lúc khởi động so với nó. Số
// tính từ kiểu cài và tải thiết kế, không ai gõ tay.

// Load là tải mà bản cài được định cỡ, lấy từ install.design_eps và install.design_log_bytes.
type Load struct {
	// EPS là số sự kiện mỗi giây, từ 1.
	EPS int
	// LogBytes là độ dài trung bình một dòng log, byte, từ 1.
	LogBytes int
}

// TopicSpec là cấu hình một topic phải có.
type TopicSpec struct {
	Name       string
	Partitions int32
	// Replicas là số bản sao: 1 ở kiểu một máy, còn lại 3.
	Replicas int16
	// MinInSync là min.insync.replicas: 1 ở kiểu một máy, còn lại 2. Với acks=all, đây là số bản
	// sao phải có bản ghi trước khi người ghi được báo là đã bền (INV-01).
	MinInSync int
	// RetentionBytes là trần dung lượng của mỗi partition.
	RetentionBytes int64
	// Retention là trần thời gian giữ, hoặc Forever; có cả hai trần thì cái nào tới trước, đoạn cũ bị xoá.
	Retention time.Duration
	// SegmentBytes là cỡ một tệp đoạn. Kafka xoá nguyên từng tệp, nên đoạn to hơn nhiều so với
	// RetentionBytes thì partition phình quá trần.
	SegmentBytes int64
	// FlushEach bắt broker fsync từng bản ghi (flush.messages=1): kiểu một máy không có bản sao
	// nào khác để trông vào khi mất điện.
	FlushEach bool
}

// Forever là Retention của topic không xoá theo giờ: retention.ms = -1, giá trị Kafka hiểu là không có hạn.
// Kafka xoá theo giờ mà không nhìn ai đã đọc, nên một kho hỏng lâu ngày làm mất log đã trả 200 (ADR-0042).
const Forever = -time.Millisecond

const (
	mainPartitions  = 12
	alertPartitions = 6
	dlqPartitions   = 3

	day            = 24 * time.Hour
	alertRetention = 7 * day
	dlqRetention   = 14 * day

	// keepSeconds là 72 giờ: thời gian hai topic chính phải giữ ở đúng tải thiết kế.
	keepSeconds = 72 * 3600

	mib = 1 << 20
	gib = 1 << 30
)

// shell là phần siem-go thêm vào mỗi bản ghi ngoài dòng log, byte.
const (
	rawShell  = 160
	normShell = 650
)

// MaxRecordBytes là trần một bản ghi Kafka (max.message.bytes), giống nhau ở mọi topic.
const MaxRecordBytes = mib

// compression trả tỉ lệ nén đo được, nhân 100, của hai topic chính ở bậc tải eps. Mỗi bậc lấy chỗ
// nén kém nhất của bậc, nên sai thì sai về phía giữ dư (số đo ngày 23/12/2026, mục 3).
func compression(eps int) (raw, norm int) {
	switch {
	case eps >= 1000:
		return 320, 460
	case eps >= 100:
		return 150, 210
	default:
		return 95, 130
	}
}

// perPartition trả số byte mỗi partition để giữ keepSeconds ở tải load: eps × thời gian × (vỏ + dòng
// log) ÷ tỉ lệ nén ÷ số partition, làm tròn lên. Tính bằng float64 để tải lớn không tràn số.
func perPartition(load Load, shell, ratio100 int) int64 {
	total := float64(load.EPS) * keepSeconds * float64(shell+load.LogBytes) * 100 / float64(ratio100)
	return int64(math.Ceil(total / mainPartitions))
}

// Topics trả cấu hình năm topic của bản cài kiểu p, tên theo n, định cỡ theo load. Hai số của load
// phải dương; config đã kiểm điều đó trước khi tới đây.
func Topics(n Names, p install.Profile, load Load) []TopicSpec {
	replicas, minInSync, flush := int16(3), 2, false
	if p == install.Single {
		replicas, minInSync, flush = 1, 1, true
	}
	spec := func(name string, partitions int32, retentionBytes int64, retention time.Duration) TopicSpec {
		return TopicSpec{
			Name: name, Partitions: partitions, Replicas: replicas, MinInSync: minInSync,
			RetentionBytes: retentionBytes, Retention: retention,
			// Kafka 4.3.2 từ chối segment.bytes dưới 1 MiB.
			SegmentBytes: min(max(retentionBytes/8, mib), gib),
			FlushEach:    flush,
		}
	}
	// Ba topic nhỏ lớn theo tải, có sàn và trần. So trước khi nhân để tải rất lớn không tràn số.
	small := func(perEvent, lo, hi int64) int64 {
		if int64(load.EPS) >= hi/perEvent {
			return hi
		}
		return max(int64(load.EPS)*perEvent, lo)
	}
	alert := small(mib, 8*mib, gib)
	dlq := small(2*mib, 16*mib, 2*gib)
	raw, norm := compression(load.EPS)
	return []TopicSpec{
		spec(n.IngestRaw, mainPartitions, perPartition(load, rawShell, raw), Forever),
		spec(n.EventsNorm, mainPartitions, perPartition(load, normShell, norm), Forever),
		spec(n.Alert, alertPartitions, alert, alertRetention),
		spec(n.IngestRawDLQ, dlqPartitions, dlq, dlqRetention),
		spec(n.EventsNormDLQ, dlqPartitions, dlq, dlqRetention),
	}
}
