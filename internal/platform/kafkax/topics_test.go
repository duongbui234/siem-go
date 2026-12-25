package kafkax_test

import (
	"math"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
)

// byName trả spec của từng topic trong danh sách, để test đọc theo tên thay vì theo thứ tự.
func byName(specs []kafkax.TopicSpec) map[string]kafkax.TopicSpec {
	out := make(map[string]kafkax.TopicSpec, len(specs))
	for _, s := range specs {
		out[s.Name] = s
	}
	return out
}

// Bốn hàng của bảng dung lượng ở kế hoạch giai đoạn 0, khối 0.5: số MB (10^6 byte) hay GB mỗi
// partition của hai topic chính. Số kỳ vọng chép từ bảng, không tính lại theo công thức.
func TestRetentionBytes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		load      kafkax.Load
		unit      float64 // byte của một đơn vị làm tròn: 1 MB, hay 0,1 GB
		raw, norm float64
	}{
		{name: "lab, dòng ngắn", load: kafkax.Load{EPS: 5, LogBytes: 310}, unit: 1e6, raw: 53, norm: 80},
		{name: "lab, dòng dài", load: kafkax.Load{EPS: 5, LogBytes: 1000}, unit: 1e6, raw: 132, norm: 137},
		{name: "1000 EPS, dòng ngắn", load: kafkax.Load{EPS: 1000, LogBytes: 310}, unit: 1e8, raw: 32, norm: 45},
		{name: "1000 EPS, dòng dài", load: kafkax.Load{EPS: 1000, LogBytes: 1000}, unit: 1e8, raw: 78, norm: 77},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			specs := byName(kafkax.Topics(kafkax.NewNames(""), install.Lab, tt.load))
			for topic, want := range map[string]float64{"ingest.raw": tt.raw, "events.norm": tt.norm} {
				if got := math.Round(float64(specs[topic].RetentionBytes) / tt.unit); got != want {
					t.Errorf("%s: retention.bytes = %d (%v đơn vị), muốn %v", topic, specs[topic].RetentionBytes, got, want)
				}
			}
		})
	}
}

// Năm topic của bản lab 5 EPS: số partition, bản sao, thời gian giữ, trần của ba topic nhỏ và cỡ
// đoạn đúng bảng ở khối 0.5 và LLD 02 mục 3.5.
func TestTopics_Lab(t *testing.T) {
	t.Parallel()
	const mib = 1 << 20
	got := byName(kafkax.Topics(kafkax.NewNames("x-"), install.Lab, kafkax.Load{EPS: 5, LogBytes: 310}))
	day := 24 * time.Hour
	want := []struct {
		name       string
		partitions int32
		retention  time.Duration
		bytes      int64 // 0: hai topic chính, đã kiểm ở TestRetentionBytes
	}{
		{"x-ingest.raw", 12, kafkax.Forever, 0},
		{"x-events.norm", 12, kafkax.Forever, 0},
		{"x-alert", 6, 7 * day, 8 * mib},
		{"x-ingest.raw.dlq", 3, 14 * day, 16 * mib},
		{"x-events.norm.dlq", 3, 14 * day, 16 * mib},
	}
	if len(got) != len(want) {
		t.Fatalf("có %d topic, muốn %d", len(got), len(want))
	}
	for _, w := range want {
		s := got[w.name]
		if s.Partitions != w.partitions || s.Retention != w.retention || (w.bytes != 0 && s.RetentionBytes != w.bytes) {
			t.Errorf("%s = %+v, muốn %d partition, giữ %v, %d byte", w.name, s, w.partitions, w.retention, w.bytes)
		}
		if s.Replicas != 3 || s.MinInSync != 2 || s.FlushEach {
			t.Errorf("%s = %+v, muốn 3 bản sao, ISR tối thiểu 2, không flush từng bản ghi", w.name, s)
		}
		if want := min(max(s.RetentionBytes/8, mib), 1<<30); s.SegmentBytes != want {
			t.Errorf("%s: segment.bytes = %d, muốn %d", w.name, s.SegmentBytes, want)
		}
	}
}

// Kiểu một máy: một bản sao và flush từng bản ghi. Tải lớn chạm trần của ba topic nhỏ và của đoạn.
func TestTopics_SingleAndCaps(t *testing.T) {
	t.Parallel()
	const gib = 1 << 30
	for _, s := range kafkax.Topics(kafkax.NewNames(""), install.Single, kafkax.Load{EPS: 100000, LogBytes: 1000}) {
		if s.Replicas != 1 || s.MinInSync != 1 || !s.FlushEach {
			t.Errorf("%s = %+v, muốn 1 bản sao và flush từng bản ghi", s.Name, s)
		}
		if s.SegmentBytes > gib {
			t.Errorf("%s: segment.bytes = %d, trần 1 GiB", s.Name, s.SegmentBytes)
		}
		capBytes := map[string]int64{"alert": gib, "ingest.raw.dlq": 2 * gib, "events.norm.dlq": 2 * gib}[s.Name]
		if capBytes != 0 && s.RetentionBytes != capBytes {
			t.Errorf("%s: retention.bytes = %d, muốn trần %d", s.Name, s.RetentionBytes, capBytes)
		}
	}
}
