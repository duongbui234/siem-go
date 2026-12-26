package monitor

import (
	"math"
	"strings"
	"testing"
	"time"
)

// grown trả một mẫu mỗi giờ trong quãng span trước now, kho kết thúc ở size và lớn thêm perDay byte mỗi ngày.
func grown(now time.Time, span time.Duration, size, perDay float64) []DiskSample {
	var out []DiskSample
	for at := now.Add(-span); !at.After(now); at = at.Add(time.Hour) {
		out = append(out, DiskSample{at.Unix(), int64(size - perDay*now.Sub(at).Hours()/24)})
	}
	return out
}

// TestDiskForecast: các hàng ở kế hoạch mục 2.6, cùng biên của "chưa đo" và của "đầy trong bảy ngày".
func TestDiskForecast(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name       string
		samples    []DiskSample
		size, free float64 // GB
		text, want string
	}{
		{"mỗi ngày 0,45 GB", grown(now, 7*day, 9e9, 0.45e9), 9, 30, "đầy sau 66 ngày", ""},
		{"mỗi ngày 0,3 GB", grown(now, 7*day, 6e9, 0.3e9), 6, 30, "đủ chỗ cho 90 ngày", ""},
		{"mới có 23 giờ mẫu", grown(now, 23*time.Hour, 9e9, 50e9), 9, 30, "chưa đo", ""},
		{"chưa có mẫu nào", nil, 9, 30, "chưa đo", ""},
		{"kho đang nhỏ đi", grown(now, 7*day, 9e9, -1e9), 9, 30, "không lớn thêm", ""},
		{"đầy sau 6 ngày", grown(now, 7*day, 40e9, 5e9), 40, 30, "đầy sau 6 ngày", "disk-low"},
		{"đầy sau 8 ngày", grown(now, 7*day, 40e9, 3.7e9), 40, 30, "đầy sau 8 ngày", ""},
		{"còn 14 GB", nil, 9, 14, "chưa đo", "disk-low!"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := DiskReport{Samples: tt.samples}.next(now, int64(tt.size*gigabyte), int64(tt.free*gigabyte), 100*gigabyte, 90)
			if !strings.Contains(r.String(), tt.text) {
				t.Errorf("câu %q, muốn có %q", r, tt.text)
			}
			if got := keys(r.problems(false)); got != tt.want {
				t.Errorf("sự cố %q, muốn %q", got, tt.want)
			}
		})
	}
	if got := (DiskReport{}).String(); got != "Đĩa của kho: chưa đo" {
		t.Errorf("chưa có lượt nào: %q", got)
	}
}

// TestDiskSlope: đường thẳng khớp nhất chịu được cả hai thứ mà hiệu của hai đầu không chịu được: máy tắt qua đêm nên mẫu thưa, và kho đã đủ hạn giữ nên mỗi nửa đêm tụt đúng một ngày.
func TestDiskSlope(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 26, 23, 0, 0, 0, time.UTC)
	var daytime, sawtooth []DiskSample
	// Từ 0 giờ tới 23 giờ: mẫu đầu nằm ngay sau một lần tụt, mẫu cuối ngay trước lần kế.
	for _, s := range grown(now, 7*day-time.Hour, 9e9, 0.45e9) {
		hour := s.at().UTC().Hour()
		if hour >= 8 {
			daytime = append(daytime, s)
		}
		sawtooth = append(sawtooth, DiskSample{s[0], int64(40e9 + 0.45e9*float64(hour)/24)})
	}
	if got := slope(daytime); math.Abs(got-0.45e9) > 1e6 {
		t.Errorf("chỉ có mẫu ban ngày: %.0f byte mỗi ngày, muốn 450.000.000", got)
	}
	if got := slope(sawtooth); math.Abs(got) > 0.05e9 {
		t.Errorf("kho đã đứng yên: %.0f byte mỗi ngày, muốn gần 0", got)
	}
}

// TestDiskReport_Next: mỗi giờ nhiều nhất một mẫu, mẫu quá bảy ngày bị bỏ, và mẫu ở tương lai cũng vậy vì đồng hồ máy vừa lùi. Đã báo hết chỗ thì phải lên quá 16 GB mới thôi; ổ của Kafka thấp cũng là cùng sự cố đó, và Kafka thôi trả lời thì con số cuối vẫn còn hiệu lực (INV-06).
func TestDiskReport_Next_INV06(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	r := DiskReport{Samples: []DiskSample{{now.Add(-8 * day).Unix(), 1}, {now.Add(-6 * day).Unix(), 2}, {now.Add(-30 * time.Minute).Unix(), 3}, {now.Add(time.Hour).Unix(), 4}}}
	got := r.next(now, 5, 6, -1, 7)
	if len(got.Samples) != 2 || got.Samples[0][1] != 2 || got.Samples[1][1] != 3 {
		t.Errorf("mẫu còn lại: %v, muốn cái sáu ngày trước và cái nửa giờ trước", got.Samples)
	}
	if later := got.next(now.Add(31*time.Minute), 9, 6, -1, 7); len(later.Samples) != 3 || later.Samples[2][1] != 9 {
		t.Errorf("hơn một giờ từ mẫu cuối: %v, muốn thêm một mẫu", later.Samples)
	}
	for _, tt := range []struct {
		free, kafka int64
		was         bool
		want        string
	}{
		{15.5e9, 100e9, false, ""},
		{15.5e9, 100e9, true, "disk-low!"},
		{16.5e9, 100e9, true, ""},
		{100e9, 14e9, false, "disk-low!"},
		{100e9, -1, false, ""},
		{14e9, 14e9, false, "disk-low!"},
	} {
		if got := keys(DiskReport{}.next(now, 0, tt.free, tt.kafka, 7).problems(tt.was)); got != tt.want {
			t.Errorf("kho còn %d, Kafka còn %d, đã báo %v: %q, muốn %q", tt.free, tt.kafka, tt.was, got, tt.want)
		}
	}
	full := DiskReport{}.next(now, 0, 100e9, 4e9, 7)
	full.Low = true
	blind := full.next(now.Add(diskEvery), 0, 100e9, -1, 7)
	if got := keys(blind.problems(full.Low)); got != "disk-low!" {
		t.Errorf("Kafka chết vì hết đĩa, không đo được nữa: %q, muốn disk-low! còn nguyên", got)
	}
	if got := keys(blind.next(now.Add(2*diskEvery), 0, 100e9, 50e9, 7).problems(true)); got != "" {
		t.Errorf("đo lại được và đã đủ chỗ: %q", got)
	}
}
