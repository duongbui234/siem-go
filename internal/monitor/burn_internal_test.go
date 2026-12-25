package monitor

import (
	"testing"
	"time"
)

// history dựng các thùng 5 phút cho d vừa qua tính tới now, sáu sự kiện thử mỗi phút, và bad(phút thứ mấy trước now) là số cái hỏng trong phút đó.
func history(now time.Time, d time.Duration, bad func(minutesAgo int) int) []Bucket {
	var out []Bucket
	for m := int(d / time.Minute); m > 0; m-- {
		at := now.Add(-time.Duration(m) * time.Minute).Truncate(bucketSize)
		if n := len(out); n == 0 || !out[n-1].Start.Equal(at) {
			out = append(out, Bucket{Start: at})
		}
		last := &out[len(out)-1]
		last.Sent += 6
		last.Refused += bad(m)
	}
	return out
}

// TestBurnRate_OneMinuteOutage: báo động theo tốc độ tiêu ngân sách lỗi. Sáu lần hỏng liền là báo trong một phút, một lần lẻ thì không, hỏng rải rác mà kéo dài thì báo bằng cửa sổ sáu giờ, và hết hỏng thì
// tự đóng trong mười phút. Các con số chép từ ví dụ ở LLD 06 mục 3.3.
func TestBurnRate_OneMinuteOutage(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 26, 9, 4, 0, 0, time.UTC)
	within := func(from, to, n int) func(int) int { // n cái hỏng mỗi phút, từ from tới to phút trước
		return func(m int) int {
			if m <= from && m > to {
				return n
			}
			return 0
		}
	}
	for _, tt := range []struct {
		name string
		d    time.Duration
		bad  func(int) int
		want bool
	}{
		{"không hỏng gì", 6 * time.Hour, within(0, 0, 0), false},
		{"một phút vừa rồi hỏng hết", 6 * time.Hour, within(1, 0, 6), true},
		{"một lần hỏng lẻ", 6 * time.Hour, within(1, 0, 1), false},
		{"bốn lần hỏng liền", 6 * time.Hour, within(1, 0, 4), false},
		{"hỏng một phút, cách đây nửa giờ", 6 * time.Hour, within(30, 29, 6), false},
		{"cứ sáu phút hỏng một lần, suốt sáu giờ", 6 * time.Hour, func(m int) int {
			if m%6 == 1 {
				return 1
			}
			return 0
		}, true},
		{"cứ một giờ hỏng một lần, suốt sáu giờ", 6 * time.Hour, func(m int) int {
			if m%60 == 1 {
				return 1
			}
			return 0
		}, false},
		{"mới bật bốn phút, hỏng hết", 4 * time.Minute, within(4, 0, 6), false},
		{"mới bật sáu phút, hỏng hết", 6 * time.Minute, within(6, 0, 6), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := burnProblems(history(now, tt.d, tt.bad), now)
			if (len(got) == 1) != tt.want {
				t.Fatalf("sự cố %+v, muốn có: %v", got, tt.want)
			}
			if tt.want && (got[0].Key != "ingest-failing" || !got[0].Urgent) {
				t.Errorf("sự cố %+v, muốn ingest-failing, gấp", got[0])
			}
		})
	}
}

// TestBurnRate_Late: tìm thấy trễ có đích thấp hơn (99%, NFR-03), nên một phút trễ chưa là gì; mười phút kho không ghi được thì có. Hai thứ hỏng cùng lúc là hai sự cố.
func TestBurnRate_Late(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 26, 9, 4, 0, 0, time.UTC)
	late := func(minutes int) []Bucket {
		h := history(now, 6*time.Hour, func(m int) int {
			if m <= minutes {
				return 6
			}
			return 0
		})
		for i := range h {
			h[i].Late, h[i].Refused = h[i].Refused, 0
		}
		return h
	}
	if got := burnProblems(late(1), now); len(got) != 0 {
		t.Errorf("trễ một phút: %+v", got)
	}
	got := burnProblems(late(10), now)
	if len(got) != 1 || got[0].Key != "search-late" || !got[0].Urgent {
		t.Fatalf("trễ mười phút: %+v, muốn search-late", got)
	}
	both := late(10)
	both[len(both)-1].Refused = 12
	if got := burnProblems(both, now); len(got) != 2 {
		t.Errorf("vừa không nhận vừa trễ: %+v, muốn hai sự cố", got)
	}
}
