package monitor

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/ids"
)

// finder là Finder trả đúng những gì bài đặt sẵn.
type finder struct {
	found map[ids.EventID]time.Time
	err   error
}

// Arrived cài Finder.
func (f finder) Arrived(context.Context, []ids.EventID) (map[ids.EventID]time.Time, error) {
	return f.found, f.err
}

// TestProbe_Look: sự kiện chưa thấy thì chờ, quá 60 giây thì trễ, kể cả khi kho không trả lời. Quá bốn phút thì bỏ, không đếm: chỉ có thể tới đó khi không ai đi tìm nó suốt mấy phút, và Finder không nhìn xa hơn năm phút nên đã vào kho hay chưa cũng trông như nhau.
func TestProbe_Look(t *testing.T) {
	t.Parallel()
	young, tooLate, abandoned, slow := ids.EventID{1}, ids.EventID{2}, ids.EventID{3}, ids.EventID{4}
	now := time.Now()
	waiting := []sent{{abandoned, now.Add(-5 * time.Minute)}, {slow, now.Add(-3 * time.Minute)}, {tooLate, now.Add(-61 * time.Second)}, {young, now.Add(-30 * time.Second)}}
	for _, tt := range []struct {
		name        string
		finder      finder
		late, still []ids.EventID
	}{
		{"kho chưa có gì", finder{}, []ids.EventID{slow, tooLate}, []ids.EventID{young}},
		{"kho không trả lời", finder{err: errors.New("clickhouse chết")}, []ids.EventID{slow, tooLate}, []ids.EventID{young}},
		{"tìm muộn mà vào kho đúng hạn", finder{found: map[ids.EventID]time.Time{
			abandoned: now.Add(-5 * time.Minute).Add(2 * time.Second), slow: now.Add(-3 * time.Minute).Add(61 * time.Second), young: now,
		}}, []ids.EventID{slow, tooLate}, nil},
	} {
		// Không t.Parallel: bài con sẽ xếp hàng sau các bài khác của gói, và chờ quá 30 giây thì young, tính từ now ở trên, cũng thành trễ.
		t.Run(tt.name, func(t *testing.T) {
			p, err := NewProber(ProbeConfig{Finder: tt.finder, Log: slog.New(slog.DiscardHandler)}, prometheus.NewRegistry())
			if err != nil {
				t.Fatal(err)
			}
			p.waiting = append([]sent{}, waiting...)
			var rep ProbeReport
			late := p.look(t.Context(), &rep)
			same := func(what string, got []sent, want []ids.EventID) {
				t.Helper()
				if len(got) != len(want) {
					t.Fatalf("%s: %v, muốn %v", what, got, want)
				}
				for i := range want {
					if got[i].id != want[i] {
						t.Errorf("%s thứ %d là %v, muốn %v", what, i, got[i].id, want[i])
					}
				}
			}
			same("trễ", late, tt.late)
			same("còn chờ", p.waiting, tt.still)
			if rep.Late != len(tt.late) {
				t.Errorf("báo cáo ghi %d lần trễ, muốn %d", rep.Late, len(tt.late))
			}
		})
	}
}
