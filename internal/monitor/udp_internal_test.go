package monitor

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// TestUDPProblems_INV06: sự cố khi một bản ingest, trong cửa sổ 5 phút, nhận từ 1.000 gói mỗi giây và mất từ 0,1% số gói
// đã tới socket (LLD 10 mục 3.11). Cả hai ngưỡng tính cả gói nhân bỏ: nhân bỏ hết thì số chương trình đọc được là 0.
// Mỗi bản một khoá riêng.
func TestUDPProblems_INV06(t *testing.T) {
	t.Parallel()
	const window = 300_000 // 1.000 gói mỗi giây trong 5 phút
	tests := []struct {
		name  string
		seen  []UDPSeen
		want  string // khoá, thêm "!" khi gấp
		texts []string
	}{
		{name: "không có gói"},
		{
			name: "đúng ngưỡng", seen: []UDPSeen{{Instance: "gw-a", Received: window, QueueDropped: 300}}, want: "udp-loss:gw-a!",
			texts: []string{"gw-a", "0,10%", "1000 gói mỗi giây"},
		},
		{name: "dưới ngưỡng mất", seen: []UDPSeen{{Instance: "gw-a", Received: window, QueueDropped: 299}}},
		{name: "dưới ngưỡng tải", seen: []UDPSeen{{Instance: "gw-a", Received: window - 1, QueueDropped: window / 2}}},
		{
			name: "mất ở nhân", seen: []UDPSeen{{Instance: "gw-a", Received: window - 3000, KernelDropped: 3000}}, want: "udp-loss:gw-a!",
			texts: []string{"1,00%", "3000 gói bị nhân bỏ", "0 gói không vào được hàng đợi"},
		},
		{name: "nhân bỏ gần hết", seen: []UDPSeen{{Instance: "gw-a", Received: 1, KernelDropped: window - 1}}, want: "udp-loss:gw-a!"},
		{name: "hai bản, một bản mất", seen: []UDPSeen{
			{Instance: "gw-a", Received: window}, {Instance: "gw-b", Received: 2 * window, QueueDropped: 1200, KernelDropped: 1200},
		}, want: "udp-loss:gw-b!", texts: []string{"gw-b", "0,40%", "2004 gói mỗi giây"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := udpProblems(tt.seen)
			if keys(got) != tt.want {
				t.Fatalf("sự cố = %q, muốn %q", keys(got), tt.want)
			}
			for _, text := range tt.texts {
				if !strings.Contains(got[0].Text, text) {
					t.Errorf("câu %q, muốn có %q", got[0].Text, text)
				}
			}
		})
	}
}

// Việc nền xét 5 phút trọn đã chắc được ghi: bỏ phút đang chạy và phút vừa hết, vì ingest ghi mỗi phút một lần. Đọc
// hỏng thì lượt hỏng, để sự cố của lượt trước đứng yên.
func TestUDPJob_Window_INV06(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(10*time.Minute + 30*time.Second) // đồng hồ giả bắt đầu ở đầu một giờ
		var since, until time.Time
		fail := false
		job := UDPJob(func(_ context.Context, a, b time.Time) ([]UDPSeen, error) {
			since, until = a, b
			if fail {
				return nil, errors.New("postgres down")
			}
			return []UDPSeen{{Instance: "gw-a", Received: 300_000, QueueDropped: 3000}}, nil
		})
		if job.Name != UDPJobName || job.Period != checkEvery || job.Retry != checkEvery {
			t.Errorf("việc = %q, %v, %v", job.Name, job.Period, job.Retry)
		}
		out, err := job.Run(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if want := time.Now().Truncate(time.Minute).Add(-time.Minute); !until.Equal(want) || !since.Equal(want.Add(-5*time.Minute)) {
			t.Errorf("cửa sổ [%v, %v), muốn kết thúc ở %v và dài 5 phút", since, until, want)
		}
		if keys(out.Problems) != "udp-loss:gw-a!" {
			t.Errorf("sự cố = %q", keys(out.Problems))
		}
		fail = true
		if _, err := job.Run(t.Context(), nil); err == nil {
			t.Error("đọc hỏng mà lượt vẫn tốt")
		}
	})
}
