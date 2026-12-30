package loggen

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// drain đọc cạn kênh thành slice.
func drain(ch <-chan Record) (out []Record) {
	for r := range ch {
		out = append(out, r)
	}
	return out
}

// runOnce chạy Once với kênh đủ lớn và trả mọi bản ghi.
func runOnce(sc Scenario, start time.Time, seed uint64) []Record {
	ch := make(chan Record, 1024)
	Once(context.Background(), sc, start, seed, ch)
	return drain(ch)
}

// Cùng kịch bản, giờ và seed thì ra cùng chuỗi, theo thứ tự thời gian, bắt đầu sau start.
func TestOnce_Deterministic(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	for _, sc := range DefaultScenarios() {
		t.Run(sc.Name, func(t *testing.T) {
			t.Parallel()
			recs := runOnce(sc, start, 7)
			if len(recs) == 0 {
				t.Fatal("không có bản ghi nào")
			}
			if diff := cmp.Diff(recs, runOnce(sc, start, 7)); diff != "" {
				t.Errorf("hai lượt cùng seed khác nhau:\n%s", diff)
			}
			last := start
			for _, r := range recs {
				if r.Time.Before(last) || r.Scenario != sc.Name {
					t.Fatalf("bản ghi %+v: sai thứ tự hay sai kịch bản", r)
				}
				last = r.Time
			}
		})
	}
}

// Kịch bản đi từ ngoài vào phải khai IP kẻ tấn công, và IP đó đúng là IP trong dòng log; đây là
// đáp án cho luật (NFR-13).
func TestScenarios_SrcIP_NFR13(t *testing.T) {
	t.Parallel()
	want := map[string]bool{
		"ssh-bruteforce": true, "port-scan": true, "web-attack": true, "bad-ip": true,
		"encoded-powershell": false, "admin-then-clear-logs": false, "lsass-dump": false, "dns-exfil": false, "sudo-escalation": false,
	}
	if len(want) != len(DefaultScenarios()) {
		t.Fatalf("bảng muốn có %d kịch bản, DefaultScenarios có %d", len(want), len(DefaultScenarios()))
	}
	for _, sc := range DefaultScenarios() {
		t.Run(sc.Name, func(t *testing.T) {
			t.Parallel()
			recs := runOnce(sc, time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC), 7)
			for _, r := range recs {
				switch {
				case !want[sc.Name] && r.SrcIP != "":
					t.Fatalf("SrcIP = %q, muốn rỗng", r.SrcIP)
				case want[sc.Name] && (r.SrcIP == "" || r.SrcIP != recs[0].SrcIP || !strings.Contains(r.Message, r.SrcIP)):
					t.Fatalf("SrcIP = %q không khớp dòng %q", r.SrcIP, r.Message)
				}
			}
		})
	}
}

// Bên nhận bỏ đi giữa chừng: huỷ ctx thì Once trả về và đóng kênh.
func TestOnce_Cancel(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan Record)
	done := make(chan struct{})
	go func() {
		defer close(done)
		Once(ctx, DefaultScenarios()[0], time.Now(), 7, ch)
	}()
	<-ch
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Once không thoát sau khi huỷ")
	}
	drain(ch) // kênh phải đã đóng, nếu không dòng này treo
}
