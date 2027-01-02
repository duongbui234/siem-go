//go:build integration

package monitor_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/source"
)

// TestQuotaCheck_OneIssuePerBurst: một nguồn chạm hạn mức suốt mười hai phút là một sự cố, không phải mỗi phút một cái; mười
// phút không chạm thì sự cố tự đóng; lần chạm sau đó là một sự cố mới. Gói UDP mất làm nó thành gấp và đổi câu báo. Thời gian
// được giả bằng cách lùi phút của các dòng đã ghi, còn việc nền, câu SQL và bảng sự cố đều là thật.
func TestQuotaCheck_OneIssuePerBurst(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.jobs = append(b.jobs, monitor.QuotaJobName)
	store := source.NewStore(b.app, nil)
	b.exec(t, "INSERT INTO siem.sources (source_id, parser) VALUES ('web-01', 'sshd'), ('yen', 'sshd')")
	job := monitor.QuotaJob(func(ctx context.Context, within time.Duration) ([]monitor.QuotaSeen, error) {
		seen, err := store.RecentQuotaHits(ctx, within)
		out := make([]monitor.QuotaSeen, len(seen))
		for i, s := range seen {
			out[i] = monitor.QuotaSeen(s)
		}
		return out, err
	})
	// later cho thời gian trôi minutes phút, rồi chạy quota-check và issues; trả các sự cố đang mở.
	later := func(minutes int) []string {
		t.Helper()
		b.exec(t, "UPDATE siem.quota_hits SET minute = minute - make_interval(mins => $1)", minutes)
		b.exec(t, "UPDATE siem.job_state SET next_run_at = now(), started_at = NULL, crashes = 0 WHERE job = $1", monitor.QuotaJobName)
		if err := b.once(t, job); err != nil {
			t.Fatalf("lượt quota-check: %v", err)
		}
		return b.open(t)
	}
	hit := func(door string, dropped int64) {
		t.Helper()
		if err := store.AddQuotaHits(t.Context(), "gw-a", []source.QuotaHit{{Source: "web-01", Door: door, Hits: 5, Dropped: dropped}}); err != nil {
			t.Fatal(err)
		}
	}

	want(t, "chưa ai chạm", later(0))
	for range 4 {
		hit("http", 0)
		want(t, "đang trong đợt", later(3), "quota:web-01/quota-check")
	}
	during, err := monitor.Open(t.Context(), b.admin)
	if err != nil || len(during) != 1 || !strings.HasPrefix(during[0].Summary, "nguồn web-01 gửi quá hạn mức 2 MB mỗi giây; ") {
		t.Fatalf("sự cố của đợt = %+v %v", during, err)
	}
	want(t, "còn một lần chạm trong mười phút", later(6), "quota:web-01/quota-check")
	want(t, "hết đợt thì tự đóng", later(2))

	hit("udp", 240)
	want(t, "đợt mới, mất gói UDP", later(1), "quota:web-01/quota-check!")
	all, err := monitor.Recent(t.Context(), b.admin, time.Hour)
	if err != nil || len(all) != 2 || all[1].ID != during[0].ID || !strings.Contains(all[0].Summary, "240 gói syslog UDP") {
		t.Errorf("trong một giờ: %+v %v, muốn hai sự cố: một đang mở, một đã đóng là sự cố của đợt đầu", all, err)
	}
}
