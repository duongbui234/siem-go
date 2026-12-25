//go:build integration

package monitor_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/monitor"
)

// Seam: việc `probe` trong vòng việc nền thật, trên PostgreSQL thật, đăng nhập bằng siem_app. Cửa nhận và kho là fakePath; bài đi hết đường thật nằm ở internal/e2e.

// fakePath vừa là cửa nhận vừa là kho: sự kiện nào nhận được thì vào kho sau đúng takes.
type fakePath struct {
	install uuid.UUID
	refuse  bool          // cửa nhận từ chối
	takes   time.Duration // từ lúc gửi tới lúc vào kho, theo giờ mà kho ghi

	mu     sync.Mutex
	stored map[ids.EventID]time.Time
	lines  []string
}

// Send cài monitor.Door: tính mã sự kiện đúng như cửa nhận thật.
func (f *fakePath) Send(_ context.Context, batch, line string) error {
	if f.refuse {
		return errors.New("the ingest door answered 503")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stored == nil {
		f.stored = map[ids.EventID]time.Time{}
	}
	f.stored[ids.HTTPEventID(f.install, "smoke", batch, 0, []byte(line))] = time.Now().Add(f.takes)
	f.lines = append(f.lines, line)
	return nil
}

// Arrived cài monitor.Finder.
func (f *fakePath) Arrived(_ context.Context, events []ids.EventID) (map[ids.EventID]time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[ids.EventID]time.Time{}
	for _, id := range events {
		if at, ok := f.stored[id]; ok {
			out[id] = at
		}
	}
	return out, nil
}

// probe chạy một lượt của một Prober mới, như sau một lần khởi động lại, rồi trả khoá các sự cố nó thấy cùng số đo của nó.
func (b *bench) probe(t *testing.T, f *fakePath) (keys []string, reg *prometheus.Registry) {
	t.Helper()
	f.install, keys = uuid.New(), []string{}
	reg = prometheus.NewRegistry()
	p, err := monitor.NewProber(monitor.ProbeConfig{Install: f.install, Source: "smoke", Door: f, Finder: f, DB: b.app, Log: slog.New(slog.NewTextHandler(&b.log, nil))}, reg)
	if err != nil {
		t.Fatal(err)
	}
	p.Every(30 * time.Millisecond)
	if err := b.once(t, p.Job()); err != nil {
		t.Fatalf("lượt probe: %v", err)
	}
	s, err := lease.ReadStatus(t.Context(), b.admin, monitor.ProbeJobName)
	if err != nil {
		t.Fatal(err)
	}
	for _, problem := range s.Problems {
		if !problem.Urgent {
			t.Errorf("sự cố %q không gấp", problem.Text)
		}
		keys = append(keys, problem.Key)
	}
	return keys, reg
}

// results đọc siem_probe_total theo nhãn result.
func results(t *testing.T, reg *prometheus.Registry) map[string]float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, f := range families {
		if f.GetName() != "siem_probe_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			out[m.GetLabel()[0].GetValue()] = m.GetCounter().GetValue()
		}
	}
	return out
}

// availability đọc số đo như `siemctl smoke status`.
func (b *bench) availability(t *testing.T) monitor.Availability {
	t.Helper()
	a, err := monitor.ReadAvailability(t.Context(), b.admin)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// history gieo sáu giờ sự kiện thử tốt, mỗi thùng 5 phút 30 cái: đủ cho cả hai cặp cửa sổ.
const history = `INSERT INTO siem.probe_buckets (bucket, sent)
SELECT date_bin('5 minutes', now() - i * interval '5 minutes', 'epoch'), 30 FROM generate_series(0, 71) i`

// TestProbe_RefusedSurvivesRestart: một phút cửa nhận từ chối thì mở sự cố gấp. Khởi động lại, cửa nhận đã tốt, mà sự cố vẫn mở: lịch sử nằm trong PostgreSQL chứ không trong tiến trình.
func TestProbe_RefusedSurvivesRestart(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.exec(t, history)

	good := &fakePath{}
	keys, reg := b.probe(t, good)
	want(t, "mọi thứ tốt", keys)
	if diff := cmp.Diff(map[string]float64{"ok": 6, "refused": 0, "late": 0}, results(t, reg)); diff != "" {
		t.Errorf("siem_probe_total sau một lượt tốt (-muốn +được):\n%s", diff)
	}
	if len(good.lines) != 6 || !strings.HasPrefix(good.lines[0], "<14>1 ") || good.lines[0] == good.lines[1] {
		t.Errorf("các dòng đã gửi: %q, muốn sáu dòng syslog khác nhau", good.lines)
	}

	// Lượt nào có lần hỏng thì dừng để xét ngay, nên mỗi lượt ở đây đúng một lần.
	for i := range 6 {
		keys, _ = b.probe(t, &fakePath{refuse: true})
		if i < 5 {
			want(t, "chưa tới sáu lần bị từ chối", keys)
		}
	}
	want(t, "sáu lần bị từ chối, tức một phút", keys, "ingest-failing")
	keys, _ = b.probe(t, &fakePath{})
	want(t, "khởi động lại, cửa nhận vừa tốt lại", keys, "ingest-failing")

	if a := b.availability(t); a.Sent != 72*30+3*6 || a.Refused != 6 || a.Late != 0 {
		t.Errorf("Availability = %+v, muốn 2178 đã gửi, 6 bị từ chối", a)
	}
}

// TestProbe_LateIsNotRefused: nhận được mà 61 giây sau mới vào kho thì là trễ, không phải bị từ chối; đúng 59 giây thì tốt.
func TestProbe_LateIsNotRefused(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.exec(t, history)
	// Ba thùng gần nhất trễ 20 trên 30, đủ qua ngưỡng 14,4% của đích 99% dù lượt này tốt.
	b.exec(t, "UPDATE siem.probe_buckets SET late = 20 WHERE bucket > now() - interval '15 minutes'")
	keys, _ := b.probe(t, &fakePath{takes: 59 * time.Second})
	want(t, "kho chậm mà kịp", keys, "search-late")
	before := b.availability(t)

	keys, reg := b.probe(t, &fakePath{takes: 61 * time.Second})
	want(t, "kho trễ", keys, "search-late")
	if a := b.availability(t); a.Late != before.Late+1 || a.Refused != 0 {
		t.Errorf("trước %+v, sau %+v: muốn thêm một lần trễ, không lần nào bị từ chối", before, a)
	}
	if diff := cmp.Diff(map[string]float64{"ok": 0, "refused": 0, "late": 1}, results(t, reg)); diff != "" {
		t.Errorf("siem_probe_total (-muốn +được):\n%s", diff)
	}
}

// TestProbe_KeepsTwentyEightDays: thùng cũ hơn 28 ngày bị xoá, thùng 27 ngày còn, và số đo tính từ thùng cũ nhất còn giữ.
func TestProbe_KeepsTwentyEightDays(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	if got := b.availability(t).String(); !strings.Contains(got, "siemctl smoke setup") {
		t.Errorf("chưa gửi gì: %q, muốn nói cách bật", got)
	}
	b.exec(t, `INSERT INTO siem.probe_buckets (bucket, sent, refused, late) VALUES
(now() - interval '29 days', 1000, 1000, 0), (now() - interval '27 days', 9994, 1, 2)`)
	b.probe(t, &fakePath{})
	a := b.availability(t)
	if a.Sent != 10000 || a.Refused != 1 || a.Late != 2 || time.Since(a.Since).Round(time.Hour) != 27*24*time.Hour {
		t.Errorf("Availability = %+v, muốn 10000 từ 27 ngày trước", a)
	}
	// 9999/10000 và 9997/9999: cắt xuống, không làm tròn lên thành 100%.
	for _, part := range []string{"99,99%", "99,97%", "1 lần bị từ chối", "2 lần trễ", "Không gồm lúc máy tắt"} {
		if !strings.Contains(a.String(), part) {
			t.Errorf("status thiếu %q:\n%s", part, a)
		}
	}
}
