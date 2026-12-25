//go:build integration

package monitor_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/monitor"
)

// run chạy một lượt của job rồi trả khoá các sự cố của lượt tốt gần nhất, thêm "!" khi gấp, cùng lỗi của lượt vừa chạy.
func (b *bench) run(t *testing.T, job lease.Job) (keys []string, err error) {
	t.Helper()
	b.exec(t, "UPDATE siem.job_state SET next_run_at = now(), started_at = NULL, crashes = 0 WHERE job = $1", job.Name)
	err = b.once(t, job)
	s, statusErr := lease.ReadStatus(t.Context(), b.admin, job.Name)
	if statusErr != nil {
		t.Fatal(statusErr)
	}
	keys = []string{}
	for _, p := range s.Problems {
		if p.Urgent {
			p.Key += "!"
		}
		keys = append(keys, p.Key)
	}
	return keys, err
}

// TestStoreLate: log chờ quá năm phút là sự cố gấp, tính theo lúc siem-go chạy; chặng nào chờ lâu nhất thì câu báo nêu chặng đó. Kafka không trả lời thì sự cố đang mở đứng yên.
func TestStoreLate(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	waiting := map[string]time.Duration{} // chặng → bản ghi cũ nhất chờ bao lâu; vắng là đã đọc hết
	var broken error
	stage := func(name string) monitor.Stage {
		return monitor.Stage{Name: name, Oldest: func(context.Context) (time.Time, bool, error) {
			age, ok := waiting[name]
			return time.Now().Add(-age), ok, broken
		}}
	}
	pipeline, err := monitor.NewPipeline([]monitor.Stage{stage("ingest.raw"), stage("events.norm")}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	job := pipeline.StoreJob(b.app)
	step := func(what string, list ...string) {
		t.Helper()
		keys, err := b.run(t, job)
		if (err != nil) != (broken != nil) {
			t.Fatalf("%s: %v", what, err)
		}
		want(t, what, keys, list...)
	}

	step("đọc hết")
	waiting["events.norm"] = 8 * time.Hour
	b.exec(t, "INSERT INTO siem.run_spans VALUES (now() - interval '9 hours', now() - interval '8 hours'), (now() - interval '1 minute', now())")
	step("vừa bật máy: tám giờ chờ mà mới chạy một phút")
	b.exec(t, "UPDATE siem.run_spans SET started_at = now() - interval '6 minutes' WHERE last_tick_at > now() - interval '1 hour'")
	step("bật sáu phút mà vẫn chưa vào kho", "store-late!")
	broken = errors.New("kafka chết")
	step("không hỏi được thì giữ nguyên", "store-late!")
	broken = nil
	waiting["events.norm"], waiting["ingest.raw"] = 4*time.Minute, 5*time.Minute+30*time.Second
	step("chặng đầu chờ lâu hơn", "store-late!")
	s, err := lease.ReadStatus(t.Context(), b.admin, monitor.StoreJobName)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.Problems[0].Text, "ingest.raw") {
		t.Errorf("câu báo %q, muốn nêu ingest.raw", s.Problems[0].Text)
	}
	delete(waiting, "ingest.raw")
	step("còn bốn phút")
}

// TestDiskJob_KeepsSamples: mẫu của lượt trước nằm trong job_state nên tiến trình mới dùng tiếp được, kể cả sau một lượt hỏng.
func TestDiskJob_KeepsSamples(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	size, free := int64(9e9), int64(30e9)
	var broken error
	cfg := monitor.DiskConfig{
		DB:        b.app,
		Store:     func(context.Context) (int64, int64, error) { return size, free, broken },
		Days:      func(context.Context) (int, error) { return 90, nil },
		KafkaFree: func() int64 { return -1 },
	}
	report := func() string {
		t.Helper()
		r, err := monitor.ReadDisk(t.Context(), b.admin)
		if err != nil {
			t.Fatal(err)
		}
		return r.String()
	}
	if got := report(); got != "Đĩa của kho: chưa đo" {
		t.Errorf("việc chưa chạy lần nào: %q", got)
	}
	if _, err := b.run(t, monitor.DiskJob(cfg)); err != nil {
		t.Fatal(err)
	}
	if got := report(); !strings.Contains(got, "chưa đo, cần số liệu") {
		t.Errorf("sau một lượt: %q", got)
	}
	// Cho hai ngày trôi qua: đẩy mẫu đã có lùi lại.
	b.exec(t, `UPDATE siem.job_state SET detail = jsonb_set(detail, '{report,samples,0,0}', to_jsonb(extract(epoch FROM now() - interval '2 days')::bigint)) WHERE job = $1`, monitor.DiskJobName)
	broken = errors.New("clickhouse chết")
	if _, err := b.run(t, monitor.DiskJob(cfg)); err == nil {
		t.Error("kho không trả lời mà lượt vẫn tốt")
	}
	broken, size = nil, 9.9e9
	keys, err := b.run(t, monitor.DiskJob(cfg))
	if err != nil {
		t.Fatal(err)
	}
	want(t, "còn 66 ngày", keys)
	if got := report(); !strings.Contains(got, "mỗi ngày thêm 450 MB") || !strings.Contains(got, "đầy sau 66 ngày") {
		t.Errorf("hai mẫu cách nhau hai ngày: %q", got)
	}
	free = 14e9
	if keys, err = b.run(t, monitor.DiskJob(cfg)); err != nil {
		t.Fatal(err)
	}
	want(t, "còn 14 GB", keys, "disk-low!")
}
