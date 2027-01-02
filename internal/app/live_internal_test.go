package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/live"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
)

// TestQueues_CountLiveWriters_TD37: mỗi hàng đợi nhân với đúng những loại tiến trình ghi vào nó. Nối nhầm loại thì bài của Fill và
// của live vẫn xanh, còn tổng thì vượt ngưỡng.
func TestQueues_CountLiveWriters_TD37(t *testing.T) {
	t.Parallel()
	d := Deps{Config: config.Config{Kafka: config.Kafka{Brokers: []string{"127.0.0.1:1"}}}, Topics: kafkax.NewNames("")}
	if raw, norm := ingestQueue(d).Writers(), normalizerQueue(d).Writers(); raw != 1 || norm != 2 {
		t.Errorf("không có phần đếm: ingest.raw %d bên ghi, events.norm %d; muốn 1 và 2", raw, norm)
	}

	dir, id := t.TempDir(), uuid.New()
	file := `{"version":1,"install":"` + id.String() + `","counts":{"ingest":3,"normalizer":5,"jobs":7}}`
	if err := os.WriteFile(filepath.Join(dir, "live.json"), []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	d.live, err = live.New(live.Config{Install: id, Dir: dir, Name: "a", Targets: []live.Target{live.Ingest}}, nil, slog.New(slog.DiscardHandler), prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	if raw, norm := ingestQueue(d).Writers(), normalizerQueue(d).Writers(); raw != 3 || norm != 12 {
		t.Errorf("ingest.raw %d bên ghi, events.norm %d; muốn 3 và 5+7", raw, norm)
	}
}

// TestDefaultTargets_Counted: ba target được đếm, và target nào được đếm thì mang đúng tên của nó.
func TestDefaultTargets_Counted(t *testing.T) {
	t.Parallel()
	counted := map[string]bool{}
	for _, target := range defaultTargets() {
		if target.Counted == "" {
			continue
		}
		counted[target.Name] = true
		if string(target.Counted) != target.Name {
			t.Errorf("target %s được đếm là %s", target.Name, target.Counted)
		}
	}
	if len(counted) != 3 || !counted["ingest"] || !counted["normalizer"] || !counted["jobs"] {
		t.Errorf("được đếm: %v; muốn ingest, normalizer, jobs", counted)
	}
}

// idle là một target không làm gì tới khi bị tắt.
type idle struct{ stopped chan struct{} }

// Run cài Service.
func (s idle) Run(ctx context.Context, p *health.Probe) error {
	p.SetReady(true)
	<-ctx.Done()
	close(s.stopped)
	return nil
}

// Close cài Service.
func (idle) Close(context.Context) error { return nil }

// TestProcess_LeavesBeforeStopping: lúc tắt, các bản kia được báo sau khi /readyz đã 503 và trước khi target ngừng nhận việc. Báo
// sớm hơn thì bản này bị bớt đếm trong khi cân bằng tải vẫn gửi việc mới tới; báo muộn hơn thì khoảng chờ của việc tắt (LLD 15c)
// bị mất.
func TestProcess_LeavesBeforeStopping(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.DiscardHandler)
	svc := idle{stopped: make(chan struct{})}
	p := &process{log: log, timeout: 5 * time.Second, checker: health.NewChecker(func() {})}
	p.services = []running{{name: "idle", svc: svc, log: log, probe: p.checker.Probe("idle")}}
	ready := func() int {
		w := httptest.NewRecorder()
		p.checker.Handler().ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/readyz", nil))
		return w.Code
	}
	left := 0
	p.leaving = func() {
		left++
		if code := ready(); code != http.StatusServiceUnavailable {
			t.Errorf("lúc báo rời đi /readyz = %d, muốn 503", code)
		}
		select {
		case <-svc.stopped:
			t.Error("target đã ngừng trước khi báo rời đi")
		case <-time.After(20 * time.Millisecond): // đủ để target kịp thấy ctx huỷ, nếu đã huỷ
		}
	}
	// Cổng quản trị chết là cách tắt duy nhất mà ctx của người gọi chưa huỷ, nên thứ tự của chính run mới thấy được.
	adminFailed := make(chan error, 1)
	adminFailed <- errExitedEarly
	if err := p.run(t.Context(), adminFailed); !errors.Is(err, errExitedEarly) {
		t.Fatalf("run = %v, muốn lỗi của cổng quản trị", err)
	}
	if left != 1 {
		t.Errorf("báo rời đi %d lần, muốn 1", left)
	}
}
