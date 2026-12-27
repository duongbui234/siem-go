//go:build integration

package notify_test

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/notify"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// TestLetters_FromRealWriters: monitor và detect thật ghi, Service thật gửi, rồi bài đọc lá thư tới nơi. Tên đăng nhập do kẻ tấn công đặt có cả xuống dòng lẫn một byte NUL: jsonb từ chối NUL, và nếu nó tới đó thì chính cảnh báo về họ không ghi được.
//
// Nằm ở notify_test vì app, nơi nối ba gói lại, import notify; NewPost và các hàm đi cùng nó ở export_integration_test.go.
func TestLetters_FromRealWriters(t *testing.T) {
	t.Parallel()
	p := notify.NewPost(t)
	first := time.Date(2026, 12, 26, 2, 0, 0, 0, time.UTC)

	state := detect.NewPostgresState(p.App(), testkit.InstallID, app.TellAlerts)
	ref := detect.RuleRef{ID: "do-mat-khau", Version: 1}
	if _, err := state.Register(t.Context(), ref); err != nil {
		t.Fatal(err)
	}
	held, err := state.Acquire(t.Context(), "a", []detect.RuleRef{ref}, 1)
	if err != nil || len(held) != 1 {
		t.Fatalf("Acquire = %v, %v", held, err)
	}
	if _, ok, err := state.Commit(t.Context(), held[0], detect.Result{CoveredUntil: time.Now(), Firings: []alert.Firing{{
		RuleID: ref.ID, RuleVersion: 1, RuleName: "Dò mật khẩu SSH", Severity: alert.SeverityHigh, RuleQuery: "q",
		Entity:      []ids.EntityField{{Name: "src_endpoint.ip", Value: "203.0.113.9"}, {Name: "user.name", Value: "root\r\nBcc: ke-xau@vi-du.test\x00"}},
		WindowStart: first, WindowEnd: first.Add(5 * time.Minute), EventCount: 12, FirstEventTime: first, LastEventTime: first.Add(time.Minute), SourceIDs: []string{"bastion", "web-01"},
	}}}, time.Minute); err != nil || !ok {
		t.Fatalf("Commit = %v, %v", ok, err)
	}

	if err := lease.Record(t.Context(), p.App(), "archive", time.Hour, lease.Outcome{Problems: []lease.Problem{{Key: "archive-full", Urgent: true, Text: "bản lưu đã chạm trần"}}}, nil); err != nil {
		t.Fatal(err)
	}
	watch, err := monitor.New(monitor.Config{DB: p.App(), Jobs: []string{"archive"}, Tell: app.TellIssues, Log: slog.New(slog.DiscardHandler)}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	runner, err := lease.NewRunner(lease.RunnerConfig{DB: p.App(), Owner: "test", Jobs: []lease.Job{watch.Job()}, Log: slog.New(slog.DiscardHandler)}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run = %v", err)
		}
	})

	p.Start(t)
	letters := map[string]string{}
	for _, l := range p.Letters(t, 2) {
		if l.Header.Get("Bcc") != "" {
			t.Errorf("tên đăng nhập trong log thêm được một tiêu đề: %v", l.Header)
		}
		letters[l.Subject] = l.Body
	}
	for subject, parts := range map[string][]string{
		"[siem-go] Cảnh báo CAO: Dò mật khẩu SSH (203.0.113.9, root Bcc: ke-xau@vi-du.test\uFFFD)": {
			"src_endpoint.ip: 203.0.113.9\n", "user.name: root Bcc: ke-xau@vi-du.test\uFFFD\n", "Số sự kiện: 12, từ 26/12 02:00 +00:00 tới 26/12 02:01 +00:00", "Nguồn: bastion, web-01", "Luật: do-mat-khau", "Mã cảnh báo: ",
		},
		"[siem-go] GẤP: bản lưu đã chạm trần": {"Sự cố archive-full, mới mở.\n", "Từ ", time.Now().UTC().Format("/01 "), " +00:00.\n"},
	} {
		body, ok := letters[subject]
		if !ok {
			t.Errorf("không có thư %q; có %v", subject, letters)
		}
		for _, part := range parts {
			if !strings.Contains(body, part) {
				t.Errorf("thư %q thiếu %q:\n%s", subject, part, body)
			}
		}
	}
}
