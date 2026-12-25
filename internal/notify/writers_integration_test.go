//go:build integration

package notify

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// TestLetters_FromRealWriters: hai bên ghi outbox không import gói này, nên không gì ở lúc biên dịch giữ cho tên trường của họ khớp với Issue và Alert. Bài này để monitor và detect thật ghi, rồi đọc lá thư tới nơi.
func TestLetters_FromRealWriters(t *testing.T) {
	t.Parallel()
	p := newPost(t)
	first := time.Date(2026, 12, 26, 2, 0, 0, 0, time.UTC)

	state := detect.NewPostgresState(p.app, testkit.InstallID)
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
		Entity:      []ids.EntityField{{Name: "src_endpoint.ip", Value: "203.0.113.9"}, {Name: "user.name", Value: "root\r\nBcc: ke-xau@vi-du.test"}},
		WindowStart: first, WindowEnd: first.Add(5 * time.Minute), EventCount: 12, FirstEventTime: first, LastEventTime: first.Add(time.Minute), SourceIDs: []string{"bastion", "web-01"},
	}}}, time.Minute); err != nil || !ok {
		t.Fatalf("Commit = %v, %v", ok, err)
	}

	if err := lease.Record(t.Context(), p.app, "archive", time.Hour, lease.Outcome{Problems: []lease.Problem{{Key: "archive-full", Urgent: true, Text: "bản lưu đã chạm trần"}}}, nil); err != nil {
		t.Fatal(err)
	}
	watch, err := monitor.New(monitor.Config{DB: p.app, Jobs: []string{"archive"}, Log: slog.New(slog.DiscardHandler)}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	runner, err := lease.NewRunner(lease.RunnerConfig{DB: p.app, Owner: "test", Jobs: []lease.Job{watch.Job()}, Log: slog.New(slog.DiscardHandler)}, prometheus.NewRegistry())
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

	p.start(t)
	until(t, "hai lá thư", func() bool { return len(p.got()) == 2 })
	letters := map[string]string{}
	for _, l := range p.got() {
		header, subject, body := open(t, l)
		if header.Get("Bcc") != "" {
			t.Errorf("tên đăng nhập trong log thêm được một tiêu đề: %v", header)
		}
		letters[subject] = body
	}
	for subject, parts := range map[string][]string{
		"[siem-go] Cảnh báo CAO: Dò mật khẩu SSH (203.0.113.9, root Bcc: ke-xau@vi-du.test)": {
			"src_endpoint.ip: 203.0.113.9\n", "user.name: root Bcc: ke-xau@vi-du.test\n", "Số sự kiện: 12, từ 2026-12-26T02:00:00Z tới 2026-12-26T02:01:00Z", "Nguồn: bastion, web-01", "Luật: do-mat-khau", "Mã cảnh báo: ",
		},
		"[siem-go] GẤP: bản lưu đã chạm trần": {"Sự cố archive-full, mới mở.\n", "Từ " + time.Now().UTC().Format("2006-01-")},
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
