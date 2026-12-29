//go:build integration

package search_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	gocmp "github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
)

// Lần thử luật (ticket 37) đi qua hàng chờ của câu tìm: cùng quyền, phạm vi nguồn, huỷ và kiểm toán. Bộ tính là bộ
// thật của detect, nối vào như app nối.

// realBacktest nối bộ thử của detect vào Service, đọc kho bằng đúng tài khoản của câu tìm và ngoại lệ bằng pool siem_api.
func realBacktest(t *testing.T) func(*search.Config) {
	t.Helper()
	return func(cfg *search.Config) {
		events, ok := cfg.Store.Scanner.(detect.EventStore)
		if !ok {
			t.Fatalf("kho của bài không phải detect.EventStore: %T", cfg.Store.Scanner)
		}
		cfg.Backtest = detect.NewBacktester(events, cfg.DB).Run
	}
}

// triedRule là phần việc thử một luật khớp từng sự kiện mà câu q chọn, với thực thể là user.name.
func triedRule(t *testing.T, q string) json.RawMessage {
	t.Helper()
	job, err := json.Marshal(detect.BacktestJob{RuleID: "moi-lan", Source: "id: moi-lan\nversion: 1\nname: Mỗi lần\n" +
		"severity: low\nmode: record\nevery: 1m\nwindow: 5m\nentity: [user.name]\nquery: '" + q + "'\n"})
	if err != nil {
		t.Fatal(err)
	}
	return job
}

// TestSearch_Backtest: lần thử chạy nền như một câu tìm và đọc đúng những nguồn người đặt được xem, trừ tín hiệu. Nhật ký
// kiểm toán thì như lượt chạy theo lịch: chỉ luật nêu đích danh source_id=audit mới đọc, kể cả khi người đặt có audit.read,
// và nêu đích danh cũng không mở được nó cho người thiếu quyền (T-68). Câu nhắc đi cùng kết quả; nó có dòng kiểm toán, không hiện trong danh sách câu gần đây, và không ghi cảnh báo nào.
func TestSearch_Backtest(t *testing.T) {
	t.Parallel()
	w := newWorld(t, realBacktest(t))
	// Sự kiện 0..29: u1 có ba cái, ở db-01, audit và web-01. Thêm một tín hiệu cũng mang u1, làm từ web-01.
	w.seed(t, 30)
	testkit.ClickHouseExec(t, "INSERT INTO "+w.db+".events (event_id, source_id, time, received_at, expires_at, user_name, "+
		"origin_source_ids) VALUES (toFixedString('findings-row-001', 16), 'findings', now64(3), now64(3), now() + INTERVAL 1 DAY, "+
		"'u1', ['web-01'])")
	w.start(t)

	const anySource, auditOnly = "user.name=u1", "user.name=u1 source_id=audit"
	analyst, admin := w.user(t, "truc-2", auth.RoleAnalyst, nil), w.user(t, "sep-1", auth.RoleAdmin, nil)
	tests := map[string]struct {
		by              auth.Principal
		query           string
		signals, alerts int
	}{
		"chỉ xem web-01":                      {w.user(t, "truc-1", auth.RoleAnalyst, []string{"web-01"}), anySource, 1, 1},
		"mọi nguồn, không xem kiểm toán":      {analyst, anySource, 2, 1},
		"quản trị viên":                       {admin, anySource, 2, 1},
		"quản trị viên, luật nêu audit":       {admin, auditOnly, 1, 1},
		"không xem kiểm toán, luật nêu audit": {analyst, auditOnly, 0, 0},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			asked, err := w.svc.CreateBacktest(t.Context(), tc.by, search.Backtest{
				Query: tc.query, Rule: "moi-lan", Days: 2, Job: triedRule(t, tc.query), Warnings: []string{"câu nhắc của bài"},
			}, from)
			if err != nil {
				t.Fatalf("CreateBacktest: %v", err)
			}
			got := w.wait(t, tc.by, asked.ID)
			if got.State != search.Done || got.Kind != search.KindBacktest || got.Query != tc.query || len(got.Partial) != 0 {
				t.Fatalf("câu %s %s %q %q, cờ %v", got.State, got.Kind, got.ErrorCode, got.ErrorText, got.Partial)
			}
			if diff := gocmp.Diff([]string{"câu nhắc của bài"}, got.Warnings); diff != "" {
				t.Errorf("câu nhắc (-muốn +nhận):\n%s", diff)
			}
			if d := got.Latest.Sub(got.Earliest); d <= 24*time.Hour || d > 48*time.Hour {
				t.Errorf("khoảng thử %s, muốn từ 0 giờ hôm qua", d)
			}
			page, err := w.svc.Page(t.Context(), tc.by, asked.ID, 0)
			if err != nil {
				t.Fatalf("Page: %v", err)
			}
			if diff := gocmp.Diff([]string{"day", "signals", "entities", "suppressed", "alerts"}, page.Columns); diff != "" {
				t.Errorf("cột (-muốn +nhận):\n%s", diff)
			}
			var signals, alerts int
			for _, row := range page.Rows {
				s, _ := strconv.Atoi(row[1])
				a, _ := strconv.Atoi(row[4])
				signals, alerts = signals+s, alerts+a
			}
			if len(page.Rows) != 2 || signals != tc.signals || alerts != tc.alerts {
				t.Errorf("%d ngày, %d tín hiệu, %d cảnh báo; muốn 2, %d, %d: %v",
					len(page.Rows), signals, alerts, tc.signals, tc.alerts, page.Rows)
			}
			recent, err := w.svc.Recent(t.Context(), tc.by, 10)
			if err != nil || len(recent) != 0 {
				t.Errorf("Recent = %v, %v; lần thử không phải câu tìm gần đây", recent, err)
			}
		})
	}
	// Các bài con chạy tuần tự, nên đây là trạng thái sau mọi lần thử.
	if n := w.count(t, "SELECT (SELECT count(*) FROM siem.alerts) + (SELECT count(*) FROM siem.outbox) + (SELECT count(*) FROM siem.rule_signals)"); n != 0 {
		t.Errorf("lần thử đã ghi %d dòng", n)
	}
	if n := w.count(t, `SELECT count(*) FROM siem.audit_log WHERE action = 'events.search'
AND detail::jsonb->>'kind' = 'backtest' AND detail::jsonb->>'rule' = 'moi-lan' AND detail::jsonb->>'days' = '2'`); n != len(tests) {
		t.Errorf("%d dòng kiểm toán của lần thử, muốn %d", n, len(tests))
	}
}

// TestSearch_BacktestCanceled: huỷ được như mọi câu tìm, và phần tính thấy lời huỷ qua context.
func TestSearch_BacktestCanceled(t *testing.T) {
	t.Parallel()
	started := make(chan struct{}, 1)
	stopped := make(chan error, 1)
	w := newWorld(t, func(cfg *search.Config) {
		cfg.Limits.Renew = 100 * time.Millisecond
		cfg.Backtest = func(ctx context.Context, _ []byte, _ query.TimeRange, _ query.Sources, _ *time.Location) (query.Table, error) {
			started <- struct{}{}
			<-ctx.Done()
			stopped <- ctx.Err()
			return query.Table{}, ctx.Err()
		}
	})
	w.start(t)
	by := w.user(t, "truc-1", auth.RoleAnalyst, nil)
	asked, err := w.svc.CreateBacktest(t.Context(), by, search.Backtest{Query: "*", Days: 30, Job: json.RawMessage(`{}`)}, from)
	if err != nil {
		t.Fatalf("CreateBacktest: %v", err)
	}
	select {
	case <-started:
	case <-time.After(waitLimit):
		t.Fatal("lần thử không được chạy")
	}
	if err := w.svc.Cancel(t.Context(), by, asked.ID, from); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	if got := w.wait(t, by, asked.ID); got.State != search.Canceled {
		t.Errorf("câu %s %q, muốn canceled", got.State, got.ErrorCode)
	}
	select {
	case err := <-stopped:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("phần tính dừng vì %v, muốn vì lời huỷ", err)
		}
	case <-time.After(waitLimit):
		t.Error("phần tính không thấy lời huỷ")
	}
}

// TestSearch_BacktestRefused: số ngày ngoài 1..30 bị từ chối trước khi ghi gì; lần thử hỏng thì câu failed kèm lý do; bản
// api không nối bộ thử thì không nhận.
func TestSearch_BacktestRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t, func(cfg *search.Config) {
		cfg.Backtest = func(context.Context, []byte, query.TimeRange, query.Sources, *time.Location) (query.Table, error) {
			return query.Table{}, &query.LimitError{Limit: query.LimitTime}
		}
	})
	w.start(t)
	by := w.user(t, "truc-1", auth.RoleAnalyst, nil)
	for _, days := range []int{0, -1, search.MaxBacktestDays + 1} {
		if _, err := w.svc.CreateBacktest(t.Context(), by, search.Backtest{Query: "*", Days: days}, from); !errors.Is(err, search.ErrBadDays) {
			t.Errorf("days=%d: %v, muốn ErrBadDays", days, err)
		}
	}
	if n := w.count(t, "SELECT count(*) FROM siem.searches"); n != 0 {
		t.Errorf("%d câu sau các yêu cầu sai", n)
	}
	asked, err := w.svc.CreateBacktest(t.Context(), by, search.Backtest{Query: strings.Repeat("a", 10), Days: 1, Job: json.RawMessage(`{}`)}, from)
	if err != nil {
		t.Fatalf("CreateBacktest: %v", err)
	}
	if got := w.wait(t, by, asked.ID); got.State != search.Failed || got.ErrorCode != search.CodeLimitTime {
		t.Errorf("câu %s %q, muốn failed limit-time", got.State, got.ErrorCode)
	}

	without := newWorld(t)
	me := without.user(t, "truc-1", auth.RoleAnalyst, nil)
	if _, err := without.svc.CreateBacktest(t.Context(), me, search.Backtest{Query: "*", Days: 1}, from); err == nil ||
		slices.ContainsFunc([]error{search.ErrBadDays, search.ErrQueueFull}, func(e error) bool { return errors.Is(err, e) }) {
		t.Errorf("bản không có bộ thử trả %v", err)
	}
}
