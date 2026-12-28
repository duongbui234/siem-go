package detect_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	gocmp "github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/query"
)

// Seam: Backtester.Run trên kho sự kiện trong bộ nhớ. Chạy trên ClickHouse và PostgreSQL thật, so với jobs, ở
// backtest_integration_test.go.

// hanoi là múi giờ của người bấm trong các bài này, lệch UTC để việc chia ngày lộ ra khi làm sai.
var hanoi = time.FixedZone("ICT", 7*3600)

// local là một giờ của ngày day tháng 12/2026 theo hanoi.
func local(day, hour, minute int) time.Time {
	return time.Date(2026, 12, day, hour, minute, 0, 0, hanoi)
}

// past là khoảng thử của các bài này: ba ngày, từ 0 giờ 23/12 tới lúc bấm là 12 giờ 25/12, giờ hanoi.
func past() query.TimeRange { return query.TimeRange{From: local(23, 0, 0), To: local(25, 12, 0)} }

// failedAt là n lần đăng nhập hỏng từ src, cách nhau một giây từ lúc from.
func failedAt(src string, from time.Time, n int) []fakeEvent {
	out := make([]fakeEvent, n)
	for i := range out {
		t := from.Add(time.Duration(i) * time.Second)
		out[i] = fakeEvent{at: t, ingest: t, src: src}
	}
	return out
}

// tried là tệp của một luật thử: có stats khi where khác rỗng, khớp từng sự kiện khi rỗng. Cửa sổ sát nhau (step bằng
// window), để mỗi đợt của các bài nằm đúng một cửa sổ.
func tried(where string) string {
	text, step := "class_uid=3002 status_id=2", ""
	if where != "" {
		text, step = text+" | stats count() as lan by src_endpoint.ip | where "+where, "step: 5m\n"
	}
	return fmt.Sprintf("id: do-mat-khau\nversion: 1\nname: Dò mật khẩu\nseverity: high\nmode: record\nevery: 1m\n"+
		"window: 5m\n%scooldown: 1h\nentity: [src_endpoint.ip]\nquery: %q\n", step, text)
}

// backtester dựng bộ thử đọc events, với exceptions là các ngoại lệ đang bật.
func backtester(events *fakeEvents, exceptions ...detect.Exception) detect.Backtester {
	events.clock = func() time.Time { return past().To }
	b := detect.NewBacktester(events, nil)
	b.Exceptions = func(context.Context, string, time.Time) ([]detect.Exception, error) { return exceptions, nil }
	return b
}

// job là phần việc của một lần thử tệp luật source, như api đặt vào câu tìm.
func job(t *testing.T, source string) []byte {
	t.Helper()
	b, err := json.Marshal(detect.BacktestJob{RuleID: "do-mat-khau", Source: source})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// threeDays là log của ba ngày: ngày 23 một đợt từ 10.0.0.1 lúc 01 giờ (18 giờ ngày 22 theo UTC), ngày 24 im, ngày 25
// hai đợt liền cửa sổ từ 10.0.0.1 và một đợt từ 10.0.0.2.
func threeDays() []fakeEvent {
	events := failedAt("10.0.0.1", local(23, 1, 0), 3)
	events = append(events, failedAt("10.0.0.1", local(25, 9, 0), 2)...)
	events = append(events, failedAt("10.0.0.1", local(25, 9, 5), 2)...)
	return append(events, failedAt("10.0.0.2", local(25, 10, 0), 2)...)
}

// TestBacktest_Days: mỗi ngày của người bấm một dòng, kể cả ngày không khớp gì; hai cửa sổ trong thời gian nguội là hai
// tín hiệu mà một cảnh báo; ngoại lệ đang bật lúc bấm chặn cảnh báo và được đếm.
func TestBacktest_Days(t *testing.T) {
	t.Parallel()
	columns := []string{"day", "signals", "entities", "suppressed", "alerts"}
	exception := detect.Exception{ID: uuid.New(), RuleID: "do-mat-khau", Condition: "src_endpoint.ip=10.0.0.2"}
	for _, tc := range []struct {
		name       string
		where      string
		exceptions []detect.Exception
		sources    query.Sources
		rows       [][]string
	}{
		{
			name: "luật có stats", where: "lan >= 2", sources: query.AllSources(),
			rows: [][]string{{"2026-12-23", "1", "1", "0", "1"}, {"2026-12-24", "0", "0", "0", "0"}, {"2026-12-25", "3", "2", "0", "2"}},
		},
		{
			name: "ngoại lệ", where: "lan >= 2", sources: query.AllSources(), exceptions: []detect.Exception{exception},
			rows: [][]string{{"2026-12-23", "1", "1", "0", "1"}, {"2026-12-24", "0", "0", "0", "0"}, {"2026-12-25", "3", "2", "1", "1"}},
		},
		{
			name: "luật khớp từng sự kiện", sources: query.AllSources(), exceptions: []detect.Exception{exception},
			rows: [][]string{{"2026-12-23", "3", "1", "0", "1"}, {"2026-12-24", "0", "0", "0", "0"}, {"2026-12-25", "6", "2", "2", "1"}},
		},
		{
			name: "người không xem được nguồn của log", where: "lan >= 2", sources: query.OnlySources([]string{"khac"}),
			rows: [][]string{{"2026-12-23", "0", "0", "0", "0"}, {"2026-12-24", "0", "0", "0", "0"}, {"2026-12-25", "0", "0", "0", "0"}},
		},
		{
			name: "người bị trừ nguồn của log", where: "lan >= 2", sources: query.AllSources("bastion"),
			rows: [][]string{{"2026-12-23", "0", "0", "0", "0"}, {"2026-12-24", "0", "0", "0", "0"}, {"2026-12-25", "0", "0", "0", "0"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := backtester(&fakeEvents{events: threeDays()}, tc.exceptions...)
			got, err := b.Run(t.Context(), job(t, tried(tc.where)), past(), tc.sources, hanoi)
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if diff := gocmp.Diff(query.Table{Columns: columns, Rows: tc.rows}, got); diff != "" {
				t.Errorf("bảng (-muốn +được):\n%s", diff)
			}
		})
	}
}

// TestBacktest_ClosedWindowsOnly: luật "ít hơn N" chỉ tính cửa sổ đã đóng lúc bấm, như jobs.
func TestBacktest_ClosedWindowsOnly(t *testing.T) {
	t.Parallel()
	events := append(failedAt("10.0.0.1", local(25, 11, 58), 1), failedAt("10.0.0.2", local(25, 11, 0), 1)...)
	got, err := backtester(&fakeEvents{events: events}).Run(t.Context(), job(t, tried("lan < 3")), past(), query.AllSources(), hanoi)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if diff := gocmp.Diff([]string{"2026-12-25", "1", "1", "0", "1"}, got.Rows[len(got.Rows)-1]); diff != "" {
		t.Errorf("ngày 25 (-muốn +được):\n%s", diff)
	}
}

// TestBacktest_StopsAtADayBoundary: hết thời gian hay chạm trần số lần khớp giữ lại thì bỏ cả ngày đang dở, trả những
// ngày mới hơn đã xong và nói vì sao dừng.
func TestBacktest_StopsAtADayBoundary(t *testing.T) {
	t.Parallel()
	events := append(failedAt("10.0.0.1", local(25, 9, 0), 2), failedAt("10.0.0.2", local(24, 9, 0), 2)...)
	events = append(events, failedAt("10.0.0.2", local(24, 10, 0), 2)...)
	events = append(events, failedAt("10.0.0.2", local(24, 11, 0), 2)...)
	newest := [][]string{{"2026-12-25", "1", "1", "0", "1"}}

	for _, tc := range []struct {
		name string
		flag string
		slow time.Duration // mỗi cửa sổ tính mất chừng này
		held int
		rows [][]string
	}{
		{name: "hết 5 phút", flag: query.FlagBacktestTime, slow: 2 * time.Minute, held: 100, rows: newest},
		{name: "đủ số lần khớp", flag: query.FlagBacktestCap, held: 2, rows: newest},
		{name: "ngày mới nhất đã không xong", flag: query.FlagBacktestTime, slow: 6 * time.Minute, held: 100, rows: [][]string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				kept := &fakeEvents{events: events, aggregate: func(query.AggPlan) ([]query.StoreGroup, bool, error) {
					time.Sleep(tc.slow)
					return nil, false, nil
				}}
				b := backtester(kept)
				b.Held = tc.held
				got, err := b.Run(t.Context(), job(t, tried("lan >= 2")), past(), query.AllSources(), hanoi)
				if err != nil {
					t.Fatalf("Run: %v", err)
				}
				want := query.Table{Columns: got.Columns, Rows: tc.rows, Partial: true, Flags: []string{tc.flag}}
				if diff := gocmp.Diff(want, got); diff != "" {
					t.Errorf("bảng (-muốn +được):\n%s", diff)
				}
			})
		})
	}
}

// TestBacktest_Canceled: huỷ câu tìm thì dừng ngay và không trả bảng dở.
func TestBacktest_Canceled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	kept := &fakeEvents{events: threeDays(), aggregate: func(query.AggPlan) ([]query.StoreGroup, bool, error) {
		cancel()
		return nil, false, nil
	}}
	got, err := backtester(kept).Run(ctx, job(t, tried("lan >= 2")), past(), query.AllSources(), hanoi)
	if err == nil || got.Rows != nil {
		t.Errorf("Run = %v, %v; muốn lỗi huỷ và không bảng", got, err)
	}
}
