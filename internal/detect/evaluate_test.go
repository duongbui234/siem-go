package detect_test

import (
	"context"
	"errors"
	"iter"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/query"
)

// fakeEvent là một sự kiện trong kho giả: giờ của nó, giờ kho nhận, địa chỉ và kết quả đăng nhập.
type fakeEvent struct {
	at, ingest time.Time
	src        string
	ok         bool // đăng nhập thành công; false là thất bại (status_id = 2)
}

// fakeEvents là kho sự kiện trong bộ nhớ. Nó chỉ làm việc của kho: đưa dòng lên và nói cửa sổ nào
// bị chạm; lọc và gom vẫn là của query.Run thật. ClickHouse thật được thử ở gói storage và ở các
// bài integration.
type fakeEvents struct {
	clock  func() time.Time // giờ của kho
	events []fakeEvent
	err    error // khác nil: mọi câu lỗi
}

var _ detect.EventStore = (*fakeEvents)(nil)

// Now trả giờ của kho giả.
func (f *fakeEvents) Now(context.Context) (time.Time, error) { return f.clock(), f.err }

// TouchedWindows trả cửa sổ của mọi sự kiện tới trong khoảng ingest và chưa quá cũ. Không lọc theo
// filter: kho được phép trả thừa.
func (f *fakeEvents) TouchedWindows(_ context.Context, _ query.Expr, ingest query.TimeRange, oldest time.Time, size time.Duration) ([]time.Time, error) {
	var windows []time.Time
	for _, e := range f.events {
		if ingest.Contains(e.ingest) && !e.at.Before(oldest) {
			windows = append(windows, e.at.Truncate(size))
		}
	}
	slices.SortFunc(windows, time.Time.Compare)
	return slices.CompactFunc(windows, time.Time.Equal), f.err
}

// TooOld trả bằng chứng của các sự kiện tới trong khoảng ingest mà giờ trước oldest.
func (f *fakeEvents) TooOld(_ context.Context, _ query.Expr, ingest query.TimeRange, oldest time.Time) (query.Evidence, error) {
	var out query.Evidence
	for _, e := range f.events {
		if !ingest.Contains(e.ingest) || !e.at.Before(oldest) {
			continue
		}
		if out.Events == 0 || e.at.Before(out.First) {
			out.First = e.at
		}
		if out.Events == 0 || e.at.After(out.Last) {
			out.Last = e.at
		}
		out.Events++
	}
	return out, f.err
}

// Scan đưa mọi sự kiện lên; query tự lọc khoảng thời gian và điều kiện.
func (f *fakeEvents) Scan(context.Context, query.ScanPlan) iter.Seq2[query.Row, error] {
	return func(yield func(query.Row, error) bool) {
		for i, e := range f.events {
			row := query.Row{Time: e.at}
			row.Values[query.FieldEventID] = string(rune('a' + i))
			row.Values[query.FieldSourceID] = "bastion"
			row.Values[query.FieldClassUID] = "3002"
			row.Values[query.FieldStatusID] = "2"
			if e.ok {
				row.Values[query.FieldStatusID] = "1"
			}
			row.Values[query.FieldSrcIP] = e.src
			if !yield(row, f.err) {
				return
			}
		}
	}
}

// Aggregate không gom hộ, để query gom bằng Go.
func (f *fakeEvents) Aggregate(context.Context, query.AggPlan) (query.Table, bool, error) {
	return query.Table{}, false, f.err
}

// bruteForce là luật dò mật khẩu rút gọn của các bài này: từ 2 lần hỏng của một địa chỉ trong 5
// phút.
func bruteForce(t *testing.T) detect.Rule {
	t.Helper()
	const src = "class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip | where lan >= 2"
	plan, err := query.Compile(src)
	if err != nil {
		t.Fatal(err)
	}
	return detect.Rule{
		ID: "do-mat-khau", Version: 1, Name: "Dò mật khẩu", Severity: alert.SeverityHigh,
		Every: time.Minute, Window: 5 * time.Minute, Query: src, Plan: plan,
	}
}

// at là một giờ trong ngày của các bài này.
func at(hour, minute, second int) time.Time {
	return time.Date(2026, 12, 25, hour, minute, second, 0, time.UTC)
}

// firing là cảnh báo mà luật bruteForce phải ra cho một địa chỉ trong một cửa sổ.
func firing(r detect.Rule, window time.Time, src string, count int64, first, last time.Time) alert.Firing {
	return alert.Firing{
		RuleID: r.ID, RuleVersion: r.Version, RuleName: r.Name, Severity: r.Severity, RuleQuery: r.Query,
		Entity:      []ids.EntityField{{Name: "src_endpoint.ip", Value: src}},
		WindowStart: window, WindowEnd: window.Add(r.Window),
		EventCount: count, FirstEventTime: first, LastEventTime: last, SourceIDs: []string{"bastion"},
	}
}

// TestRule_Evaluate_INV07: một lần tính xét sự kiện kho nhận trong [M − 2 phút, C), tính lại mọi cửa
// sổ mà chúng chạm, và nói ra phần quá cũ không tính được.
func TestRule_Evaluate_INV07(t *testing.T) {
	t.Parallel()
	mark, now := at(9, 1, 5), at(9, 2, 5)
	old := now.Add(-100 * time.Hour)
	events := &fakeEvents{clock: func() time.Time { return now }, events: []fakeEvent{
		{at: at(9, 1, 0), ingest: at(9, 1, 30), src: "45.9.1.2"},
		{at: at(9, 1, 5), ingest: at(9, 1, 30), src: "45.9.1.2"},
		{at: at(9, 1, 12), ingest: at(9, 1, 30), src: "45.9.1.2"},
		{at: at(9, 1, 0), ingest: at(9, 1, 30), src: "10.0.0.1"},            // dưới ngưỡng
		{at: at(9, 1, 20), ingest: at(9, 1, 30), src: "10.0.0.2", ok: true}, // không khớp
		{at: at(8, 41, 0), ingest: at(8, 41, 0), src: "7.7.7.7"},            // tới từ lần trước: không chạm
		{at: at(8, 41, 1), ingest: at(8, 41, 1), src: "7.7.7.7"},
		{at: at(8, 54, 0), ingest: at(9, 0, 0), src: "1.2.3.4"}, // tới muộn, trong phần lùi 2 phút
		{at: at(8, 54, 10), ingest: at(9, 0, 0), src: "1.2.3.4"},
		{at: old, ingest: at(9, 1, 40), src: "9.9.9.9"}, // quá 96 giờ
	}}
	rule := bruteForce(t)

	got, err := detect.NewEvaluator(events).Evaluate(t.Context(), rule, mark, now)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	want := detect.Result{
		CoveredUntil: now,
		Firings: []alert.Firing{
			firing(rule, at(8, 50, 0), "1.2.3.4", 2, at(8, 54, 0), at(8, 54, 10)),
			firing(rule, at(9, 0, 0), "45.9.1.2", 3, at(9, 1, 0), at(9, 1, 12)),
		},
		Gaps: []detect.Gap{{
			RuleID: rule.ID, Kind: "event_window", Reason: "too_old", From: old, To: old.Add(time.Millisecond),
		}},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("kết quả (-muốn +nhận):\n%s", diff)
	}
}

// TestRule_Evaluate_Errors: đồng hồ lệch hay kho lỗi thì không có kết quả nào, để mốc đứng yên.
func TestRule_Evaluate_Errors(t *testing.T) {
	t.Parallel()
	now := at(9, 2, 5)
	down := errors.New("clickhouse: network")
	tests := []struct {
		name  string
		skew  time.Duration
		err   error
		wants error
	}{
		{name: "kho đi trước 10 giây", skew: 10 * time.Second, wants: detect.ErrClockSkew},
		{name: "kho đi sau 10 giây", skew: -10 * time.Second, wants: detect.ErrClockSkew},
		{name: "kho chết", err: down, wants: down},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			events := &fakeEvents{clock: func() time.Time { return now.Add(tt.skew) }, err: tt.err}
			res, err := detect.NewEvaluator(events).Evaluate(t.Context(), bruteForce(t), at(9, 1, 5), now)
			if !errors.Is(err, tt.wants) {
				t.Errorf("Evaluate = %v, muốn %v", err, tt.wants)
			}
			if diff := cmp.Diff(detect.Result{}, res); diff != "" {
				t.Errorf("lỗi thì không kết quả (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// TestRule_ClockSkew10s: đồng hồ kho lệch 10 giây thì luật vẫn được chạy lại mỗi phút nhưng mốc
// không tăng, nên chỉnh giờ xong là không mất đoạn nào.
func TestRule_ClockSkew10s(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		store := newFakeState()
		events := &fakeEvents{clock: func() time.Time { return time.Now().Add(10 * time.Second) }}
		begin := time.Now()
		startScheduler(t, detect.SchedulerConfig{
			Rules: []detect.Rule{bruteForce(t)}, Store: store, Evaluator: detect.NewEvaluator(events),
		})
		sleep(3 * time.Minute)
		got := store.row(t, "do-mat-khau")
		if !got.covered.Equal(begin) || got.lastError != "clock_skew" || got.epoch < 3 {
			t.Errorf("mốc tiến %v, lỗi %q, thế hệ %d; muốn mốc đứng, clock_skew, chạy lại mỗi phút",
				got.covered.Sub(begin), got.lastError, got.epoch)
		}
	})
}
