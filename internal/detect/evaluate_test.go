package detect_test

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"iter"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	gocmp "github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/query"
)

// fakeEvent là một sự kiện trong kho giả: giờ của nó, giờ kho nhận, địa chỉ và kết quả đăng nhập.
type fakeEvent struct {
	at, ingest time.Time
	src        string
	ok         bool   // đăng nhập thành công; false là thất bại (status_id = 2)
	source     string // rỗng là bastion
	user       string // rỗng là không có tên người
}

// fakeEvents là kho sự kiện trong bộ nhớ. Nó chỉ làm việc của kho: đưa dòng lên và nói cửa sổ nào
// bị chạm; lọc và gom vẫn là của query.Run thật. ClickHouse thật được thử ở gói storage và ở các
// bài integration.
type fakeEvents struct {
	clock  func() time.Time // giờ của kho
	events []fakeEvent
	err    error // khác nil: mọi câu lỗi
	// aggregate thay kho ở câu gom, để dựng trần dòng và trần nhóm mà không cần hàng triệu sự
	// kiện. nil: query tự gom từ Scan.
	aggregate func(p query.AggPlan) ([]query.StoreGroup, bool, error)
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

// Scan đưa mọi sự kiện lên; query tự lọc khoảng thời gian và điều kiện. Riêng IngestBefore là việc của kho (dòng không
// mang giờ vào kho), nên kho giả lọc như kho thật.
func (f *fakeEvents) Scan(_ context.Context, p query.ScanPlan) iter.Seq2[query.Row, error] {
	// Kho thật đưa mới trước, cùng giờ thì event_id lớn trước; bộ đọc dựa vào đó để bỏ bản trùng và để cắt theo trần.
	order := make([]int, len(f.events))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int { return cmp.Or(f.events[b].at.Compare(f.events[a].at), b-a) })
	return func(yield func(query.Row, error) bool) {
		for _, i := range order {
			e := f.events[i]
			if !p.IngestBefore.IsZero() && !e.ingest.Before(p.IngestBefore) {
				continue
			}
			row := query.Row{Time: e.at}
			row.Values[query.FieldEventID] = fmt.Sprintf("%032x", i+1) // đúng dạng kho viết
			row.Values[query.FieldSourceID] = cmp.Or(e.source, "bastion")
			row.Values[query.FieldClassUID] = "3002"
			row.Values[query.FieldStatusID] = "2"
			if e.ok {
				row.Values[query.FieldStatusID] = "1"
			}
			row.Values[query.FieldSrcIP] = e.src
			row.Values[query.FieldUserName] = e.user
			if !yield(row, f.err) {
				return
			}
		}
	}
}

// Aggregate không gom hộ, để query gom bằng Go, trừ khi bài dựng kết quả riêng.
func (f *fakeEvents) Aggregate(_ context.Context, p query.AggPlan) ([]query.StoreGroup, bool, error) {
	if f.aggregate != nil {
		return f.aggregate(p)
	}
	return nil, false, f.err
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
		ID: "do-mat-khau", Version: 1, Mode: detect.ModeAlert, Name: "Dò mật khẩu", Severity: alert.SeverityHigh,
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
	if diff := gocmp.Diff(want, got); diff != "" {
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
			if diff := gocmp.Diff(detect.Result{}, res); diff != "" {
				t.Errorf("lỗi thì không kết quả (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// TestRule_Evaluate_BurstWithinWindow_TD15: đợt dài đúng window − step, bắt đầu ở bất cứ đâu, nằm trọn trong ít nhất
// một cửa sổ được tính, kể cả khi lần chạy này chỉ nhận sự kiện cuối (sự kiện đầu đã tới từ lâu). Muốn vậy, bước có sự
// kiện mới phải kéo theo mọi cửa sổ bắt đầu trước nó mà còn trùm tới nó.
func TestRule_Evaluate_BurstWithinWindow_TD15(t *testing.T) {
	t.Parallel()
	clock := at(10, 0, 0)
	for _, step := range []time.Duration{30 * time.Second, time.Minute, 150 * time.Second, 5 * time.Minute} {
		r := bruteForce(t)
		r.Step = step
		for offset := time.Duration(0); offset < 10*time.Minute; offset += 7 * time.Second {
			first := at(9, 0, 0).Add(offset)
			events := &fakeEvents{clock: func() time.Time { return clock }, events: []fakeEvent{
				{at: first, ingest: at(8, 0, 0), src: "45.9.1.2"},
				{at: first.Add(r.Window - step), ingest: clock.Add(-time.Minute), src: "45.9.1.2"},
			}}
			res, err := detect.NewEvaluator(events).Evaluate(t.Context(), r, clock, clock)
			if err != nil {
				t.Fatalf("Evaluate: %v", err)
			}
			if !slices.ContainsFunc(res.Firings, func(f alert.Firing) bool { return f.EventCount == 2 }) {
				t.Fatalf("step %s, đợt từ %s: không cửa sổ nào đủ hai sự kiện: %+v", step, first.Format(time.TimeOnly), res.Firings)
			}
		}
	}
}

// TestRule_Evaluate_LessThan_ClosedOnly: luật "ít hơn N" chỉ tính cửa sổ đã đóng và đã chờ đủ wait, kể cả khi không có
// log mới (cửa sổ vừa tới lượt); cửa sổ đang mở hay còn đang chờ thì không. Log tới muộn vào cửa sổ đã đóng làm nó được
// tính lại, và địa chỉ không còn ít hơn N thì không còn lần khớp nào: Closed cho biết cửa sổ đó đã xét đủ.
func TestRule_Evaluate_LessThan_ClosedOnly(t *testing.T) {
	t.Parallel()
	const src = "class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip | where lan < 3"
	plan, err := query.Compile(src)
	if err != nil {
		t.Fatal(err)
	}
	r := bruteForce(t)
	r.Query, r.Plan, r.Step, r.Wait = src, plan, 5*time.Minute, time.Minute
	var clock time.Time
	events := &fakeEvents{clock: func() time.Time { return clock }, events: []fakeEvent{
		{at: at(9, 52, 0), ingest: at(9, 52, 0), src: "10.0.0.1"},
		{at: at(9, 57, 0), ingest: at(9, 57, 0), src: "10.0.0.2"},
	}}
	// run tính một lần từ mốc mark tới now, trả "địa-chỉ số" của mọi lần khớp và đầu các cửa sổ đã xét đủ.
	run := func(mark, now time.Time) (fired []string, closed []string) {
		t.Helper()
		clock = now
		res, err := detect.NewEvaluator(events).Evaluate(t.Context(), r, mark, now)
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		for _, f := range res.Firings {
			fired = append(fired, f.Entity[0].Value+" "+strconv.FormatInt(f.EventCount, 10))
		}
		for _, w := range res.Closed {
			closed = append(closed, w.Format("15:04"))
		}
		return fired, closed
	}
	// 10:00: cửa sổ 09:50 đóng 09:55, chờ tới 09:56: vừa tới lượt. Cửa sổ 09:55 đóng 10:00, còn chờ tới 10:01.
	fired, closed := run(at(9, 58, 0), at(10, 0, 0))
	if diff := gocmp.Diff([][]string{{"10.0.0.1 1"}, {"09:50"}}, [][]string{fired, closed}); diff != "" {
		t.Errorf("lượt 10:00 (-muốn +nhận):\n%s", diff)
	}
	fired, closed = run(at(10, 0, 0), at(10, 2, 0))
	if diff := gocmp.Diff([][]string{{"10.0.0.2 1"}, {"09:55"}}, [][]string{fired, closed}); diff != "" {
		t.Errorf("lượt 10:02 (-muốn +nhận):\n%s", diff)
	}
	for range 3 {
		events.events = append(events.events, fakeEvent{at: at(9, 53, 0), ingest: at(10, 4, 0), src: "10.0.0.1"})
	}
	// 10:05: log muộn làm 10.0.0.1 thành 4 lần, nên cửa sổ 09:50 được xét lại và địa chỉ đó không còn khớp. Cửa sổ 09:55
	// tính lại do phần lùi 2 phút, ra đúng kết quả cũ (INV-05).
	fired, closed = run(at(10, 3, 0), at(10, 5, 0))
	if diff := gocmp.Diff([][]string{{"10.0.0.2 1"}, {"09:50", "09:55"}}, [][]string{fired, closed}); diff != "" {
		t.Errorf("lượt 10:05 (-muốn +nhận):\n%s", diff)
	}
}

// TestRule_Evaluate_LessThan_EpochAligned: cửa sổ tới lượt phải bắt đầu đúng chỗ kho canh (bội của bước tính từ 1970),
// không phải chỗ time.Truncate canh (tính từ năm 1). Với bước 7 phút hai cách lệch nhau 1 phút.
func TestRule_Evaluate_LessThan_EpochAligned(t *testing.T) {
	t.Parallel()
	const src = "* | stats count() as lan by src_endpoint.ip | where lan < 3"
	plan, err := query.Compile(src)
	if err != nil {
		t.Fatal(err)
	}
	r := bruteForce(t)
	r.Query, r.Plan, r.Window, r.Step = src, plan, 7*time.Minute, 7*time.Minute
	now := at(10, 0, 0)
	events := &fakeEvents{clock: func() time.Time { return now }}
	res, err := detect.NewEvaluator(events).Evaluate(t.Context(), r, now.Add(-20*time.Minute), now)
	if err != nil || len(res.Closed) == 0 {
		t.Fatalf("Evaluate: %v, cửa sổ %v", err, res.Closed)
	}
	for _, w := range res.Closed {
		if w.Unix()%(7*60) != 0 {
			t.Errorf("cửa sổ %s không canh theo epoch", w.Format(time.TimeOnly))
		}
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
			Load: detect.Fixed([]detect.Rule{bruteForce(t)}), Store: store, Evaluator: detect.NewEvaluator(events),
		})
		sleep(3 * time.Minute)
		got := store.row(t, "do-mat-khau")
		if !got.covered.Equal(begin) || got.lastError != "clock-skew" || got.epoch < 3 {
			t.Errorf("mốc tiến %v, lỗi %q, thế hệ %d; muốn mốc đứng, clock-skew, chạy lại mỗi phút",
				got.covered.Sub(begin), got.lastError, got.epoch)
		}
	})
}

// Mốc trễ quá 1 giờ thì mỗi lần chạy xét phần hiện tại và một khúc 1 giờ, rồi xin chạy tiếp; trễ quá
// 72 giờ thì phần cũ nhất thành khoảng hở (ADR-0027).
func TestRule_Evaluate_CatchUp_INV06(t *testing.T) {
	t.Parallel()
	now := at(12, 0, 0)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	// Mỗi sự kiện một địa chỉ, hai lần hỏng, để biết lần chạy đã xét khúc nào.
	var all []fakeEvent
	for src, age := range map[string]time.Duration{
		"10.0.0.1": time.Minute, "10.0.0.2": 150 * time.Minute, "10.0.0.3": 79 * time.Hour, "10.0.0.4": 71*time.Hour + 30*time.Minute,
	} {
		e := fakeEvent{at: ago(age), ingest: ago(age), src: src}
		all = append(all, e, e)
	}
	tests := []struct {
		name    string
		behind  time.Duration
		covered time.Time
		more    bool
		sources []string
		gaps    []detect.Gap
	}{
		{name: "trễ 30 phút: một khoảng tới giờ", behind: 30 * time.Minute, covered: now, sources: []string{"10.0.0.1"}},
		{name: "mốc ở 7 giờ sau, vì đồng hồ vừa bị chỉnh lùi: vẫn xét phần gần nhất", behind: -7 * time.Hour, covered: now, sources: []string{"10.0.0.1"}},
		{
			name: "trễ 3 giờ: hiện tại và khúc 1 giờ đầu", behind: 3 * time.Hour,
			covered: ago(2 * time.Hour), more: true, sources: []string{"10.0.0.2", "10.0.0.1"},
		},
		{
			name: "trễ 80 giờ: 8 giờ đầu thành khoảng hở", behind: 80 * time.Hour,
			covered: ago(71 * time.Hour), more: true, sources: []string{"10.0.0.4", "10.0.0.1"},
			gaps: []detect.Gap{{
				RuleID: "do-mat-khau", Kind: "ingest_range", Reason: "catch_up_limit", From: ago(80 * time.Hour), To: ago(72 * time.Hour),
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			events := &fakeEvents{clock: func() time.Time { return now }, events: all}
			got, err := detect.NewEvaluator(events).Evaluate(t.Context(), bruteForce(t), ago(tt.behind), now)
			if err != nil {
				t.Fatalf("Evaluate: %v", err)
			}
			var sources []string
			for _, f := range got.Firings {
				sources = append(sources, f.Entity[0].Value)
			}
			if !got.CoveredUntil.Equal(tt.covered) || got.More != tt.more {
				t.Errorf("mốc mới trễ %v, còn nữa %v; muốn trễ %v, %v",
					now.Sub(got.CoveredUntil), got.More, now.Sub(tt.covered), tt.more)
			}
			if diff := gocmp.Diff(tt.sources, sources); diff != "" {
				t.Errorf("địa chỉ có cảnh báo (-muốn +nhận):\n%s", diff)
			}
			if diff := gocmp.Diff(tt.gaps, got.Gaps); diff != "" {
				t.Errorf("khoảng hở (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// groups dựng các nhóm kho trả với n địa chỉ; địa chỉ thứ i (từ 0) đếm count(i) lần.
func groups(p query.AggPlan, n int, count func(i int) uint64) []query.StoreGroup {
	out := make([]query.StoreGroup, n)
	for i := range n {
		out[i] = query.StoreGroup{
			By:       []string{netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String()},
			Evidence: query.Evidence{Events: count(i), Sources: []string{"bastion"}, First: p.Range.From, Last: p.Range.From},
			Values:   make([][]string, len(p.Stats.Aggs)),
		}
	}
	return out
}

// Cửa sổ quá trần dòng thì bỏ riêng nó và ghi khoảng hở; cửa sổ quá trần nhóm thì vẫn ra cảnh báo
// cho các nhóm giữ được và ghi khoảng hở. Cả hai không chặn mốc (INV-10).
func TestRule_Evaluate_Limits_INV10(t *testing.T) {
	t.Parallel()
	mark, now := at(9, 1, 5), at(9, 2, 5)
	events := &fakeEvents{clock: func() time.Time { return now }, events: []fakeEvent{
		{at: at(8, 54, 0), ingest: at(9, 0, 0)}, {at: at(9, 1, 0), ingest: at(9, 1, 30)},
	}}
	events.aggregate = func(p query.AggPlan) ([]query.StoreGroup, bool, error) {
		if p.Range.From.Equal(at(8, 50, 0)) {
			return nil, false, &query.LimitError{Limit: query.LimitRows}
		}
		if !p.Largest {
			t.Error("luật phải hỏi kho các nhóm lớn nhất")
		}
		// Ba nhóm đáng cảnh báo mang khoá lớn nhất: giữ khoá nhỏ nhất như câu tìm thì mất chúng.
		return groups(p, 100_001, func(i int) uint64 {
			if i >= 100_001-3 {
				return 5
			}
			return 1
		}), true, nil
	}
	got, err := detect.NewEvaluator(events).Evaluate(t.Context(), bruteForce(t), mark, now)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	gap := func(window time.Time, reason string) detect.Gap {
		return detect.Gap{RuleID: "do-mat-khau", Kind: "event_window", Reason: reason, From: window, To: window.Add(5 * time.Minute)}
	}
	want := []detect.Gap{gap(at(8, 50, 0), "limit"), gap(at(9, 0, 0), "too_many_groups")}
	if diff := gocmp.Diff(want, got.Gaps); diff != "" {
		t.Errorf("khoảng hở (-muốn +nhận):\n%s", diff)
	}
	if len(got.Firings) != 3 || !got.Limited || !got.CoveredUntil.Equal(now) {
		t.Errorf("%d cảnh báo, limited %v, mốc %v; muốn 3 cảnh báo, limited, mốc tới %v",
			len(got.Firings), got.Limited, got.CoveredUntil, now)
	}
}

// TestRule_TooManyResults_T43: ngập log để một lần chạy ra hơn 2.000 cảnh báo thì 2.000 nhóm đếm lớn
// nhất được giữ, và mỗi cửa sổ bị bớt có một khoảng hở.
func TestRule_TooManyResults_T43(t *testing.T) {
	t.Parallel()
	mark, now := at(9, 1, 5), at(9, 2, 5)
	events := &fakeEvents{clock: func() time.Time { return now }, events: []fakeEvent{
		{at: at(8, 54, 0), ingest: at(9, 0, 0)}, {at: at(9, 1, 0), ingest: at(9, 1, 30)},
	}}
	// Cửa sổ 08:50 có 1.500 nhóm đếm 3; cửa sổ 09:00 có 1.000 nhóm, 10 nhóm đầu đếm 50, còn lại 2.
	events.aggregate = func(p query.AggPlan) ([]query.StoreGroup, bool, error) {
		if p.Range.From.Equal(at(8, 50, 0)) {
			return groups(p, 1500, func(int) uint64 { return 3 }), true, nil
		}
		return groups(p, 1000, func(i int) uint64 {
			if i < 10 {
				return 50
			}
			return 2
		}), true, nil
	}
	got, err := detect.NewEvaluator(events).Evaluate(t.Context(), bruteForce(t), mark, now)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	counts := map[int64]int{}
	for _, f := range got.Firings {
		counts[f.EventCount]++
	}
	if diff := gocmp.Diff(map[int64]int{50: 10, 3: 1500, 2: 490}, counts); diff != "" {
		t.Errorf("số cảnh báo theo số đếm (-muốn +nhận):\n%s", diff)
	}
	want := []detect.Gap{{
		RuleID: "do-mat-khau", Kind: "event_window", Reason: "too_many_results", From: at(9, 0, 0), To: at(9, 5, 0),
	}}
	if diff := gocmp.Diff(want, got.Gaps); diff != "" {
		t.Errorf("khoảng hở (-muốn +nhận):\n%s", diff)
	}
}

// TestRule_AuditOnlyWhenNamed_T68: kẻ dò SSH đăng nhập sai vào siem-go một lần từ cùng địa chỉ. Luật SSH không đếm lần đó,
// nên cảnh báo của nó không mang nguồn "audit" và người trực không có audit.read vẫn thấy. Luật nêu đích danh nguồn đó thì
// chỉ đếm nhật ký kiểm toán. Phá: bỏ vế contract.AuditSource trong readable.
func TestRule_AuditOnlyWhenNamed_T68(t *testing.T) {
	t.Parallel()
	const attacker = "203.0.113.9"
	events := []fakeEvent{
		{at: at(9, 0, 10), ingest: at(9, 0, 11), src: attacker},
		{at: at(9, 0, 20), ingest: at(9, 0, 21), src: attacker},
		{at: at(9, 0, 30), ingest: at(9, 0, 31), src: attacker, source: contract.AuditSource},
		{at: at(9, 0, 40), ingest: at(9, 0, 41), src: attacker, source: contract.AuditSource},
		{at: at(9, 0, 50), ingest: at(9, 0, 51), src: attacker, source: contract.AuditSource},
	}
	for _, tt := range []struct {
		name, filter string
		sources      []string
		count        int64
	}{
		{"luật SSH", "class_uid=3002 status_id=2", []string{"bastion"}, 2},
		{"nêu đích danh", "source_id=audit class_uid=3002 status_id=2", []string{"audit"}, 3},
		{"nêu trong danh sách", "source_id IN (audit, bastion) status_id=2", []string{"audit", "bastion"}, 5},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := bruteForce(t)
			r.Query = tt.filter + " | stats count() as lan by src_endpoint.ip | where lan >= 2"
			plan, err := query.Compile(r.Query)
			if err != nil {
				t.Fatal(err)
			}
			r.Plan = plan
			now := at(9, 5, 0)
			store := &fakeEvents{clock: func() time.Time { return now }, events: events}
			got, err := detect.NewEvaluator(store).Evaluate(t.Context(), r, at(8, 59, 0), now)
			if err != nil || len(got.Firings) != 1 {
				t.Fatalf("Evaluate = %d lần khớp, %v; muốn 1", len(got.Firings), err)
			}
			if f := got.Firings[0]; f.EventCount != tt.count || !slices.Equal(f.SourceIDs, tt.sources) {
				t.Errorf("lần khớp đếm %d từ %q, muốn %d từ %q", f.EventCount, f.SourceIDs, tt.count, tt.sources)
			}
		})
	}
}

// TestRule_Recount_ClosedSkipsSignals: đếm lại cảnh báo đã đóng chỉ đọc các nguồn của nó, và vẫn không đọc tín hiệu làm từ
// những nguồn đó: đọc chúng thì một luật lọc rộng đếm chính những lần khớp của nó vào số sự kiện.
func TestRule_Recount_ClosedSkipsSignals(t *testing.T) {
	t.Parallel()
	var asked []query.Sources
	events := &fakeEvents{aggregate: func(p query.AggPlan) ([]query.StoreGroup, bool, error) {
		asked = append(asked, p.Sources)
		return nil, true, nil
	}}
	span := alert.Span{
		AlertID: "a", Entity: []ids.EntityField{{Name: "src_endpoint.ip", Value: "10.0.0.1"}},
		From: at(9, 0, 0), To: at(9, 5, 0), Only: []string{"bastion"},
	}
	if _, err := detect.NewEvaluator(events).Recount(t.Context(), bruteForce(t), []alert.Span{span}); err != nil {
		t.Fatalf("Recount: %v", err)
	}
	if len(asked) != 1 || !asked[0].Allows("bastion", nil) || asked[0].Allows("vpn", nil) ||
		asked[0].Allows(query.FindingsSource, []string{"bastion"}) {
		t.Errorf("tập nguồn đã hỏi: %+v", asked)
	}
}

// seenLogins là luật "đăng nhập từ địa chỉ mới" với kế hoạch đã thay bảng first_seen bằng bản giả: mọi cặp người và địa chỉ
// là "đã biết, tuổi 0" (query.Plan.StubSeen), nên bài chỉ xét việc bộ tính đọc tới đâu.
func seenLogins(t *testing.T) detect.Rule {
	t.Helper()
	r, err := detect.Parse("x.yaml", []byte("id: ip-moi\nversion: 1\nname: Địa chỉ mới\nseverity: low\nmode: record\nevery: 1m\n"+
		"window: 5m\nentity: [src_endpoint.ip]\nquery: class_uid=3002 | lookup first_seen_user_ip user.name, src_endpoint.ip as fs "+
		"| where fs.age < 86400 | stats count() by src_endpoint.ip\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	r.Plan = r.Plan.StubSeen()
	return r
}

// TestScheduler_WaitsForSeenMark: luật đọc first_seen_* chỉ đọc sự kiện vào kho trước mốc gom, kể cả khi đếm trọn một
// cửa sổ đã bị chạm, và mốc của luật không đi quá mốc gom. Sự kiện vào kho sau mốc được đếm ở lần chạy sau, khi mốc gom đã
// qua nó. Mốc gom chưa tới mốc của luật (hay chưa có) thì không xét gì và mốc luật đứng; mốc gom lỗi hay không được đưa
// vào thì lần tính lỗi.
func TestScheduler_WaitsForSeenMark(t *testing.T) {
	t.Parallel()
	mark, now := at(9, 1, 0), at(9, 12, 0)
	events := &fakeEvents{clock: func() time.Time { return now }, events: []fakeEvent{
		{at: at(9, 0, 10), ingest: at(9, 1, 10), src: "203.0.113.1", user: "an"},
		{at: at(9, 0, 20), ingest: at(9, 6, 0), src: "203.0.113.1", user: "an"}, // cùng cửa sổ, vào kho muộn
		{at: at(9, 9, 30), ingest: at(9, 9, 30), src: "203.0.113.2", user: "an"},
	}}
	// window bọc một mốc gom thành hàm đọc của WithGatheredUpTo.
	window := func(upTo time.Time, err error) detect.EvaluatorOption {
		return detect.WithGatheredUpTo(func(context.Context) (time.Time, error) { return upTo, err })
	}
	broken := errors.New("postgres down")
	for _, tt := range []struct {
		name    string
		opts    []detect.EvaluatorOption
		covered time.Time
		fired   []string // "src_endpoint.ip số-sự-kiện" của các lần khớp
		wantErr string
	}{
		{name: "không đưa mốc gom", wantErr: "cannot read how far"},
		{name: "đọc mốc lỗi", opts: []detect.EvaluatorOption{window(time.Time{}, broken)}, wantErr: "postgres down"},
		{name: "việc gom chưa chạy", opts: []detect.EvaluatorOption{window(time.Time{}, nil)}, covered: mark},
		{name: "mốc gom sau mốc luật", opts: []detect.EvaluatorOption{window(mark.Add(-time.Minute), nil)}, covered: mark},
		{
			name: "mốc gom giữa mốc luật và bây giờ", opts: []detect.EvaluatorOption{window(at(9, 5, 0), nil)},
			covered: at(9, 5, 0), fired: []string{"203.0.113.1 1"},
		},
		{
			name: "mốc gom đã đuổi kịp", opts: []detect.EvaluatorOption{window(at(9, 13, 0), nil)},
			covered: now, fired: []string{"203.0.113.1 2", "203.0.113.2 1"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := detect.NewEvaluator(events, tt.opts...).Evaluate(t.Context(), seenLogins(t), mark, now)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Evaluate = %v, muốn lỗi có %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Evaluate: %v", err)
			}
			var fired []string
			for _, f := range got.Firings {
				fired = append(fired, fmt.Sprintf("%s %d", f.Entity[0].Value, f.EventCount))
			}
			slices.Sort(fired)
			fired = slices.Compact(fired) // cửa sổ trượt: một sự kiện khớp ở nhiều cửa sổ
			if !got.CoveredUntil.Equal(tt.covered) || !slices.Equal(fired, tt.fired) {
				t.Errorf("xét tới %s, khớp %q; muốn %s, %q", got.CoveredUntil.Format(time.TimeOnly), fired,
					tt.covered.Format(time.TimeOnly), tt.fired)
			}
		})
	}
}

// TestRule_Recount_SeenCountsClosed: đếm lại cảnh báo đã đóng của luật đọc first_seen_* chỉ đọc các nguồn của cảnh báo mà
// không bị coi là "thiếu quyền mọi nguồn": đó là đếm sự kiện của hệ thống, không phải trả lời một người bị giới hạn.
func TestRule_Recount_SeenCountsClosed(t *testing.T) {
	t.Parallel()
	events := &fakeEvents{clock: func() time.Time { return at(9, 12, 0) }, events: []fakeEvent{
		{at: at(9, 0, 10), ingest: at(9, 1, 10), src: "203.0.113.1", user: "an"},
	}}
	span := alert.Span{
		AlertID: "a", Entity: []ids.EntityField{{Name: "src_endpoint.ip", Value: "203.0.113.1"}},
		From: at(9, 0, 0), To: at(9, 5, 0), Only: []string{"bastion"},
	}
	got, err := detect.NewEvaluator(events).Recount(t.Context(), seenLogins(t), []alert.Span{span})
	if err != nil {
		t.Fatalf("Recount: %v", err)
	}
	if len(got) != 1 || got[0] == nil || got[0].Events != 1 {
		t.Errorf("số đếm lại = %+v, muốn một sự kiện", got)
	}
}
