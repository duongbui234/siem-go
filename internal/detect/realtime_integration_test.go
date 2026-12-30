//go:build integration

package detect_test

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/query"
)

// Seam: detect.Realtime.Apply trên PostgreSQL thật bằng tài khoản siem_app; kho sự kiện là lake trong bộ nhớ.

// liveYAML là tệp một luật tức thời mã id, mỗi người dùng một cảnh báo, kèm các dòng extra.
func liveYAML(id string, extra ...string) string {
	return fmt.Sprintf(`id: %s
version: 1
name: Đăng nhập hỏng
severity: high
mode: alert
kind: realtime
entity: [user.name]
query: "class_uid=3002 status_id=2"
`, id) + strings.Join(extra, "")
}

// hit dựng lần khớp thứ n của luật rule bản 1: người dùng user, nguồn source, lúc at. Cùng n thì cùng mã sự kiện.
func hit(rule string, n int, user, source string, at time.Time) detect.Match {
	event := ids.EventID{0xe7, byte(n >> 8), byte(n)} //nolint:gosec // G115: n nhỏ, chỉ để hai sự kiện khác mã
	row := &query.Row{Time: at}
	row.Values[query.FieldUserName] = user
	row.Values[query.FieldSourceID] = source
	row.Values[query.FieldEventID] = hex.EncodeToString(event[:])
	return detect.Match{RuleID: rule, Version: 1, Event: event, Row: row}
}

// windowStart là đầu một khoảng 5 phút đã qua hẳn, cách ranh giới giờ, để các mốc của bài không phụ thuộc giờ chạy.
func windowStart() time.Time { return time.Now().Add(-2 * time.Hour).Truncate(time.Hour).UTC() }

// live là jobs đã dựng trên một database có sẵn luật: đường tức thời của nó, kho tín hiệu và những cảnh báo đã được báo tin.
type live struct {
	admin    *pgxpool.Pool
	realtime *detect.Realtime
	lake     *lake

	mu      sync.Mutex
	told    []string // thực thể của từng cảnh báo được báo tin, theo thứ tự
	flagged []string // trong số đó, thực thể của những tin mang dấu "đếm thiếu"
	// during khác nil thì chạy trong giao dịch ghi cảnh báo, ngay trước COMMIT, để bài dựng cảnh hai bản jobs chen nhau.
	during func()
}

// liveJobs gieo các tệp luật files rồi dựng một jobs; sink nil là ghi thẳng vào lake.
func liveJobs(t *testing.T, sink func(*lake) detect.SignalSink, files ...string) *live {
	t.Helper()
	admin, cfg := database(t)
	seed(t, admin, files...)
	l := &live{admin: admin, lake: &lake{t: t}}
	l.realtime = l.instance(t, cfg, sink)
	return l
}

// instance dựng thêm một jobs trên cùng database, như bản thứ hai của một bản cài.
func (l *live) instance(t *testing.T, cfg detect.Config, sink func(*lake) detect.SignalSink) *detect.Realtime {
	t.Helper()
	cfg.Signals = l.lake
	if sink != nil {
		cfg.Signals = sink(l.lake)
	}
	cfg.Tell = func(_ context.Context, _ pgx.Tx, changed []alert.Alert) error {
		l.mu.Lock()
		for _, a := range changed {
			l.told = append(l.told, a.Entity[0].Value)
			if a.CountIncomplete {
				l.flagged = append(l.flagged, a.Entity[0].Value)
			}
		}
		during := l.during
		l.mu.Unlock()
		if during != nil {
			during()
		}
		return nil
	}
	svc, err := detect.New(t.Context(), cfg, slog.New(slog.DiscardHandler), prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("detect.New: %v", err)
	}
	t.Cleanup(func() { _ = svc.Close(context.WithoutCancel(t.Context())) })
	return svc.Realtime()
}

// apply đưa matches qua đường tức thời và đòi nó thành công.
func (l *live) apply(t *testing.T, matches ...detect.Match) detect.Applied {
	t.Helper()
	out, err := l.realtime.Apply(t.Context(), matches)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	return out
}

// summary là mỗi cảnh báo thành một dòng "thực thể số-sự-kiện số-khoảng-đã-nhập nguồn", xếp theo chữ.
func (l *live) summary(t *testing.T) []string {
	t.Helper()
	list, err := alert.NewStore(l.admin).List(t.Context(), contract.AllSources(), "", alert.Position{}, 100)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	out := []string{}
	for _, a := range list {
		out = append(out, fmt.Sprintf("%s %d %d %s", a.Entity[0].Value, a.EventCount, a.MergedWindows, strings.Join(a.SourceIDs, ",")))
	}
	slices.Sort(out)
	return out
}

// count trả kết quả của câu đếm sql.
func (l *live) count(t *testing.T, sql string) int {
	t.Helper()
	var n int
	if err := l.admin.QueryRow(t.Context(), sql).Scan(&n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}

// wantSummary so các cảnh báo với want.
func (l *live) wantSummary(t *testing.T, when string, want ...string) {
	t.Helper()
	if want == nil {
		want = []string{}
	}
	if diff := cmp.Diff(want, l.summary(t)); diff != "" {
		t.Errorf("%s (-muốn +nhận):\n%s", when, diff)
	}
}

// TestRealtime_ReplayCountsOnce_INV05: mỗi thực thể một cảnh báo với đúng số sự kiện; đưa lại đúng lô ấy (commit offset
// chưa kịp vào) không cộng thêm, không ghi thêm tín hiệu và không báo tin lần hai.
func TestRealtime_ReplayCountsOnce_INV05(t *testing.T) {
	t.Parallel()
	l := liveJobs(t, nil, liveYAML("hong"))
	at := windowStart()
	batch := []detect.Match{
		hit("hong", 1, "an", "web01", at), hit("hong", 2, "an", "web02", at.Add(time.Second)),
		hit("hong", 3, "binh", "web01", at.Add(2*time.Second)), hit("hong", 2, "an", "web02", at.Add(time.Second)),
	}
	l.apply(t, batch...)
	l.wantSummary(t, "lần đầu", "an 2 0 web01,web02", "binh 1 0 web01")
	l.apply(t, batch...)
	l.wantSummary(t, "đưa lại", "an 2 0 web01,web02", "binh 1 0 web01")
	if got := len(l.lake.signals()); got != 3 {
		t.Errorf("tín hiệu đã ghi vào kho = %d, muốn 3", got)
	}
	slices.Sort(l.told)
	if diff := cmp.Diff([]string{"an", "binh"}, l.told); diff != "" {
		t.Errorf("tin đã báo (-muốn +nhận):\n%s", diff)
	}
	if got := l.count(t, "SELECT matches FROM siem.rule_state WHERE rule_id = 'hong'"); got != 3 {
		t.Errorf("số khớp của luật = %d, muốn 3", got)
	}
}

// TestRealtime_DiesAfterSignals_INV05: kho đã nhận tín hiệu mà PostgreSQL chưa ghi (jobs chết giữa hai bước, hay hàng
// đợi đầy): không có cảnh báo hay dấu nào, và lần sau ghi lại đúng mã đó rồi mới có đúng một cảnh báo.
func TestRealtime_DiesAfterSignals_INV05(t *testing.T) {
	t.Parallel()
	for name, fail := range map[string]*detect.SinkError{
		"chết sau khi Kafka nhận": {Err: errors.New("killed")},
		"hàng đợi đầy":            {Full: true, Err: errors.New("events.norm is at 90%")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var once sync.Once
			l := liveJobs(t, func(store *lake) detect.SignalSink {
				return sinkFunc(func(ctx context.Context, signals []detect.Signal) error {
					var err error
					once.Do(func() { err = fail })
					if err != nil && fail.Full {
						return err // hàng đợi đầy thì không bản nào tới kho
					}
					return errors.Join(store.WriteSignals(ctx, signals), err)
				})
			}, liveYAML("hong"))
			at := windowStart()
			batch := []detect.Match{hit("hong", 1, "an", "web01", at), hit("hong", 2, "an", "web01", at)}
			_, err := l.realtime.Apply(t.Context(), batch)
			if _, ok := errors.AsType[*detect.SinkError](err); !ok {
				t.Fatalf("Apply = %v, muốn *SinkError", err)
			}
			l.wantSummary(t, "sau lần hỏng")
			if got := l.count(t, "SELECT count(*) FROM siem.rule_signals"); got != 0 {
				t.Errorf("dấu tín hiệu sau lần hỏng = %d, muốn 0", got)
			}
			l.apply(t, batch...)
			l.wantSummary(t, "lần sau", "an 2 0 web01")
			seen := map[ids.SignalID]bool{}
			for _, s := range l.lake.signals() {
				seen[s.ID] = true
			}
			if len(seen) != 2 {
				t.Errorf("số mã tín hiệu trong kho = %d, muốn 2 (ghi lại dùng đúng mã cũ)", len(seen))
			}
		})
	}
}

// TestRealtime_EmptyEntity: sự kiện không có giá trị nào ở trường thực thể thì mỗi sự kiện một cảnh báo, không dồn mọi
// sự kiện thiếu trường vào một (ADR-0036 mục 2).
func TestRealtime_EmptyEntity(t *testing.T) {
	t.Parallel()
	l := liveJobs(t, nil, liveYAML("hong"))
	at := windowStart()
	l.apply(t, hit("hong", 1, "", "web01", at), hit("hong", 2, "", "web01", at), hit("hong", 3, "", "web01", at))
	if got := l.count(t, "SELECT count(*) FROM siem.alerts WHERE event_count = 1 AND entity_fields = '{event_id}'"); got != 3 {
		t.Errorf("cảnh báo theo event_id = %d, muốn 3; %v", got, l.summary(t))
	}
	if got := l.count(t, "SELECT empty_entities FROM siem.rule_state WHERE rule_id = 'hong'"); got != 3 {
		t.Errorf("số khớp không nói được ai = %d, muốn 3", got)
	}
}

// TestRealtime_CountsAccumulate: số sự kiện cộng dồn qua các lô; khoảng mới trong thời gian nguội nhập vào cảnh báo cũ
// và được đếm một lần; sự kiện tới muộn rơi vào khoảng cũ vẫn được cộng mà không đếm thêm khoảng.
func TestRealtime_CountsAccumulate(t *testing.T) {
	t.Parallel()
	l := liveJobs(t, nil, liveYAML("hong"))
	first := windowStart()
	second := first.Add(5 * time.Minute)
	steps := []struct {
		when string
		at   time.Time
		n    int
		want string
	}{
		{"khoảng đầu", first.Add(time.Minute), 1, "an 1 0 web01"},
		{"cùng khoảng", first.Add(2 * time.Minute), 2, "an 2 0 web01"},
		{"khoảng sau, trong thời gian nguội", second, 3, "an 3 1 web01"},
		{"khoảng sau, lần nữa", second.Add(time.Minute), 4, "an 4 1 web01"},
		{"tới muộn vào khoảng đầu", first, 5, "an 5 1 web01"},
	}
	for _, step := range steps {
		l.apply(t, hit("hong", step.n, "an", "web01", step.at))
		l.wantSummary(t, step.when, step.want)
	}
}

// TestRealtime_ModeAtProcessingTime: chế độ lấy lúc xử lý: "chỉ ghi nhận" ra tín hiệu mà không cảnh báo, kể cả với tín
// hiệu matcher đã gửi lúc luật còn ở chế độ cảnh báo. Bản không có và luật đã gỡ thì đếm và bỏ qua.
func TestRealtime_ModeAtProcessingTime(t *testing.T) {
	t.Parallel()
	l := liveJobs(t, nil, liveYAML("ghi-nhan"), liveYAML("go-roi"), ruleYAML("theo-lich", 1))
	exec(t, l.admin, "UPDATE siem.rules SET mode = 'record' WHERE rule_id = 'ghi-nhan'")
	exec(t, l.admin, "UPDATE siem.rules SET removed_at = now() WHERE rule_id = 'go-roi'")
	at := windowStart()
	later := hit("ghi-nhan", 9, "an", "web01", at)
	later.Version = 7
	got := l.apply(t,
		hit("ghi-nhan", 1, "an", "web01", at), later,
		hit("go-roi", 2, "an", "web01", at),
		hit("theo-lich", 3, "an", "web01", at),
		hit("khong-co", 4, "an", "web01", at),
	)
	if diff := cmp.Diff(detect.Applied{Unknown: 3, Removed: 1}, got); diff != "" {
		t.Errorf("Applied (-muốn +nhận):\n%s", diff)
	}
	l.wantSummary(t, "không cảnh báo nào")
	if signals := l.lake.signals(); len(signals) != 1 || signals[0].RuleID != "ghi-nhan" {
		t.Errorf("tín hiệu = %+v, muốn đúng một của luật ghi-nhan", signals)
	}
}

// TestRealtime_Exception: ngoại lệ đánh dấu tín hiệu và chặn cảnh báo như ở luật theo lịch: thực thể chỉ có sự kiện bị
// chặn thì không cảnh báo; thực thể có cả hai thì cảnh báo đếm mọi sự kiện. Tắt ngoại lệ rồi đưa lại lô cũ kèm một sự
// kiện mới thì tín hiệu cũ được ghi lại là không còn bị chặn, nhưng chỉ sự kiện mới được đếm.
func TestRealtime_Exception(t *testing.T) {
	t.Parallel()
	l := liveJobs(t, nil, liveYAML("hong"))
	id, err := except(t, l.admin, detect.NewException{RuleID: "hong", Condition: "source_id=may-quet"})
	if err != nil {
		t.Fatalf("CreateException: %v", err)
	}
	at := windowStart()
	batch := []detect.Match{
		hit("hong", 1, "an", "may-quet", at), hit("hong", 2, "an", "may-quet", at),
		hit("hong", 3, "binh", "may-quet", at), hit("hong", 4, "binh", "web01", at),
	}
	l.apply(t, batch...)
	l.wantSummary(t, "sau ngoại lệ", "binh 2 0 may-quet,web01")
	if got := l.count(t, "SELECT count(*) FROM siem.rule_signals WHERE exception_id IS NOT NULL"); got != 3 {
		t.Errorf("tín hiệu bị chặn = %d, muốn 3", got)
	}
	if got := l.count(t, "SELECT hits FROM siem.exceptions"); got != 3 {
		t.Errorf("số lần ngoại lệ chặn = %d, muốn 3", got)
	}
	if _, err := disable(t, l.admin, id); err != nil {
		t.Fatalf("DisableException: %v", err)
	}
	l.apply(t, append(batch, hit("hong", 5, "binh", "web01", at))...)
	l.wantSummary(t, "đưa lại sau khi tắt ngoại lệ", "binh 3 0 may-quet,web01")
	if got := l.count(t, "SELECT count(*) FROM siem.rule_signals WHERE exception_id IS NULL AND revision = 2"); got != 3 {
		t.Errorf("tín hiệu được ghi lại là không bị chặn = %d, muốn 3", got)
	}
}

// TestRealtime_TwoInstances_INV05: hai jobs nhận cùng lúc các lô gối nhau (hai partition, hay một lần chia lại
// partition): mỗi thực thể vẫn một cảnh báo với đúng số sự kiện.
func TestRealtime_TwoInstances_INV05(t *testing.T) {
	t.Parallel()
	admin, cfg := database(t)
	seed(t, admin, liveYAML("hong"))
	l := &live{admin: admin, lake: &lake{t: t}}
	workers := []*detect.Realtime{l.instance(t, cfg, nil), l.instance(t, cfg, nil)}
	at := windowStart()
	const events, users, batch = 60, 3, 7
	var wg sync.WaitGroup
	for w, worker := range workers {
		wg.Go(func() {
			// Hai bản đi ngược chiều nhau trên cùng 60 sự kiện, nên chắc chắn gặp nhau ở giữa.
			for from := 0; from < events; from += batch {
				var matches []detect.Match
				for i := from; i < min(from+batch, events); i++ {
					n := i
					if w == 1 {
						n = events - 1 - i
					}
					matches = append(matches, hit("hong", n, fmt.Sprintf("u%d", n%users), "web01", at))
				}
				if _, err := worker.Apply(t.Context(), matches); err != nil {
					t.Errorf("Apply: %v", err)
					return
				}
			}
		})
	}
	wg.Wait()
	l.wantSummary(t, "sau hai bản", "u0 20 0 web01", "u1 20 0 web01", "u2 20 0 web01")
}
