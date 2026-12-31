//go:build integration

package detect_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Seam: việc first-seen chạy trên PostgreSQL (role siem_app) và ClickHouse (tài khoản siem_lookup_writer) thật của lab.
// Bài ghi sự kiện vào events rồi gọi Run như vòng việc nền gọi, và đọc bảng first_seen.

// seenLab là một lần cài đặt cho bài: database PostgreSQL mới, database ClickHouse mới, và việc first-seen nối vào chúng.
type seenLab struct {
	db    string // database ClickHouse
	pg    *pgxpool.Pool
	table *storage.SeenTable
}

// newSeenLab dựng hai database.
func newSeenLab(t *testing.T) seenLab {
	t.Helper()
	_, cfg := database(t)
	db := chtest.Database(t)
	lookups, err := storage.OpenLookups(chtest.Config(db, "siem_lookup_writer"),
		storage.LookupSource{User: "siem_lookup_source", Password: chtest.Password})
	if err != nil {
		t.Fatalf("OpenLookups: %v", err)
	}
	t.Cleanup(func() { _ = lookups.Close() })
	return seenLab{db: db, pg: connect(t, cfg.PostgresDSN), table: lookups.Seen()}
}

// job dựng một việc first-seen mới trên store (nil là bảng thật) với trần cfg đặt, cùng registry của số đo.
func (l seenLab) job(t *testing.T, store detect.SeenStore, cfg detect.FirstSeenConfig) (*detect.FirstSeen, *prometheus.Registry) {
	t.Helper()
	reg := prometheus.NewRegistry()
	cfg.DB, cfg.Metrics, cfg.Log = l.pg, reg, slog.New(slog.DiscardHandler)
	cfg.Store = store
	if store == nil {
		cfg.Store = l.table
	}
	f, err := detect.NewFirstSeen(cfg)
	if err != nil {
		t.Fatalf("NewFirstSeen: %v", err)
	}
	return f, reg
}

// commit chạy f trong một giao dịch của pool, như lease.Held.Tx khi quyền còn.
func (l seenLab) commit(ctx context.Context, f func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, l.pg, f)
}

// run chạy việc first-seen tới khi nó không còn đòi chạy tiếp ngay.
func (l seenLab) run(t *testing.T, f *detect.FirstSeen) lease.Outcome {
	t.Helper()
	for range 100 {
		out, err := f.Run(t.Context(), l.commit)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !out.Again {
			return out
		}
	}
	t.Fatal("việc gom đòi chạy tiếp mãi")
	return lease.Outcome{}
}

// seenEvent là một sự kiện của bài: khoá nào rỗng thì sự kiện không có khoá đó.
type seenEvent struct {
	received, at      time.Time // received zero: bây giờ; at (giờ trong log) zero: bằng received
	ingested          time.Time // giờ vào kho (ingest_time); zero: bây giờ
	user, src, domain string
	class             int // class_uid; 0: không có lớp
}

// insert ghi sự kiện vào events bằng tài khoản quản trị; ingest_time do ClickHouse đóng dấu.
func (l seenLab) insert(t *testing.T, events ...seenEvent) {
	t.Helper()
	rows := make([]string, len(events))
	stamp := func(at time.Time) string { return "'" + at.UTC().Format("2006-01-02 15:04:05.000") + "'" }
	for i, e := range events {
		received, at := "now64(3)", "now64(3)"
		if !e.received.IsZero() {
			received, at = stamp(e.received), stamp(e.received)
		}
		if !e.at.IsZero() {
			at = stamp(e.at)
		}
		src := e.src
		if src == "" {
			src = "::"
		}
		ingested := "now64(3)"
		if !e.ingested.IsZero() {
			ingested = stamp(e.ingested)
		}
		id := uuid.New()
		rows[i] = fmt.Sprintf("(unhex('%x'), 'web', %s, %s, %s, now() + INTERVAL 3 DAY, '%s', toIPv6('%s'), '%s', %d)",
			id[:], at, received, ingested, e.user, src, e.domain, e.class)
	}
	testkit.ClickHouseExec(t, "INSERT INTO "+l.db+".events (event_id, source_id, time, received_at, ingest_time, expires_at, "+
		"user_name, src_ip, dns_query, class_uid) VALUES "+strings.Join(rows, ", "))
}

// table đọc bảng first_seen đã gộp theo khoá, bỏ dòng mốc: mỗi dòng "kind key first last" theo giờ mili giây.
func (l seenLab) read(t *testing.T) []string {
	t.Helper()
	out := testkit.ClickHouseExec(t, "SELECT kind, key, toUnixTimestamp64Milli(min(first_seen)), "+
		"toUnixTimestamp64Milli(max(last_seen)) FROM "+l.db+".first_seen WHERE kind NOT IN ('_since', '_gap') "+
		"GROUP BY kind, key ORDER BY kind, key FORMAT TabSeparated")
	var rows []string
	for line := range strings.Lines(out) {
		rows = append(rows, strings.ReplaceAll(strings.TrimRight(line, "\n"), "\t", " "))
	}
	return rows
}

// mark trả first_seen (mili giây) của dòng mốc (kind, key); 0 khi chưa có.
func (l seenLab) mark(t *testing.T, kind, key string) int64 {
	t.Helper()
	out := testkit.ClickHouseExec(t, fmt.Sprintf("SELECT toUnixTimestamp64Milli(min(first_seen)) FROM %s.first_seen "+
		"WHERE kind = '%s' AND key = '%s' HAVING count() > 0 FORMAT TabSeparated", l.db, kind, key))
	var ms int64
	_, _ = fmt.Sscan(out, &ms)
	return ms
}

// ago trả giờ cách bây giờ d, cắt về mili giây như kho giữ.
func ago(d time.Duration) time.Time { return time.Now().Add(-d).UTC().Truncate(time.Millisecond) }

// domainRow là dòng của bảng cho một tên miền thấy từ first tới last.
func domainRow(name string, first, last time.Time) string {
	return fmt.Sprintf("domain %s %d %d", name, first.UnixMilli(), last.UnixMilli())
}

// TestFirstSeen_Recompute_INV08: gom lại đúng quãng đã gom không đổi số nào của bảng, kể cả khi mốc bị đặt lại và mọi
// thứ được gom từ đầu.
func TestFirstSeen_Recompute_INV08(t *testing.T) {
	t.Parallel()
	l := newSeenLab(t)
	early, late := ago(3*time.Hour), ago(2*time.Hour)
	l.insert(t,
		seenEvent{received: early, domain: "a.example"}, seenEvent{received: late, domain: "a.example"},
		seenEvent{received: late, domain: "b.example"}, seenEvent{received: early, user: "root", src: "10.1.1.1"})
	f, _ := l.job(t, nil, detect.FirstSeenConfig{})
	l.run(t, f)
	want := []string{
		domainRow("a.example", early, late), domainRow("b.example", late, late),
		fmt.Sprintf("user_ip root\x1f::ffff:10.1.1.1 %d %d", early.UnixMilli(), early.UnixMilli()),
	}
	if diff := cmp.Diff(want, l.read(t)); diff != "" {
		t.Fatalf("lần gom đầu (-muốn +nhận):\n%s", diff)
	}
	ready := l.mark(t, "_since", "_ready")
	if ready == 0 {
		t.Fatal("gom bù xong mà không có _since/_ready")
	}

	// Lượt sau gom lại phần chồng hai phút; rồi xoá mốc ở PostgreSQL để mọi thứ được gom lại từ đầu.
	l.run(t, f)
	if _, err := l.pg.Exec(t.Context(), "DELETE FROM siem.seen_state"); err != nil {
		t.Fatalf("xoá mốc: %v", err)
	}
	l.run(t, f)
	if diff := cmp.Diff(want, l.read(t)); diff != "" {
		t.Errorf("gom lại đổi số (-muốn +nhận):\n%s", diff)
	}
	if got := l.mark(t, "_since", "_ready"); got != ready {
		t.Errorf("_since/_ready dời từ %d sang %d", ready, got)
	}
}

// TestFirstSeen_ReceiveTime: mốc tính theo giờ nhận, không theo giờ ghi trong log: log ghi giờ của hai ngày trước mà mới
// nhận thì khoá mới được thấy từ lúc nhận. _since của loại là giờ nhận sớm nhất có khoá loại đó.
func TestFirstSeen_ReceiveTime(t *testing.T) {
	t.Parallel()
	l := newSeenLab(t)
	received := ago(time.Hour)
	l.insert(t, seenEvent{received: received, at: received.Add(-48 * time.Hour), domain: "old-clock.example"})
	f, _ := l.job(t, nil, detect.FirstSeenConfig{})
	l.run(t, f)
	if diff := cmp.Diff([]string{domainRow("old-clock.example", received, received)}, l.read(t)); diff != "" {
		t.Errorf("(-muốn +nhận):\n%s", diff)
	}
	if got := l.mark(t, "_since", "domain"); got != received.UnixMilli() {
		t.Errorf("_since/domain = %d, muốn %d", got, received.UnixMilli())
	}
	if got := l.mark(t, "_since", "user_ip"); got != 0 {
		t.Errorf("_since/user_ip = %d, muốn chưa có: chưa sự kiện nào có cặp", got)
	}
}

// Sự kiện tới sau khi việc gom đã bắt đầu đi qua đường gom sự kiện mới (theo ingest_time), không qua gom bù.
func TestFirstSeen_GathersNewEvents(t *testing.T) {
	t.Parallel()
	l := newSeenLab(t)
	f, reg := l.job(t, nil, detect.FirstSeenConfig{})
	l.run(t, f) // kho rỗng: bắt đầu gom, gom bù xong ngay
	l.insert(t, seenEvent{domain: "new.example"})
	l.run(t, f)
	got := l.read(t)
	if len(got) != 1 || !strings.HasPrefix(got[0], "domain new.example ") {
		t.Errorf("bảng = %v, muốn đúng tên miền mới", got)
	}
	if runs := metricValues(t, reg, "siem_first_seen_runs_total"); runs["ok"] < 2 {
		t.Errorf("siem_first_seen_runs_total = %v", runs)
	}
}

// TestFirstSeen_SplitsLargeSlice: lát có nhiều khoá hơn trần một lần ghi được chia đôi tới khi ghi đủ mọi khoá; dồn vào
// một thời điểm thì chia tới sàn rồi nhận phần đã cắt và đếm.
func TestFirstSeen_SplitsLargeSlice(t *testing.T) {
	t.Parallel()
	t.Run("rải trong một giờ", func(t *testing.T) {
		t.Parallel()
		l := newSeenLab(t)
		base := ago(50 * time.Minute)
		var events []seenEvent
		var want []string
		for i := range 8 {
			at := base.Add(time.Duration(i) * 5 * time.Minute)
			name := fmt.Sprintf("d%d.example", i)
			events = append(events, seenEvent{received: at, domain: name})
			want = append(want, domainRow(name, at, at))
		}
		l.insert(t, events...)
		f, reg := l.job(t, nil, detect.FirstSeenConfig{SliceKeys: 3})
		l.run(t, f)
		if diff := cmp.Diff(want, l.read(t)); diff != "" {
			t.Errorf("(-muốn +nhận):\n%s", diff)
		}
		if got := metricValues(t, reg, "siem_first_seen_truncated_total"); got[""] != 0 {
			t.Errorf("đếm cắt = %v, muốn 0", got)
		}
	})
	t.Run("dồn một thời điểm", func(t *testing.T) {
		t.Parallel()
		l := newSeenLab(t)
		at := ago(time.Minute)
		var events []seenEvent
		for i := range 8 {
			events = append(events, seenEvent{received: at, domain: fmt.Sprintf("d%d.example", i)})
		}
		l.insert(t, events...)
		f, reg := l.job(t, nil, detect.FirstSeenConfig{SliceKeys: 3})
		l.run(t, f)
		if got := l.read(t); len(got) != 3 {
			t.Errorf("bảng = %v, muốn đúng 3 khoá", got)
		}
		if got := metricValues(t, reg, "siem_first_seen_truncated_total"); got[""] != 1 {
			t.Errorf("đếm cắt = %v, muốn 1", got)
		}
	})
}

// TestFirstSeen_Restored: bảng ở ClickHouse mất (như sau khi khôi phục từ bản lưu) mà mốc ở PostgreSQL còn, thì việc gom
// làm lại từ đầu và dựng lại lịch sử từ events. Sự kiện vào kho từ một giờ trước, ngoài phần gom chồng hai phút của đường
// gom sự kiện mới, nên chỉ gom lại từ đầu mới đưa nó về bảng được.
func TestFirstSeen_Restored(t *testing.T) {
	t.Parallel()
	l := newSeenLab(t)
	at := ago(time.Hour)
	l.insert(t, seenEvent{received: at, ingested: at, domain: "kept.example"})
	f, _ := l.job(t, nil, detect.FirstSeenConfig{})
	l.run(t, f)
	testkit.ClickHouseExec(t, "TRUNCATE TABLE "+l.db+".first_seen SYNC")
	l.run(t, f)
	if diff := cmp.Diff([]string{domainRow("kept.example", at, at)}, l.read(t)); diff != "" {
		t.Errorf("sau khi mất bảng (-muốn +nhận):\n%s", diff)
	}
	if l.mark(t, "_since", "_init") == 0 || l.mark(t, "_since", "_ready") == 0 {
		t.Error("thiếu dòng mốc sau khi gom lại")
	}

	// Sự kiện nạp lại từ bản lưu có giờ nhận cũ mà vào kho bây giờ: đường gom sự kiện mới đưa nó vào với giờ nhận cũ, nên
	// lịch sử lùi theo nó.
	restored := ago(72 * time.Hour)
	l.insert(t, seenEvent{received: restored, domain: "restored.example"})
	l.run(t, f)
	want := []string{domainRow("kept.example", at, at), domainRow("restored.example", restored, restored)}
	if diff := cmp.Diff(want, l.read(t)); diff != "" {
		t.Errorf("sau khi nạp lại (-muốn +nhận):\n%s", diff)
	}
	if got := l.mark(t, "_since", "domain"); got != restored.UnixMilli() {
		t.Errorf("_since/domain = %d, muốn %d", got, restored.UnixMilli())
	}
}

// wipeAfterKeys là bảng thật, trừ việc bảng bị xoá ngay sau câu ghi khoá đầu tiên khi wipe còn đặt: dựng cảnh mất bảng
// khi một lượt đang chạy, tức lượt đó còn ghi tiếp dòng mốc cuối lượt.
type wipeAfterKeys struct {
	*storage.SeenTable
	wipe func() // nil: không xoá
}

// GatherKeys ghi khoá thật rồi xoá bảng một lần.
func (w *wipeAfterKeys) GatherKeys(ctx context.Context, slice query.SeenSlice) (uint64, error) {
	written, err := w.SeenTable.GatherKeys(ctx, slice)
	if wipe := w.wipe; err == nil && wipe != nil {
		w.wipe = nil
		wipe()
	}
	return written, err
}

// Bảng mất giữa một lượt đang gom: dòng mốc cuối lượt không được ghi vào bảng rỗng, nên lượt sau vẫn thấy mất và gom lại
// cả lịch sử.
func TestFirstSeen_LostMidRun(t *testing.T) {
	t.Parallel()
	l := newSeenLab(t)
	at := ago(time.Hour)
	l.insert(t, seenEvent{received: at, ingested: at, domain: "kept.example"})
	store := &wipeAfterKeys{SeenTable: l.table}
	f, _ := l.job(t, store, detect.FirstSeenConfig{})
	l.run(t, f)

	l.insert(t, seenEvent{domain: "new.example"}) // để lượt sau có khoá mà ghi
	store.wipe = func() { testkit.ClickHouseExec(t, "TRUNCATE TABLE "+l.db+".first_seen SYNC") }
	l.run(t, f)
	if store.wipe != nil {
		t.Fatal("bảng chưa bị xoá giữa lượt")
	}
	if got := l.mark(t, "_since", "_init"); got != 0 {
		t.Fatalf("lượt đang chạy dựng lại _init (%d) trong bảng vừa mất", got)
	}
	if got := l.mark(t, "_since", "_ready"); got != 0 {
		t.Fatalf("lượt đang chạy dựng lại _ready (%d) trong bảng vừa mất", got)
	}

	l.run(t, f)
	got := strings.Join(l.read(t), "\n")
	if !strings.Contains(got, "kept.example") || !strings.Contains(got, "new.example") {
		t.Errorf("sau khi gom lại bảng = %q, muốn đủ hai tên miền", got)
	}
	if l.mark(t, "_since", "_init") == 0 || l.mark(t, "_since", "_ready") == 0 {
		t.Error("thiếu dòng mốc sau khi gom lại")
	}
}

// failSince là bảng thật, trừ câu ghi _since lỗi khi fail còn đặt: dựng đúng chỗ hỏng giữa hai câu gom.
type failSince struct {
	*storage.SeenTable
	fail bool
}

// GatherSince lỗi khi fail, không thì ghi thật.
func (f *failSince) GatherSince(ctx context.Context, slice query.SeenSlice) error {
	if f.fail {
		return errors.New("store unavailable")
	}
	return f.SeenTable.GatherSince(ctx, slice)
}

// Câu ghi _since lỗi sau khi khoá đã ghi: lượt đó lỗi và mốc không qua lát, lượt sau gom lại đúng lát đó và số trong bảng
// không đổi (INV-08). Chừng nào _since chưa ghi thì lịch sử chưa được coi là bắt đầu.
func TestFirstSeen_FailsBetweenStatements(t *testing.T) {
	t.Parallel()
	l := newSeenLab(t)
	at := ago(time.Hour)
	l.insert(t, seenEvent{received: at, domain: "a.example"})
	store := &failSince{SeenTable: l.table, fail: true}
	f, reg := l.job(t, store, detect.FirstSeenConfig{})
	if _, err := f.Run(t.Context(), l.commit); err == nil {
		t.Fatal("Run không lỗi dù câu _since lỗi")
	}
	var before time.Time
	var done bool
	if err := l.pg.QueryRow(t.Context(), "SELECT backfill_before, backfill_done FROM siem.seen_state").Scan(&before, &done); err != nil {
		t.Fatalf("đọc mốc: %v", err)
	}
	if done || !before.After(at) {
		t.Errorf("mốc gom bù qua lát chưa xong: %v, done=%v", before, done)
	}
	if got := l.mark(t, "_since", "domain"); got != 0 {
		t.Errorf("_since/domain = %d trước khi câu _since chạy được", got)
	}

	store.fail = false
	l.run(t, f)
	if diff := cmp.Diff([]string{domainRow("a.example", at, at)}, l.read(t)); diff != "" {
		t.Errorf("(-muốn +nhận):\n%s", diff)
	}
	if runs := metricValues(t, reg, "siem_first_seen_runs_total"); runs["error"] != 1 || runs["ok"] == 0 {
		t.Errorf("siem_first_seen_runs_total = %v", runs)
	}
}

// Loại vượt trần số khoá thôi được ghi khoá mới, có dòng _gap và sự cố first-seen-full; các loại khác vẫn được ghi.
func TestFirstSeen_FullKind_T91(t *testing.T) {
	t.Parallel()
	l := newSeenLab(t)
	l.insert(t, seenEvent{received: ago(time.Hour), domain: "a.example"}, seenEvent{received: ago(time.Hour), domain: "b.example"})
	f, _ := l.job(t, nil, detect.FirstSeenConfig{MaxKeys: 1})
	l.run(t, f) // lúc đếm bảng còn rỗng, nên lượt này ghi đủ hai tên miền
	// Gọi Run ngoài vòng việc nền thì không có báo cáo cũ, nên lượt sau đếm lại và thấy domain đã quá trần.
	l.insert(t, seenEvent{domain: "c.example", user: "root", src: "10.1.1.1"})
	out := l.run(t, f)
	if len(out.Problems) != 1 || out.Problems[0].Key != "first-seen-full" || !strings.Contains(out.Problems[0].Text, "domain") {
		t.Fatalf("sự cố = %+v, muốn first-seen-full của domain", out.Problems)
	}
	got := strings.Join(l.read(t), "\n")
	if strings.Contains(got, "c.example") || !strings.Contains(got, "user_ip root") {
		t.Errorf("bảng sau khi đầy:\n%s", got)
	}
	if l.mark(t, "_gap", "domain") == 0 {
		t.Error("không có dòng _gap/domain")
	}
}

// Chạy qua vòng việc nền thật: báo cáo vào job_state.detail, số đo đọc từ báo cáo đó, và số khoá chỉ đếm lại sau một giờ.
func TestFirstSeen_Runner(t *testing.T) {
	t.Parallel()
	l := newSeenLab(t)
	l.insert(t, seenEvent{received: ago(time.Hour), domain: "a.example"})
	f, reg := l.job(t, nil, detect.FirstSeenConfig{})
	runner, err := lease.NewRunner(lease.RunnerConfig{
		DB: l.pg, Owner: "test", Jobs: []lease.Job{f.Job()}, Log: slog.New(slog.DiscardHandler),
	}, reg)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()
	eventually(t, "báo cáo của first-seen có mốc và số đo", func() bool {
		status, err := lease.ReadStatus(t.Context(), l.pg, detect.FirstSeenJobName)
		if err != nil {
			return false
		}
		report, ok := lease.ReportOf[detect.FirstSeenReport](status)
		return ok && report.BackfillDone && !report.Mark.IsZero() && !report.CountedAt.IsZero() &&
			metricValues(t, reg, "siem_first_seen_lag_seconds")[""] > 0 // Observe đã đọc báo cáo
	})
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
}

// Mốc gom đứng quá 15 phút thì việc rule-check mở sự cố first-seen-stalled, dù việc gom không ghi được gì.
func TestFirstSeen_StalledIssue(t *testing.T) {
	t.Parallel()
	l := newSeenLab(t)
	check := detect.CheckJob(l.pg, slog.New(slog.DiscardHandler), nil)
	problems := func() []string {
		t.Helper()
		out, err := check.Run(t.Context(), nil)
		if err != nil {
			t.Fatalf("rule-check: %v", err)
		}
		var keys []string
		for _, p := range out.Problems {
			keys = append(keys, p.Key)
		}
		return keys
	}
	stale := func(age string) {
		t.Helper()
		_, err := l.pg.Exec(t.Context(), "INSERT INTO siem.seen_state (started_at, live_mark, backfill_before) "+
			"VALUES (now(), now() - $1::interval, now()) ON CONFLICT (only_row) DO UPDATE SET live_mark = excluded.live_mark", age)
		if err != nil {
			t.Fatalf("đặt mốc: %v", err)
		}
	}
	if got := problems(); got != nil {
		t.Errorf("chưa gom bao giờ mà có sự cố %v", got)
	}
	stale("10 minutes")
	if got := problems(); got != nil {
		t.Errorf("đứng 10 phút mà đã có sự cố %v", got)
	}
	stale("20 minutes")
	if diff := cmp.Diff([]string{"first-seen-stalled"}, problems()); diff != "" {
		t.Errorf("đứng 20 phút (-muốn +nhận):\n%s", diff)
	}
}
