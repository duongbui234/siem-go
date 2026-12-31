//go:build integration

package detect_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// lake là nơi ghi tín hiệu của bài. Nó nhớ mọi tín hiệu được giao và, khi có db, ghi mỗi tín hiệu thành một dòng events
// như event-sink sẽ ghi, để lần chạy sau của luật nhìn thấy đúng thứ nó thấy ở bản thật.
type lake struct {
	t    *testing.T
	db   string // rỗng: chỉ nhớ, không ghi kho
	down atomic.Bool

	mu  sync.Mutex
	got []detect.Signal
}

// WriteSignals cài detect.SignalSink.
func (l *lake) WriteSignals(_ context.Context, signals []detect.Signal) error {
	if l.down.Load() {
		return &detect.SinkError{Err: errors.New("kafka does not answer")}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.got = append(l.got, signals...)
	if l.db == "" {
		return nil
	}
	for _, s := range signals {
		// Goroutine của luật, không phải của bài: báo lỗi bằng Errorf.
		if err := testkit.ClickHouseTry(fmt.Sprintf("INSERT INTO %s.events (event_id, source_id, source_auth, origin_source_ids, time, received_at, "+
			"expires_at, class_uid, status_id, src_ip) VALUES (unhex('%x'), 'findings', 'internal', ['bastion'], '%s', now64(3), "+
			"now() + INTERVAL 3 DAY, 2004, 1, toIPv6('%s'))", l.db, s.ID[:], s.WindowStart.UTC().Format("2006-01-02 15:04:05.000"),
			s.Entity[0].Value)); err != nil {
			l.t.Errorf("ghi tín hiệu vào kho: %v", err)
		}
	}
	return nil
}

// signals trả mọi tín hiệu đã nhận.
func (l *lake) signals() []detect.Signal {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.got)
}

// dieOnce là kho trạng thái mà lần ghi đầu tiên có tín hiệu "chết" trước khi tới PostgreSQL: đúng cảnh jobs bị giết sau
// khi Kafka đã xác nhận.
type dieOnce struct {
	detect.StateStore
	died atomic.Bool
}

// Commit bỏ lần ghi đầu có tín hiệu, sau đó ghi thật.
func (d *dieOnce) Commit(ctx context.Context, l detect.Lease, res detect.Result, next time.Duration) (detect.Written, bool, error) {
	if len(res.Signals) > 0 && d.died.CompareAndSwap(false, true) {
		return detect.Written{}, false, context.DeadlineExceeded // lỗi tạm thời: thử lại sau một chu kỳ
	}
	return d.StateStore.Commit(ctx, l, res, next)
}

// Tín hiệu đã vào Kafka mà mốc chưa dời: lần sau tính lại, ghi đúng mã và phiên bản đó, và vẫn chỉ một cảnh báo
// (INV-05). Cửa sổ mặc định gối nhau nên hai sự kiện cùng giờ nằm trong hai cửa sổ: mỗi lần chạy ghi hai tín hiệu.
func TestRule_KillBetweenSignalAndCommit_INV05(t *testing.T) {
	t.Parallel()
	admin, cfg, db := ruleLab(t)
	pool := connect(t, cfg.PostgresDSN)
	store := &dieOnce{StateStore: detect.NewPostgresState(pool, cfg.Install.ID, nil)}
	sink := &lake{t: t}
	scheduler := detect.NewScheduler(detect.SchedulerConfig{
		Load: everySecond(detect.NewLoader(pool).Load), Store: store, Owner: "a", Signals: sink, Log: slog.New(slog.DiscardHandler),
		Evaluator: detect.NewEvaluator(reader(t, chtest.Config(db, "siem_reader"))),
	})
	now := time.Now().Truncate(time.Second)
	insertLogins(t, db, login{at: now, src: "10.6.6.6"}, login{at: now, src: "10.6.6.6"})
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		if err := scheduler.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("Run: %v", err)
		}
	}()
	t.Cleanup(func() { cancel(); <-stopped })

	waitAlerts(t, admin, map[string]int64{"10.6.6.6": 2})
	got := sink.signals()
	if !store.died.Load() || len(got) != 4 {
		t.Fatalf("đã chết = %v, %d lần ghi tín hiệu; muốn hai lần trước khi chết và hai lần chạy lại", store.died.Load(), len(got))
	}
	for i := range 2 {
		if got[i].ID != got[i+2].ID || got[i].Revision != 1 || got[i+2].Revision != 1 {
			t.Errorf("tín hiệu = %+v rồi %+v, muốn cùng mã, cùng phiên bản 1", got[i], got[i+2])
		}
	}
	var rows int
	if err := admin.QueryRow(t.Context(), `SELECT count(*) FROM siem.rule_signals WHERE revision = 1 AND written = 2`).Scan(&rows); err != nil || rows != 2 {
		t.Errorf("rule_signals có %d dòng khớp (%v), muốn 2", rows, err)
	}
}

// Luật khớp mọi thứ cũng không đọc tín hiệu của chính nó: chạy hơn mười lần mà số đếm của cảnh báo chỉ lớn theo log
// (INV-05). Tín hiệu mang cùng địa chỉ với log, nên nếu luật đọc nó thì số đếm lớn thêm.
func TestRule_IgnoresFindings_INV05(t *testing.T) {
	t.Parallel()
	admin, cfg := database(t)
	seed(t, admin, `id: moi-thu
version: 1
name: Mọi thứ
severity: low
mode: alert
every: 1m
window: 5m
entity: [src_endpoint.ip]
query: "* | stats count() as n by src_endpoint.ip | where n >= 1"
`)
	db := chtest.Database(t)
	sink := &lake{t: t, db: db}
	cfg.WrapLoad, cfg.Signals = everySecond, sink
	cfg.Events = reader(t, chtest.Config(db, "siem_reader"))
	at := time.Now().Truncate(5 * time.Minute)
	insertLogins(t, db, login{at: at, src: "10.7.7.7"}, login{at: at.Add(time.Millisecond), src: "10.7.7.7"})
	reg := prometheus.NewRegistry()
	start(t, cfg, reg)
	waitAlerts(t, admin, map[string]int64{"10.7.7.7": 2})

	// Vòng lập lịch có nhịp 5 giây, nên mười lần chạy lâu hơn hạn chờ chung của eventually.
	ran := func() float64 { return metricValues(t, reg, "siem_detect_runs_total")["ok,moi-thu"] }
	for from, deadline := ran(), time.Now().Add(90*time.Second); ran() < from+10; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("luật mới chạy thêm %v lần sau 90 giây, muốn 10", ran()-from)
		}
	}
	// Hai log đầu vẫn nằm trong khoảng nhìn lại nên cửa sổ được tính lại ở các lượt đó, lúc tín hiệu đã ở trong kho. Phải
	// kiểm ở đây: sau log thứ ba thì số 3 cũng là thứ "2 log và 1 tín hiệu" cho ra, nên không phân biệt được.
	if got, want := alerts(t, admin), map[string]int64{"10.7.7.7": 2}; !cmp.Equal(got, want) {
		t.Fatalf("sau mười lượt, cảnh báo = %v, muốn %v: luật đã đếm tín hiệu của chính nó", got, want)
	}
	insertLogins(t, db, login{at: at.Add(2 * time.Millisecond), src: "10.7.7.7"}) // buộc tính lại đúng cửa sổ đó
	waitAlerts(t, admin, map[string]int64{"10.7.7.7": 3})
	// Mỗi cửa sổ gối một tín hiệu.
	got := sink.signals()
	if len(got) != 2 || got[0].ID == got[1].ID {
		t.Fatalf("tín hiệu = %+v, muốn đúng hai, của hai cửa sổ (số đếm chưa gấp đôi)", got)
	}
	for _, s := range got {
		if !slices.Equal(s.Origin, []string{"bastion"}) {
			t.Errorf("tín hiệu = %+v, muốn nguồn gốc bastion", s)
		}
	}
}

// Kafka không nhận tín hiệu thì mốc đứng yên, sức khoẻ của luật nói vì sao và không cảnh báo nào được ghi; Kafka sống lại
// thì luật bù đủ (INV-06).
func TestRule_SignalsBlocked_INV06(t *testing.T) {
	t.Parallel()
	admin, cfg, db := ruleLab(t)
	cfg.Events = reader(t, chtest.Config(db, "siem_reader"))
	sink := &lake{t: t}
	sink.down.Store(true)
	cfg.Signals = sink
	now := time.Now().Truncate(time.Second)
	insertLogins(t, db, login{at: now, src: "10.8.8.8"}, login{at: now, src: "10.8.8.8"})
	start(t, cfg, prometheus.NewRegistry())

	// state đọc loại lỗi đang ghi và mốc của luật.
	state := func() (lastError string, mark time.Time) {
		err := admin.QueryRow(t.Context(), `SELECT coalesce(last_error, ''), covered_until FROM siem.rule_state`).Scan(&lastError, &mark)
		if err != nil {
			return "", time.Time{}
		}
		return lastError, mark
	}
	eventually(t, "lý do được ghi", func() bool { e, _ := state(); return e == "kafka-unavailable" })
	_, mark := state()
	// lastRun đọc lúc lần chạy gần nhất kết thúc, hỏng hay được.
	lastRun := func() (at time.Time) {
		if err := admin.QueryRow(t.Context(), `SELECT last_run_at FROM siem.rule_state`).Scan(&at); err != nil {
			return time.Time{}
		}
		return at
	}
	// Chờ hai lần thử nữa thật sự xảy ra, thay vì ngủ một quãng rồi đoán là chúng đã chạy.
	for range 2 {
		before := lastRun()
		eventually(t, "thêm một lần thử", func() bool { return lastRun().After(before) })
	}
	if _, again := state(); !again.Equal(mark) || len(alerts(t, admin)) != 0 {
		t.Fatalf("Kafka chết mà mốc đi từ %v tới %v, cảnh báo %v", mark, again, alerts(t, admin))
	}

	sink.down.Store(false)
	waitAlerts(t, admin, map[string]int64{"10.8.8.8": 2})
	if got := sink.signals(); len(got) != 2 || got[0].Count != 2 || got[1].Count != 2 {
		t.Errorf("tín hiệu = %+v, muốn đúng hai cửa sổ gối, mỗi cái 2 sự kiện", got)
	}
}

// Một cửa sổ đang mở được tính nhiều lần nhưng tín hiệu chỉ được ghi lại khi số đếm gấp đôi lần ghi trước; dòng nhớ của
// cửa sổ quá 32 ngày được dọn, còn dòng trong 30 ngày mà dò lùi nhìn lại thì giữ nguyên (ADR-0062).
func TestSignals_RewriteWhenDoubled(t *testing.T) {
	t.Parallel()
	admin, cfg := database(t)
	store := detect.NewPostgresState(connect(t, cfg.PostgresDSN), cfg.Install.ID, nil)
	l := mustAcquire(t, store, "a")
	until := l.Mark.Add(time.Minute)

	// step tính lại cửa sổ với count sự kiện, ghi như một lần chạy, và trả phiên bản đã giao cho kho (0: không ghi lại).
	step := func(count int64) (revision int32, created int) {
		t.Helper()
		res := outcome("45.9.1.2", count, until)
		res.Gaps = nil
		pending, err := store.PendingSignals(t.Context(), res.Firings, nil)
		if err != nil {
			t.Fatalf("PendingSignals: %v", err)
		}
		res.Signals = pending
		written, held, err := store.Commit(t.Context(), l, res, 0)
		if err != nil || !held {
			t.Fatalf("Commit = %v, %v", held, err)
		}
		l = mustAcquire(t, store, "a")
		until = until.Add(time.Millisecond)
		if len(pending) == 0 {
			return 0, written.Signals
		}
		return pending[0].Revision, written.Signals
	}
	for _, tt := range []struct {
		count    int64
		revision int32
		created  int
	}{{3, 1, 1}, {5, 0, 0}, {6, 2, 0}, {11, 0, 0}, {12, 3, 0}} {
		if revision, created := step(tt.count); revision != tt.revision || created != tt.created {
			t.Errorf("số đếm %d: phiên bản %d, %d tín hiệu mới; muốn %d, %d", tt.count, revision, created, tt.revision, tt.created)
		}
	}

	// clean chạy việc dọn rồi đếm dấu còn lại.
	clean := func() (rows int) {
		t.Helper()
		if _, err := detect.CheckJob(connect(t, cfg.PostgresDSN), slog.New(slog.DiscardHandler), nil).Run(t.Context(), nil); err != nil {
			t.Fatalf("CheckJob: %v", err)
		}
		if err := admin.QueryRow(t.Context(), `SELECT count(*) FROM siem.rule_signals`).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	// Khoảng đã cũ mà dấu mới ghi là sự kiện tới muộn của luật tức thời: dấu còn phải giữ, để đọc lại lô đó không cộng
	// thêm vào cảnh báo (INV-05).
	exec(t, admin, `UPDATE siem.rule_signals SET window_end = now() - interval '33 days'`)
	if rows := clean(); rows == 0 {
		t.Error("dấu vừa ghi bị dọn chỉ vì khoảng của nó đã cũ")
	}
	exec(t, admin, `UPDATE siem.rule_signals SET created_at = now() - interval '31 days'`)
	if rows := clean(); rows == 0 {
		t.Error("dấu còn trong tầm dò lùi đã bị dọn: sự kiện đã báo sẽ bị báo muộn lần nữa")
	}
	exec(t, admin, `UPDATE siem.rule_signals SET created_at = now() - interval '33 days'`)
	if rows := clean(); rows != 0 {
		t.Errorf("còn %d dòng rule_signals quá hạn", rows)
	}
}
