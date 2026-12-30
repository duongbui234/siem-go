//go:build integration

package app

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	alertv1 "github.com/duongbui234/siem-go/gen/siem/alert/v1"
	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: alertReader trên Kafka thật, đưa tới detect.Realtime trên PostgreSQL thật (bài INV-05) hay một bộ xử lý giả.

// alertWorld là một topic alert, một nhóm đọc riêng và những gì cần để dựng bộ đọc trên chúng.
type alertWorld struct {
	t            *testing.T
	topic, group string
	sent         int64
}

// newAlertWorld tạo topic một partition, để offset đã commit là một con số so được.
func newAlertWorld(t *testing.T) *alertWorld {
	t.Helper()
	return &alertWorld{t: t, topic: testkit.Topic(t, 1), group: testkit.Name(t, "alerts")}
}

// signalRecord dựng một bản ghi tín hiệu như matcher ghi: sự kiện thứ n, đăng nhập hỏng của user, của bản cài installID.
func (w *alertWorld) signalRecord(installID uuid.UUID, rule string, n byte, user string) *kgo.Record {
	w.t.Helper()
	at := time.Now().Add(-time.Minute)
	event, err := proto.Marshal(&eventv1.NormalizedEvent{
		SchemaVersion: 1, EventId: slices.Repeat([]byte{n}, 16), SourceId: "web01", SourceAuth: ingestv1.SourceAuth_SOURCE_AUTH_TOKEN,
		Time: timestamppb.New(at), ReceivedAt: timestamppb.New(at), ExpiresAt: timestamppb.New(at.AddDate(0, 0, 30)),
		ClassUid: 3002, StatusId: 2, Columns: &eventv1.Columns{UserName: user}, OcsfJson: []byte("{}"), InstallId: installID[:],
	})
	if err != nil {
		w.t.Fatal(err)
	}
	body, err := proto.Marshal(&alertv1.Signal{InstallId: installID[:], RuleId: rule, RuleVersion: 1, Event: event})
	if err != nil {
		w.t.Fatal(err)
	}
	return &kgo.Record{
		Topic: w.topic, Value: body,
		Headers: []kgo.RecordHeader{{Key: contract.AlertKindHeader, Value: []byte(contract.AlertKindSignal)}},
	}
}

// send ghi các bản ghi và chờ Kafka nhận.
func (w *alertWorld) send(recs ...*kgo.Record) {
	w.t.Helper()
	if err := testkit.Producer(w.t).ProduceSync(w.t.Context(), recs...).FirstErr(); err != nil {
		w.t.Fatalf("produce: %v", err)
	}
	w.sent += int64(len(recs))
}

// committed trả offset nhóm đã commit, -1 khi chưa.
func (w *alertWorld) committed() int64 {
	w.t.Helper()
	o, ok := testkit.FetchOffsets(w.t, testkit.Admin(w.t), w.group).Lookup(w.topic, 0)
	if !ok {
		return -1
	}
	return o.At
}

// readerRun là một bộ đọc đang chạy.
type readerRun struct {
	reader *alertReader
	reg    *prometheus.Registry
	stop   func() error // huỷ, chờ Run về, đóng; trả lỗi của Run. Gọi nhiều lần được.
	done   <-chan struct{}
}

// start chạy một bộ đọc; change chỉnh nó trước khi chạy (đổi commit để dựng cảnh chết).
func (w *alertWorld) start(apply matchApplier, change func(*alertReader)) readerRun {
	w.t.Helper()
	insp, err := kafkax.NewInspector(kafkax.Config{Brokers: testkit.KafkaBrokers()})
	if err != nil {
		w.t.Fatal(err)
	}
	reg := prometheus.NewRegistry()
	reader, err := newAlertReader(alertReaderConfig{
		Kafka: kafkax.Config{Brokers: testkit.KafkaBrokers(), ClientID: "jobs-test"}, Group: w.group, Topic: w.topic,
		Gate: install.NewGate(testkit.InstallID, nil, nil), Apply: apply, Inspector: insp, Metrics: reg,
		Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		w.t.Fatal(err)
	}
	if change != nil {
		change(reader)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var runErr error
	go func() {
		defer close(done)
		runErr = reader.Run(ctx)
	}()
	stop := sync.OnceValue(func() error {
		cancel()
		<-done
		cctx, stopClose := context.WithTimeout(context.Background(), 20*time.Second)
		defer stopClose()
		reader.close(cctx)
		insp.Close()
		return runErr
	})
	w.t.Cleanup(func() { _ = stop() }) // bài nào cần lỗi của Run thì tự gọi stop trước
	return readerRun{reader: reader, reg: reg, stop: stop, done: done}
}

// waitFor hỏi lại cond tới khi đúng, tối đa 30 giây.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("chờ quá 30s: %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestAlerts_KilledBeforeCommit_INV05: jobs ghi xong tín hiệu và cảnh báo rồi chết trước khi commit offset. Bản khác đọc
// lại đúng lô đó: vẫn một cảnh báo với đúng số sự kiện, không tín hiệu mới.
func TestAlerts_KilledBeforeCommit_INV05(t *testing.T) {
	t.Parallel()
	db := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, db)
	admin, err := pgxpool.New(t.Context(), db.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	rule, err := detect.Parse("hong.yaml", []byte(`id: hong
version: 1
name: Đăng nhập hỏng
severity: high
mode: alert
kind: realtime
entity: [user.name]
query: "class_uid=3002 status_id=2"
`))
	if err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(t.Context(), admin, func(tx pgx.Tx) error {
		_, err := detect.Seed(t.Context(), tx, []detect.Rule{rule})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var written atomic.Int64
	svc, err := detect.New(t.Context(), detect.Config{
		Install: identity, PostgresDSN: testkit.PostgresDSNAs(t, db, "siem_app", testkit.PostgresServicePassword),
		Events: noEvents{}, Tell: TellAlerts,
		Signals: sinkOf(func(signals []detect.Signal) { written.Add(int64(len(signals))) }),
	}, slog.New(slog.DiscardHandler), prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close(context.WithoutCancel(t.Context())) })
	alerts := func() (n, events int) {
		if err := admin.QueryRow(t.Context(), "SELECT count(*), coalesce(sum(event_count), 0) FROM siem.alerts").Scan(&n, &events); err != nil {
			t.Fatal(err)
		}
		return n, events
	}

	w := newAlertWorld(t)
	w.send(w.signalRecord(identity.ID, "hong", 1, "an"), w.signalRecord(identity.ID, "hong", 2, "an"))
	var died atomic.Bool
	first := w.start(svc.Realtime(), func(r *alertReader) {
		r.commit = func(context.Context, []kafkax.Position) error {
			died.Store(true)
			return errors.New("jobs killed before the commit")
		}
	})
	waitFor(t, "bản đầu chết ở lệnh commit", died.Load)
	if err := first.stop(); err != nil {
		t.Fatalf("Run = %v", err)
	}
	if got := w.committed(); got != -1 {
		t.Fatalf("offset đã commit = %d, muốn chưa có", got)
	}
	if n, events := alerts(); n != 1 || events != 2 {
		t.Fatalf("sau bản đầu: %d cảnh báo, %d sự kiện; muốn 1 và 2", n, events)
	}

	w.start(svc.Realtime(), nil)
	waitFor(t, "bản sau commit hết lô", func() bool { return w.committed() == w.sent })
	if n, events := alerts(); n != 1 || events != 2 {
		t.Errorf("sau bản sau: %d cảnh báo, %d sự kiện; muốn vẫn 1 và 2", n, events)
	}
	if got := written.Load(); got != 2 {
		t.Errorf("tín hiệu đã ghi = %d, muốn 2", got)
	}
}

// TestAlerts_NotCommittedUntilApplied: còn chưa đưa được vào cảnh báo (hàng đợi đầy, PostgreSQL chết) thì không commit;
// thử lại tới khi được rồi mới commit, với đúng lô đó.
func TestAlerts_NotCommittedUntilApplied(t *testing.T) {
	t.Parallel()
	w := newAlertWorld(t)
	w.send(w.signalRecord(testkit.InstallID, "hong", 1, "an"))
	apply := &flakyApplier{failures: 3}
	apply.during = func() {
		if got := w.committed(); got != -1 {
			t.Errorf("đã commit tới %d trong lúc lô chưa xử lý được", got)
		}
	}
	w.start(apply, nil)
	waitFor(t, "lô được commit", func() bool { return w.committed() == w.sent })
	if calls := apply.calls.Load(); calls != 4 {
		t.Errorf("số lần gọi Apply = %d, muốn 4", calls)
	}
}

// records đọc siem_alert_records_total của reg thành bảng "kind/result" → số.
func records(t *testing.T, reg *prometheus.Registry) map[string]float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, f := range families {
		if f.GetName() != "siem_alert_records_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			out[labels["kind"]+"/"+labels["result"]] = m.GetCounter().GetValue()
		}
	}
	return out
}

// TestAlerts_BadRecords: bản ghi không dùng được thì đếm và đi tiếp; bản ghi của bản cài khác thì dừng mà không commit.
func TestAlerts_BadRecords(t *testing.T) {
	t.Parallel()
	w := newAlertWorld(t)
	kind := func(value string, body []byte) *kgo.Record {
		return &kgo.Record{Topic: w.topic, Value: body, Headers: []kgo.RecordHeader{{Key: contract.AlertKindHeader, Value: []byte(value)}}}
	}
	noVersion, err := proto.Marshal(&alertv1.Signal{InstallId: testkit.InstallID[:], RuleId: "hong"})
	if err != nil {
		t.Fatal(err)
	}
	badEvent, err := proto.Marshal(&alertv1.Signal{InstallId: testkit.InstallID[:], RuleId: "hong", RuleVersion: 1, Event: []byte{0xff}})
	if err != nil {
		t.Fatal(err)
	}
	w.send(
		kind("la", []byte("x")),
		&kgo.Record{Topic: w.topic, Value: []byte("không header")},
		kind(contract.AlertKindSignal, []byte{0xff, 0xff}),
		kind(contract.AlertKindSignal, noVersion),
		kind(contract.AlertKindSignal, badEvent),
		w.signalRecord(testkit.InstallID, "hong", 1, "an"),
	)
	apply := &flakyApplier{}
	run := w.start(apply, nil)
	waitFor(t, "lô được commit", func() bool { return w.committed() == w.sent })
	if got := apply.matches.Load(); got != 1 {
		t.Errorf("số lần khớp đưa vào = %d, muốn 1", got)
	}
	want := map[string]float64{"other/invalid": 2, "signal/invalid": 3, "signal/ok": 1}
	if diff := cmp.Diff(want, records(t, run.reg)); diff != "" {
		t.Errorf("siem_alert_records_total (-muốn +nhận):\n%s", diff)
	}

	before := w.sent
	w.send(w.signalRecord(uuid.MustParse("11111111-2222-4333-8444-555555555555"), "hong", 2, "an"))
	select {
	case <-run.done:
	case <-time.After(30 * time.Second):
		t.Fatal("bộ đọc không dừng khi gặp bản ghi của bản cài khác")
	}
	err = run.stop()
	if _, foreign := errors.AsType[*install.MismatchError](err); !foreign {
		t.Errorf("Run = %v, muốn *install.MismatchError", err)
	}
	if got := w.committed(); got != before {
		t.Errorf("offset đã commit = %d, muốn giữ %d", got, before)
	}
}

// flakyApplier hỏng failures lần đầu như khi hàng đợi đầy, rồi nhận. during, khi khác nil, chạy ở mỗi lần gọi.
type flakyApplier struct {
	failures       int64
	calls, matches atomic.Int64
	during         func()

	mu      sync.Mutex
	reports []detect.Report
	lost    int
}

// Apply cài matchApplier.
func (f *flakyApplier) Apply(_ context.Context, matches []detect.Match) (detect.Applied, error) {
	if f.during != nil {
		f.during()
	}
	if f.calls.Add(1) <= f.failures {
		return detect.Applied{}, &detect.SinkError{Full: true, Err: errors.New("events.norm is full")}
	}
	f.matches.Add(int64(len(matches)))
	return detect.Applied{}, nil
}

// Report cài matchApplier: chỉ nhớ các bản tin.
func (f *flakyApplier) Report(_ context.Context, reports []detect.Report) (detect.Applied, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reports = append(f.reports, reports...)
	return detect.Applied{}, nil
}

// Lost cài matchApplier: chỉ đếm số khoảng.
func (f *flakyApplier) Lost(context.Context, time.Time, time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lost++
	return nil
}

// TestAlerts_RuleHealth: bản tin sức khoẻ đúng dạng tới detect nguyên vẹn; cặp trạng thái và lý do lạ, thiếu giờ, thiếu
// phiên bản hay thân hỏng thì đếm và bỏ qua.
func TestAlerts_RuleHealth(t *testing.T) {
	t.Parallel()
	w := newAlertWorld(t)
	at := time.Date(2026, 12, 30, 1, 2, 3, 0, time.UTC)
	record := func(change func(*alertv1.RuleHealth)) *kgo.Record {
		msg := &alertv1.RuleHealth{
			InstallId: testkit.InstallID[:], RuleId: "hong", RuleVersion: 2, State: alertv1.RuleState_RULE_STATE_TRUNCATED,
			Reason: contract.ReasonRateLimit, From: timestamppb.New(at), To: timestamppb.New(at.Add(time.Second)), Dropped: 7,
		}
		change(msg)
		body, err := proto.Marshal(msg)
		if err != nil {
			t.Fatal(err)
		}
		return &kgo.Record{Topic: w.topic, Value: body, Headers: []kgo.RecordHeader{{Key: contract.AlertKindHeader, Value: []byte(contract.AlertKindRuleHealth)}}}
	}
	w.send(
		record(func(m *alertv1.RuleHealth) { m.Reason = "drop table" }),
		record(func(m *alertv1.RuleHealth) { m.State = alertv1.RuleState_RULE_STATE_UNSPECIFIED }),
		record(func(m *alertv1.RuleHealth) { m.State = alertv1.RuleState_RULE_STATE_LOST }), // lý do không đi với trạng thái
		record(func(m *alertv1.RuleHealth) { m.From = nil }),
		record(func(m *alertv1.RuleHealth) { m.To = &timestamppb.Timestamp{Seconds: 1 << 60} }),
		record(func(m *alertv1.RuleHealth) { m.RuleVersion = 0 }),
		&kgo.Record{Topic: w.topic, Value: []byte{0xff}, Headers: []kgo.RecordHeader{{Key: contract.AlertKindHeader, Value: []byte(contract.AlertKindRuleHealth)}}},
		record(func(*alertv1.RuleHealth) {}),
	)
	apply := &flakyApplier{}
	run := w.start(apply, nil)
	waitFor(t, "lô được commit", func() bool { return w.committed() == w.sent })
	want := []detect.Report{{
		RuleID: "hong", Version: 2, State: detect.RuleTruncated, Reason: contract.ReasonRateLimit, From: at, To: at.Add(time.Second), Dropped: 7,
	}}
	apply.mu.Lock()
	defer apply.mu.Unlock()
	if diff := cmp.Diff(want, apply.reports); diff != "" {
		t.Errorf("bản tin đưa cho detect (-muốn +nhận):\n%s", diff)
	}
	if diff := cmp.Diff(map[string]float64{"rule_health/invalid": 7, "rule_health/ok": 1}, records(t, run.reg)); diff != "" {
		t.Errorf("siem_alert_records_total (-muốn +nhận):\n%s", diff)
	}
}

// TestAlerts_CountIncomplete_INV10: từ bản ghi trên topic alert tới tin trong hộp thư chờ, dấu "đếm thiếu" không rơi ở chặng
// nào (ADR-0055): quãng giờ sự kiện của bản tin "bị cắt" được giải, cất cùng khoảng hở, và cảnh báo mở sau đó mang dấu
// lên cả tin báo. Tin gửi trước khi bản tin tới thì không có dòng này; bài này dựng đúng thứ tự ngược lại.
func TestAlerts_CountIncomplete_INV10(t *testing.T) {
	t.Parallel()
	db := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, db)
	admin, err := pgxpool.New(t.Context(), db.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	rule, err := detect.Parse("hong.yaml", []byte(`id: hong
version: 1
name: Đăng nhập hỏng
severity: high
mode: alert
kind: realtime
entity: [user.name]
query: "class_uid=3002 status_id=2"
`))
	if err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(t.Context(), admin, func(tx pgx.Tx) error {
		_, err := detect.Seed(t.Context(), tx, []detect.Rule{rule})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(t.Context(), `INSERT INTO siem.notify_channels (name, kind, target) VALUES ('mail', 'email', 'x')`); err != nil {
		t.Fatal(err)
	}
	svc, err := detect.New(t.Context(), detect.Config{
		Install: identity, PostgresDSN: testkit.PostgresDSNAs(t, db, "siem_app", testkit.PostgresServicePassword),
		Events: noEvents{}, Tell: TellAlerts, Signals: sinkOf(func([]detect.Signal) {}),
	}, slog.New(slog.DiscardHandler), prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close(context.WithoutCancel(t.Context())) })

	w := newAlertWorld(t)
	// Sự kiện của signalRecord mang giờ quanh bây giờ, nên quãng này phủ cửa sổ của nó.
	now := time.Now().UTC()
	body, err := proto.Marshal(&alertv1.RuleHealth{
		InstallId: identity.ID[:], RuleId: "hong", RuleVersion: 1, State: alertv1.RuleState_RULE_STATE_TRUNCATED,
		Reason: contract.ReasonRateLimit, From: timestamppb.New(now.Truncate(time.Minute)), To: timestamppb.New(now), Dropped: 7,
		EventFrom: timestamppb.New(now.Add(-time.Hour)), EventTo: timestamppb.New(now.Add(time.Hour)),
	})
	if err != nil {
		t.Fatal(err)
	}
	w.send(&kgo.Record{Topic: w.topic, Value: body, Headers: []kgo.RecordHeader{{Key: contract.AlertKindHeader, Value: []byte(contract.AlertKindRuleHealth)}}})
	w.start(svc.Realtime(), nil)
	waitFor(t, "bản tin được commit", func() bool { return w.committed() == w.sent })
	w.send(w.signalRecord(identity.ID, "hong", 1, "an"))
	waitFor(t, "tín hiệu được commit", func() bool { return w.committed() == w.sent })

	var marked bool
	var told *string
	if err := admin.QueryRow(t.Context(), `SELECT a.count_incomplete, o.payload->>'count_incomplete'
		FROM siem.alerts AS a JOIN siem.outbox AS o ON o.kind = 'alert' AND o.ref_id = a.alert_id`).Scan(&marked, &told); err != nil {
		t.Fatal(err)
	}
	if !marked || told == nil || *told != "true" {
		t.Errorf("cảnh báo mang dấu = %v, tin = %v; muốn cả hai", marked, told)
	}
}

// TestAlerts_Lost_INV06: Kafka xoá một đoạn của alert lúc jobs nghỉ: bộ đọc báo mất đúng một lần trước khi đi tiếp.
func TestAlerts_Lost_INV06(t *testing.T) {
	t.Parallel()
	w := newAlertWorld(t)
	w.send(w.signalRecord(testkit.InstallID, "hong", 1, "an"))
	first := w.start(&flakyApplier{}, nil)
	waitFor(t, "bản đầu được commit", func() bool { return w.committed() == 1 })
	if err := first.stop(); err != nil {
		t.Fatalf("Run = %v", err)
	}
	w.send(w.signalRecord(testkit.InstallID, "hong", 2, "an"), w.signalRecord(testkit.InstallID, "hong", 3, "an"))
	offsets := kadm.Offsets{}
	offsets.Add(kadm.Offset{Topic: w.topic, Partition: 0, At: 2})
	deleted, err := testkit.Admin(t).DeleteRecords(t.Context(), offsets)
	if err == nil {
		err = deleted.Error()
	}
	if err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}
	apply := &flakyApplier{}
	w.start(apply, nil)
	waitFor(t, "phần còn lại được commit", func() bool { return w.committed() == w.sent })
	apply.mu.Lock()
	defer apply.mu.Unlock()
	if apply.lost != 1 || apply.matches.Load() != 1 {
		t.Errorf("khoảng mất = %d, lần khớp = %d; muốn 1 và 1", apply.lost, apply.matches.Load())
	}
}

// sinkOf là SignalSink chỉ đếm những gì được ghi.
type sinkOf func([]detect.Signal)

// WriteSignals cài detect.SignalSink.
func (f sinkOf) WriteSignals(_ context.Context, signals []detect.Signal) error {
	f(signals)
	return nil
}

// noEvents là kho sự kiện mà đường tức thời không đụng tới; detect.New đòi có một.
type noEvents struct{ detect.EventStore }
