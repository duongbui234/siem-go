//go:build integration

package rulesample_test

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/loggen"
	"github.com/duongbui234/siem-go/internal/match"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/sink/row"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Seam: target jobs trên ClickHouse và PostgreSQL thật, với mọi luật đi kèm ở chế độ cảnh báo, trên chín kịch bản của
// loggen. Luật theo lịch chạy bằng bộ lập lịch thật trên kho thật; luật tức thời khớp bằng match.Set của matcher rồi đi
// qua đúng đường Realtime.Apply của jobs. Bài này trả lời câu "mỗi đợt ra đúng những cảnh báo nào", thứ mà bảng ba số
// trong bộ nhớ (scenarios_test.go) không trả lời được: việc gộp nhiều cửa sổ thành một cảnh báo nằm ở PostgreSQL.
// Parser và đường ghi qua Kafka đã có bài riêng; ở đây dòng được phân tích bằng normalize.TrialShipped rồi ghi thẳng
// vào ClickHouse bằng đúng row.Decode của event-sink.
//
// Bài nằm ở gói này vì nó nối parser, loggen, bộ khớp, kho và jobs: test của detect chỉ được thêm kho thật (.golangci.yml).

// noSignals cài detect.SignalSink: không luật đi kèm nào đọc tín hiệu của luật khác, nên bài không cần ghi chúng ra kho.
type noSignals struct{}

// WriteSignals bỏ qua mọi tín hiệu.
func (noSignals) WriteSignals(context.Context, []detect.Signal) error { return nil }

// scenarioKey ghép cảnh báo thành khoá (luật, thực thể bỏ source_id), cùng dạng với đáp án của loggen.
func scenarioKey(a alert.Alert) string {
	var entity []string
	for _, f := range a.Entity {
		if f.Name != query.FieldSourceID.String() {
			entity = append(entity, f.Value)
		}
	}
	return alertKey(a.RuleID, entity)
}

// scenarioWaves dựng chín đợt, mỗi kịch bản một đợt cách nhau 10 phút kể từ from, cộng nhiễu nền trải trên cùng hai giờ,
// và đáp án: mỗi cặp (luật, thực thể) đúng một cảnh báo. Mỗi kịch bản lấy hạt giống đầu tiên trong 20 hạt cho đáp án dài
// nhất, để đợt dò mật khẩu là đợt đoán trúng.
func scenarioWaves(from time.Time) (records []loggen.Record, want map[string]int) {
	want = map[string]int{}
	for i, sc := range loggen.DefaultScenarios() {
		var wave []loggen.Record
		var answer []loggen.Detection
		for seed := range uint64(scenarioSeeds) {
			recs := sc.Build(from.Add(time.Duration(i)*10*time.Minute), rand.New(rand.NewPCG(seed, 0))) //nolint:gosec // G404: cần lặp lại được
			if a := sc.Answer(recs); wave == nil || len(a) > len(answer) {
				wave, answer = recs, a
			}
		}
		records = append(records, wave...)
		for _, d := range answer {
			want[alertKey(d.Rule, d.Entity)] = 1
		}
	}
	rng := rand.New(rand.NewPCG(34, 2)) //nolint:gosec // G404: dữ liệu thử
	noise := []loggen.Source{loggen.SSHD{}, loggen.Nginx{}, loggen.Sysmon{}}
	for i := range 3000 {
		records = append(records, noise[i%len(noise)].Next(from.Add(time.Duration(i)*2*time.Second), rng))
	}
	return records, want
}

// TestScenarios_OneAlertRightIP_NFR13: chèn chín đợt giữa nhiễu nền rồi chạy mọi luật. Tập cảnh báo phải đúng bằng đáp
// án: mỗi cặp (luật, thực thể) trong đáp án đúng một cảnh báo, không cảnh báo nào ngoài đáp án. port-scan không có dòng
// đáp án vì chưa luật nào bắt được nó.
func TestScenarios_OneAlertRightIP_NFR13(t *testing.T) {
	t.Parallel()
	rules := shippedRules(t)
	replayed := newReplay(t, rules) // bộ khớp tức thời thật, đã gắn bảng ip_xau

	dsn := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, dsn)
	admin, err := pgxpool.New(t.Context(), dsn.Reveal())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(admin.Close)
	if err := pgx.BeginFunc(t.Context(), admin, func(tx pgx.Tx) error {
		_, err := detect.Seed(t.Context(), tx, rules)
		return err
	}); err != nil {
		t.Fatalf("gieo luật: %v", err)
	}
	// Mọi luật sang chế độ cảnh báo, như khi người vận hành bật chúng.
	if _, err := admin.Exec(t.Context(), `UPDATE siem.rules SET mode = 'alert', mode_since = now() - interval '1 day'`); err != nil {
		t.Fatalf("bật mọi luật: %v", err)
	}

	now := time.Now().UTC()
	records, want := scenarioWaves(now.Add(-2 * time.Hour).Truncate(10 * time.Minute))
	var next uint64
	events := parseEvents(t, records, now, &next)

	// Mỗi sự kiện thành một dòng của matcher và một dòng của kho.
	rows := make([]query.Row, len(events))
	stored := make([]row.Row, len(events))
	var matches []detect.Match
	for i, ev := range events {
		ev.InstallId = testkit.InstallID[:]
		ev.ExpiresAt = timestamppb.New(now.Add(30 * 24 * time.Hour))
		value, err := proto.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		if stored[i], err = row.Decode(value, row.Position{Offset: int64(i)}, testkit.InstallGate()); err != nil {
			t.Fatalf("event-sink không nhận dòng %d: %v", i, err)
		}
		match.EventRow(&rows[i], ev)
		var id ids.EventID
		copy(id[:], ev.EventId)
		class, _ := strconv.ParseUint(rows[i].Value("class_uid"), 10, 32)
		for _, m := range replayed.realtime.Match(uint32(class), &rows[i], nil) { //nolint:gosec // G115: ParseUint đã giới hạn 32 bit
			matches = append(matches, detect.Match{
				RuleID: m.ID, Version: int32(m.Version), Event: id, Row: &rows[i], //nolint:gosec // G115: số bản dương
				Lookups: m.Plan.TableUses(),
			})
		}
	}
	db := chtest.Database(t)
	ins, err := chquery.OpenInserter(chtest.Config(db, "siem_writer"))
	if err != nil {
		t.Fatalf("OpenInserter: %v", err)
	}
	t.Cleanup(func() { _ = ins.Close() })
	if err := ins.Insert(t.Context(), row.Table, "scenarios-"+strconv.Itoa(len(stored)), row.Columns(stored)); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	client, err := chquery.Open(t.Context(), chtest.Config(db, "siem_reader"))
	if err != nil {
		t.Fatalf("chquery.Open: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	svc, err := detect.New(t.Context(), detect.Config{
		Install:     identity,
		PostgresDSN: testkit.PostgresDSNAs(t, dsn, "siem_app", testkit.PostgresServicePassword),
		Events:      storage.NewEvents(client),
		Tell:        func(context.Context, pgx.Tx, []alert.Alert) error { return nil },
		Signals:     noSignals{},
		// Mọi luật chạy lại ở mỗi giây, để bài không chờ chu kỳ thật.
		WrapLoad: func(load func(context.Context) ([]detect.Rule, error)) func(context.Context) ([]detect.Rule, error) {
			return func(ctx context.Context) ([]detect.Rule, error) {
				loaded, err := load(ctx)
				for i := range loaded {
					loaded[i].Every = time.Second
				}
				return loaded, err
			}
		},
	}, slog.New(slog.DiscardHandler), prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("detect.New: %v", err)
	}
	applied, err := svc.Realtime().Apply(t.Context(), matches)
	if err != nil || applied != (detect.Applied{}) {
		t.Fatalf("Apply = %+v, %v", applied, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	probe := health.NewChecker(nil).Probe("jobs")
	go func() {
		defer close(stopped)
		if err := svc.Run(ctx, probe); err != nil {
			t.Errorf("Run: %v", err)
		}
		if err := svc.Close(context.WithoutCancel(ctx)); err != nil {
			t.Logf("Close: %v", err)
		}
	}()
	t.Cleanup(func() { cancel(); <-stopped })

	// Chờ mọi luật theo lịch chạy xong không lỗi ít nhất một lượt, rồi mới so: so sớm hơn thì một cảnh báo thừa chưa kịp
	// xuất hiện cũng làm bài xanh.
	var scheduled []string
	for _, r := range rules {
		if !r.Realtime {
			scheduled = append(scheduled, r.ID)
		}
	}
	started := time.Now()
	for done := 0; done != len(scheduled); {
		if time.Since(started) > time.Minute {
			t.Fatalf("quá một phút mà mới %d/%d luật theo lịch chạy xong", done, len(scheduled))
		}
		time.Sleep(100 * time.Millisecond)
		if err := admin.QueryRow(t.Context(), `SELECT count(*) FROM siem.rule_state
WHERE rule_id = ANY($1) AND last_run_at IS NOT NULL AND last_error IS NULL`, scheduled).Scan(&done); err != nil {
			t.Fatalf("đọc rule_state: %v", err)
		}
	}
	t.Logf("%d sự kiện, %d lần khớp tức thời, %d luật theo lịch chạy xong sau %v", len(events), len(matches), len(scheduled),
		time.Since(started).Round(time.Millisecond))

	list, err := alert.NewStore(admin).List(t.Context(), contract.AllSources(), "", alert.Position{}, 200)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	got := map[string]int{}
	for _, a := range list {
		got[scenarioKey(a)]++
	}
	if diff := cmp.Diff(want, got); diff != "" {
		keys := make([]string, 0, len(got))
		for k := range got {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		t.Errorf("cảnh báo khác đáp án (-đáp án +đã có):\n%s\nđã có:\n%s", diff, strings.Join(keys, "\n"))
	}
}
