//go:build integration

package app

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/retention"
	"github.com/duongbui234/siem-go/internal/source"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Seam: từ dòng thô qua Normalizer thật, vào ClickHouse thật, tới việc format-check thật với đúng cách jobs ghép nó.

// naiveSources là bảng nguồn cố định cho Normalizer: hai nguồn sshd, khác nhau đúng ở múi giờ đã khai.
type naiveSources map[string]normalize.Source

// Find thực hiện normalize.Table.
func (n naiveSources) Find(id string) (normalize.Source, bool) { s, ok := n[id]; return s, ok }

// Fallback thực hiện normalize.Table.
func (naiveSources) Fallback() retention.Policy { return retention.Policy{RetentionDays: 30} }

// Refresh thực hiện normalize.Table: bảng không đổi.
func (naiveSources) Refresh(context.Context) error { return nil }

// Loaded thực hiện normalize.Table: bảng có sẵn từ đầu.
func (naiveSources) Loaded() <-chan struct{} {
	ready := make(chan struct{})
	close(ready)
	return ready
}

// TestDecl_NaiveTime: giờ không kèm múi được đọc theo múi của nguồn (ca nano 23). Cùng một dòng, nguồn khai đúng múi thì giờ
// khớp giờ nhận; nguồn khai UTC trong khi máy ghi giờ Việt Nam thì lệch 7 giờ và thành một sự cố source-clock của riêng nó.
func TestDecl_NaiveTime(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	admin := testkit.MigratedPostgres(t)
	testkit.InstallPostgres(t, admin) // bảng parser người dùng được đọc kèm mã bản cài
	conn, err := pgx.Connect(ctx, admin.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	saigon, err := time.LoadLocation("Asia/Ho_Chi_Minh")
	if err != nil {
		t.Fatal(err)
	}
	zones := map[string]*time.Location{"dung-mui": saigon, "sai-mui": time.UTC}
	table := naiveSources{}
	sources := source.NewStore(conn, normalize.ParserNames())
	for id, zone := range zones {
		if err := sources.CreateSource(ctx, source.Source{ID: id, Parser: "sshd", Timezone: zone.String()}); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(id)) // một danh tính chưa thu hồi: nguồn còn hoạt động
		if _, err := conn.Exec(ctx, "INSERT INTO siem.source_identities (sha256, kind, source_id) VALUES ($1, 'token', $2)", sum[:], id); err != nil {
			t.Fatal(err)
		}
		table[id] = normalize.Source{Parser: "sshd", Location: zone, Policy: retention.Policy{RetentionDays: 30}}
	}

	db := chtest.Database(t)
	normalizer := normalize.NewNormalizer(normalize.NewSources(table), testkit.InstallGate())
	now := time.Now().UTC()
	// quote viết một chuỗi thành hằng của ClickHouse.
	quote := func(s string) string { return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'" }
	stamp := func(at time.Time) string { return quote(at.UTC().Format("2006-01-02 15:04:05.000")) }
	var values []string
	for id := range zones {
		for i := range uint64(30) {
			event := ids.SyslogEventID(testkit.InstallID, id, "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b", i)
			// Máy gửi ở Việt Nam, giờ trong dòng không kèm múi.
			line := fmt.Sprintf("<86>%s bastion sshd[1]: Failed password for root from 203.0.113.9 port %d ssh2", now.In(saigon).Format(time.Stamp), 1000+i)
			raw, err := proto.Marshal(&ingestv1.RawRecord{
				EnvelopeVersion: 1, EventId: event[:], SourceId: id, Channel: ingestv1.Channel_CHANNEL_SYSLOG_TLS,
				ReceivedAt: timestamppb.New(now), ConnectionId: "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b", RecordIndex: i, Payload: []byte(line),
				InstallId: testkit.InstallID[:], SourceAuth: ingestv1.SourceAuth_SOURCE_AUTH_MTLS,
			})
			if err != nil {
				t.Fatal(err)
			}
			res, err := normalizer.Process(ctx, normalize.Record{Topic: "ingest.raw", Value: raw})
			if err != nil || res.Event == nil {
				t.Fatalf("Process: %+v, %v", res, err)
			}
			ev := res.Event
			suspect := 0
			if ev.GetTimeSuspect() {
				suspect = 1
			}
			// ingest_time lùi bảy phút để khoảng chứa nó đã khép mà bài không phải chờ.
			values = append(values, fmt.Sprintf("(%s, %s, %s, %s, now() + 864000, %d, %s, %d, %s)", quote(id), stamp(ev.GetTime().AsTime()),
				stamp(ev.GetReceivedAt().AsTime()), stamp(now.Add(-7*time.Minute)), ev.GetClassUid(), quote(ev.GetParseError()), suspect, quote(string(ev.GetOcsfJson()))))
		}
	}
	testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (source_id, time, received_at, ingest_time, expires_at, class_uid, parse_error, time_suspect, ocsf_json) VALUES "+strings.Join(values, ", "))

	client, err := chquery.Open(ctx, chtest.Config(db, "siem_reader"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	pool := sourcePool(t, admin, "siem_app")
	job, err := formatCheck(pool, storage.NewEvents(client), source.NewStore(pool, nil))
	if err != nil {
		t.Fatal(err)
	}
	runJobOnce(t, pool, job)

	status, err := lease.ReadStatus(ctx, pool, monitor.FormatJobName)
	if err != nil {
		t.Fatal(err)
	}
	if len(status.Problems) != 1 || status.Problems[0].Key != "source-clock:sai-mui" {
		t.Fatalf("sự cố = %+v (lỗi lượt %q), muốn đúng source-clock:sai-mui", status.Problems, status.LastError)
	}
	if text := status.Problems[0].Text; !strings.Contains(text, "7h trước giờ nhận") || strings.Contains(text, "root") {
		t.Errorf("câu báo: %s", text)
	}
	got, err := monitor.ReadFormats(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	if got["sai-mui"].Label != "giờ lệch +7h" || got["dung-mui"].Label != "chưa đủ mẫu" {
		t.Errorf("trạng thái = %+v", got)
	}
}

// runJobOnce chạy đúng một lượt của job trong một vòng việc nền thật, rồi tắt vòng. Lượt lỗi thì bài hỏng.
func runJobOnce(t *testing.T, db lease.DB, job lease.Job) {
	t.Helper()
	done, ran := make(chan error, 1), false
	run := job.Run
	job.Run = func(ctx context.Context, h *lease.Held) (lease.Outcome, error) {
		if ran { // lượt sau chờ tới khi vòng tắt, nên kết quả của lượt đầu đã nằm trong job_state
			<-ctx.Done()
			return lease.Outcome{}, ctx.Err()
		}
		ran = true
		out, err := run(ctx, h)
		done <- err
		return out, err
	}
	runner, err := lease.NewRunner(lease.RunnerConfig{DB: db, Owner: "test", Jobs: []lease.Job{job}, Log: slog.New(slog.DiscardHandler)}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- runner.Run(ctx) }()
	select {
	case err = <-done:
	case <-ctx.Done():
		t.Fatalf("lượt %s không xong trong một phút", job.Name)
	}
	cancel()
	if stop := <-stopped; stop != nil {
		t.Fatalf("Run: %v", stop)
	}
	if err != nil {
		t.Fatalf("lượt %s: %v", job.Name, err)
	}
}
