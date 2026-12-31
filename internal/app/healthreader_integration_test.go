//go:build integration

package app

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/install"
)

// Seam: healthReader (api.HealthStore thật) trên PostgreSQL của lab bằng role siem_api, với những dòng đúng dạng mà jobs
// ghi. Lọc theo phạm vi và chữ trên trang có bài ở gói web trên kho giả.

// TestHealthReader_AsAPIRole: siem_api đọc được mọi bảng mà trang cần, và từng cột JSON của job_state về đúng trường.
func TestHealthReader_AsAPIRole(t *testing.T) {
	t.Parallel()
	_, admin, conn := sourceWorld(t)
	ctx, by := t.Context(), api.Caller{Actor: "qt-1"}
	parser := normalize.ParserNames()[0]
	for _, id := range []string{"cu-1", "web-1"} {
		if err := admin.Create(ctx, by, api.SourceSettings{ID: id, Parser: parser, Timezone: "UTC", SilentAfter: time.Hour}); err != nil {
			t.Fatal(err)
		}
	}
	// web-1 còn token; cu-1 không còn danh tính nào, tức đã cho nghỉ.
	if _, _, err := admin.CreateToken(ctx, by, "web-1", 0); err != nil {
		t.Fatal(err)
	}
	const topic, old = "0b3f4a2e-1111-4222-8333-944455556666", "0b3f4a2e-9999-4222-8333-944455556666"
	for _, stmt := range []string{
		`INSERT INTO siem.source_seen (source_id, last_at) VALUES ('web-1', '2026-12-28 09:00:00+00')`,
		`INSERT INTO siem.source_gaps (source_id, day, longest) VALUES ('web-1', '2026-12-27', '3 minutes'), ('web-1', '2026-12-28', '2 hours')`,
		`INSERT INTO siem.health_issues (issue_key, origin, urgent, summary) VALUES ('disk-low', 'disk-check', true, 'còn 3 GB')`,
		`INSERT INTO siem.health_issues (issue_key, origin, urgent, summary, closed_at) VALUES ('job-late:x', 'issues', false, 'đã qua', now())`,
		`INSERT INTO siem.job_state (job, period, last_ok_at, detail) VALUES
			('issues', '30 seconds', now(), '{}'),
			('store-check', '1 minute', now(), '{"report": {"through": "2026-12-28T08:00:00Z"}}'),
			('queue-check', '1 minute', now(), '{"report": {"events.raw": {"measured": true, "ratio": 0.5, "stopped": true}, "events.norm": {"measured": false}}}'),
			('audit-export', '15 seconds', now(), '{"report": {"seq": 7, "waiting": 2, "oldest": "2026-12-28T05:00:00Z", "stopped": true, "place": "none"}}'),
			('disk-check', '5 minutes', now(), '{"report": {"size": 100, "free": 200, "days": 90, "per_day": 5, "kafka_free": 300}}'),
			('reconcile', '5 minutes', now(), '{"report": {"topic_id": "` + topic + `", "excused": 4, "missing": 1, "checked_to": "2026-12-28T07:00:00Z"}}'),
			('retro-match', '1 minute', now(), '{"report": {"lists": [{"table": "ip_xau", "version": 3, "steps": 32, "rules": 2}]}}'),
			('first-seen', '1 minute', now(), '{"report": {"mark": "2026-12-28T08:00:00Z", "started": "2026-12-01T00:00:00Z", "backfill_before": "2026-11-01T00:00:00Z", "backfill_done": true, "full": ["domain"]}}')`,
		`INSERT INTO siem.reconcile_state (topic_id, partition, first_offset, verified_to, verified_time) VALUES
			('` + topic + `', 0, 0, 10, '2026-12-28 07:00:00+00'), ('` + topic + `', 1, 0, 10, '2026-12-28 06:00:00+00'),
			('` + old + `', 0, 0, 10, '2026-12-01 00:00:00+00')`,
		// Hai tiến trình cùng ghi một cổng: ô của cổng lấy hạn sớm nhất và giữ chỗ hỏng của từng tiến trình.
		`INSERT INTO siem.cert_status (instance, port, not_after, problem, problem_since) VALUES
			('ingest-1', 'ingest_http', '2027-06-01 00:00:00+00', '', NULL),
			('ingest-2', 'ingest_http', '2027-05-01 00:00:00+00', 'no PEM block', now())`,
	} {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}

	// Một người chưa nối có khoá: chỉ bản cài bật OIDC mới kể khoá đó ra.
	for _, stmt := range []string{
		`INSERT INTO siem.users (user_id, login, role_id) VALUES ('5b3f4a2e-1111-4222-8333-944455556666', 'tu', 'analyst')`,
		`INSERT INTO siem.api_keys (key_id, owner_id, name, token_sha256, permissions, expires_at) VALUES
			('5b3f4a2e-2222-4222-8333-944455556666', '5b3f4a2e-1111-4222-8333-944455556666', 'bot', sha256('bot'), '{alerts.read}', now() + interval '30 days')`,
	} {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	with, err := healthReader{db: admin.db, oidc: true}.Health(ctx)
	wantKeys := []api.HealthKey{{Owner: "tu", Name: "bot"}} // hạn do PostgreSQL đặt
	if diff := cmp.Diff(wantKeys, with.UnlinkedKeys, cmpopts.IgnoreFields(api.HealthKey{}, "Expires")); err != nil || diff != "" {
		t.Errorf("khoá của người chưa nối khi bật OIDC (-muốn +có): %v\n%s", err, diff)
	}

	got, err := healthReader{db: admin.db}.Health(ctx)
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	seen := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	perDay, kafkaFree := 5.0, int64(300)
	want := api.HealthSnapshot{
		Issues:  []api.HealthIssue{{Key: "disk-low", Summary: "còn 3 GB", Urgent: true}},
		Queues:  []api.HealthQueue{{Name: "events.norm"}, {Name: "events.raw", Measured: true, Ratio: 0.5, Stopped: true}},
		Through: time.Date(2026, 12, 28, 8, 0, 0, 0, time.UTC),
		Disk:    &api.HealthDisk{Size: 100, Free: 200, Days: 90, PerDay: &perDay, KafkaFree: &kafkaFree},
		Reconciled: &api.HealthReconcile{
			Missing: 1, Excused: 4,
			CheckedTo: time.Date(2026, 12, 28, 7, 0, 0, 0, time.UTC), Verified: time.Date(2026, 12, 28, 6, 0, 0, 0, time.UTC),
		},
		Certs:     []api.HealthCert{{Port: "ingest_http", NotAfter: time.Date(2027, 5, 1, 0, 0, 0, 0, time.UTC), Problem: "ingest-2: no PEM block"}},
		AuditCopy: &api.HealthAuditCopy{Seq: 7, Waiting: 2, Oldest: time.Date(2026, 12, 28, 5, 0, 0, 0, time.UTC), Stopped: true, Place: "none"},
		Sources: []api.HealthSource{
			{ID: "cu-1"},
			{ID: "web-1", LastSeen: &seen, Longest: 2 * time.Hour, SilentAfter: time.Hour},
		},
		// 32 bước đã xong là hết luật thứ nhất và hai ngày của luật thứ hai: đang ở ngày 3, luật 2.
		Retro: []api.HealthRetro{{Table: "ip_xau", Rule: 2, Rules: 2, Day: 3, Days: 30}},
		FirstSeen: &api.HealthFirstSeen{
			Mark: time.Date(2026, 12, 28, 8, 0, 0, 0, time.UTC), Started: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
			BackfillBefore: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), BackfillDone: true, Full: []string{"domain"},
		},
	}
	// Giờ do PostgreSQL đặt và các việc có bài riêng bên dưới.
	ignore := []cmp.Option{
		cmpopts.IgnoreFields(api.HealthSnapshot{}, "At", "Watch", "Store", "Broker", "Queue", "Reconcile", "AuditExport", "RetroJob", "FirstSeenJob", "Jobs", "Rules"),
		cmpopts.IgnoreFields(api.HealthIssue{}, "OpenedAt"),
		cmpopts.IgnoreFields(api.HealthCert{}, "Left", "Age"),
		cmpopts.EquateEmpty(),
	}
	if diff := cmp.Diff(want, got, ignore...); diff != "" {
		t.Errorf("Health (-muốn +có):\n%s", diff)
	}
	for name, j := range map[string]api.HealthJob{"issues": got.Watch, "disk-check": got.Store, "store-check": got.Broker, "queue-check": got.Queue, "reconcile": got.Reconcile, "audit-export": got.AuditExport, "retro-match": got.RetroJob, "first-seen": got.FirstSeenJob} {
		if j.Name != name || j.Stale() {
			t.Errorf("việc %s = %+v, muốn vừa chạy tốt", name, j)
		}
	}
	if len(got.Jobs) != 8 || got.Jobs[1].Name != "disk-check" || got.Jobs[7].Name != "store-check" {
		t.Errorf("Jobs = %+v", got.Jobs)
	}
}

// TestHealthReader_Todo: siem_api đọc được mọi thứ mà trang việc cần làm xét: nguồn đã gửi log, số danh sách đang bật,
// số luật chưa sinh cảnh báo, số luật lấy từ kho, và PostgreSQL có đang đẩy WAL ra ngoài không.
func TestHealthReader_Todo(t *testing.T) {
	t.Parallel()
	_, admin, conn := sourceWorld(t)
	ctx, by := t.Context(), api.Caller{Actor: "qt-1"}
	empty, err := healthReader{db: admin.db}.Todo(ctx)
	if err != nil || len(empty.Sources) != 0 || empty.Lists != 0 || empty.IdleRules != 0 || empty.FromLibrary != 0 {
		t.Fatalf("bản chưa có gì = %+v, %v", empty, err)
	}

	in := api.SourceSettings{ID: "web-1", Parser: normalize.ParserNames()[0], Timezone: "UTC", SilentAfter: time.Hour}
	if err := admin.Create(ctx, by, in); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`INSERT INTO siem.source_seen (source_id, last_at) VALUES ('web-1', '2026-12-28 09:00:00+00')`,
		`INSERT INTO siem.rules (rule_id, version, mode) VALUES ('bao', 1, 'alert'), ('ghi', 1, 'record'), ('sigma-nhap', 1, 'draft')`,
		`INSERT INTO siem.feeds (name, enabled, accepted_by, accepted_at, accepted_terms) VALUES
			('dang_bat', true, 'qt-1', now(), 'd'), ('da_tat', false, 'qt-1', now(), 'd')`,
	} {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	var archiving bool
	if err := conn.QueryRow(ctx, "SELECT current_setting('archive_mode') <> 'off'").Scan(&archiving); err != nil {
		t.Fatal(err)
	}

	got, err := healthReader{db: admin.db, events: true}.Todo(ctx)
	if err != nil {
		t.Fatalf("Todo: %v", err)
	}
	if want := (install.BackupPlaces{Database: archiving, Events: true}); got.Backup != want {
		t.Errorf("Backup = %+v, muốn %+v", got.Backup, want)
	}
	if got.Lists != 1 || got.IdleRules != 2 || got.FromLibrary != 1 {
		t.Errorf("Lists = %d, IdleRules = %d, FromLibrary = %d; muốn 1, 2 và 1", got.Lists, got.IdleRules, got.FromLibrary)
	}
	if len(got.Sources) != 1 || got.Sources[0].ID != "web-1" || got.Sources[0].LastSeen == nil {
		t.Errorf("Sources = %+v", got.Sources)
	}
	view, err := healthReader{db: admin.db, events: true}.Health(ctx)
	if err != nil || view.Backup != got.Backup {
		t.Errorf("trang sức khoẻ đọc nơi sao lưu = %+v, %v; muốn %+v", view.Backup, err, got.Backup)
	}
}
