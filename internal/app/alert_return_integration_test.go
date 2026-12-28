//go:build integration

package app_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: PostgresState.Commit của jobs với app.TellAlerts trên PostgreSQL thật, và api.Triage bằng role siem_api: đúng hai
// đường ghi của một cảnh báo trong bản cài.

// poolOf mở pool cho dsn, đóng khi bài xong.
func poolOf(t *testing.T, dsn logging.Secret) *pgxpool.Pool {
	t.Helper()
	pool, err := pgdb.Open(t.Context(), dsn)
	if err != nil {
		t.Fatalf("mở pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// TestAlert_NewSourceReturnsToNew_Nano16: truc-1 chỉ xem được bastion nhận một cảnh báo, rồi địa chỉ đó đánh sang web.
// Cảnh báo quay về "mới", truc-1 không thấy nó nữa, đúng một tin nói chuyện đó đi ra, và tính lại cửa sổ thì không đổi
// gì. Người khác nhận lại rồi lan sang nguồn thứ ba thì thêm đúng một tin nữa.
func TestAlert_NewSourceReturnsToNew_Nano16(t *testing.T) {
	t.Parallel()
	admin := testkit.MigratedPostgres(t)
	super := poolOf(t, admin)
	jobsDB := poolOf(t, testkit.PostgresDSNAs(t, admin, "siem_app", testkit.PostgresServicePassword))
	triage := api.NewTriage(poolOf(t, testkit.PostgresDSNAs(t, admin, "siem_api", testkit.PostgresServicePassword)))
	exec := func(sql string) {
		t.Helper()
		if _, err := super.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO siem.notify_channels (name, kind, target) VALUES ('mail', 'email', 'x')`)

	store := detect.NewPostgresState(jobsDB, testkit.InstallID, app.TellAlerts)
	ref := detect.RuleRef{ID: "do-mat-khau", Version: 1}
	if _, err := store.Register(t.Context(), ref); err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Truncate(5 * time.Minute).Add(-30 * time.Minute)
	// seen là một cửa sổ của địa chỉ 45.9.1.2 bắt đầu after sau start, từ nguồn source.
	seen := func(after time.Duration, source string) alert.Firing {
		from := start.Add(after)
		return alert.Firing{
			RuleID: ref.ID, RuleVersion: 1, RuleName: "Dò mật khẩu SSH", Severity: alert.SeverityHigh, RuleQuery: "q",
			Entity:      []ids.EntityField{{Name: "src_endpoint.ip", Value: "45.9.1.2"}},
			WindowStart: from, WindowEnd: from.Add(5 * time.Minute), Cooldown: time.Hour,
			EventCount: 12, FirstEventTime: from, LastEventTime: from, SourceIDs: []string{source},
		}
	}
	// run ghi f như một lần chạy của jobs.
	run := func(f alert.Firing) detect.Written {
		t.Helper()
		exec("UPDATE siem.rule_state SET next_run_at = now(), lease_until = NULL, lease_owner = NULL")
		leases, err := store.Acquire(t.Context(), "jobs", []detect.RuleRef{ref}, 1)
		if err != nil || len(leases) != 1 {
			t.Fatalf("Acquire = %v, %v", leases, err)
		}
		written, held, err := store.Commit(t.Context(), leases[0],
			detect.Result{CoveredUntil: leases[0].Mark.Add(time.Millisecond), Firings: []alert.Firing{f}}, time.Minute)
		if err != nil || !held {
			t.Fatalf("Commit = %v, %v", held, err)
		}
		return written
	}
	// caller là người login, chỉ xem được scope.
	caller := func(login string, scope contract.Scope) api.Caller {
		return api.Caller{Actor: login, Scope: scope, RequestID: "req-1"}
	}
	alerts := alert.NewStore(super)
	// messages trả khoá của mọi tin về cảnh báo, xếp tên.
	messages := func() []string {
		t.Helper()
		rows, err := super.Query(t.Context(), `SELECT ref_id FROM siem.outbox WHERE kind = 'alert' ORDER BY ref_id`)
		if err != nil {
			t.Fatal(err)
		}
		out, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	first := run(seen(0, "bastion"))
	if len(first.Alerts) != 1 || first.Alerts[0].Outcome != alert.Created {
		t.Fatalf("lần đầu = %+v", first)
	}
	id := first.Alerts[0].ID.String()
	one := caller("truc-1", contract.OnlySources([]string{"bastion"}))
	if a, err := triage.Acknowledge(t.Context(), one, id); err != nil || a.AcknowledgedBy != "truc-1" {
		t.Fatalf("Acknowledge = %+v, %v", a, err)
	}

	web := seen(5*time.Minute, "web")
	if got := run(web); len(got.Alerts) != 1 || got.Alerts[0].Outcome != alert.Returned {
		t.Fatalf("thêm web = %+v, muốn Returned", got)
	}
	a, err := alerts.Get(t.Context(), contract.AllSources(), id)
	if err != nil {
		t.Fatal(err)
	}
	if a.Status != alert.StatusNew || !a.AcknowledgedAt.IsZero() || a.AcknowledgedBy != "truc-1" ||
		!slices.Equal(a.ReturnedSources, []string{"web"}) {
		t.Errorf("sau khi thêm web = %s, nhận lúc %s bởi %q, thêm %v", a.Status, a.AcknowledgedAt, a.AcknowledgedBy, a.ReturnedSources)
	}
	if want := "từ nguồn bastion, web. Thêm nguồn web, trước đó truc-1 đã nhận."; !strings.Contains(a.Reason(), want) {
		t.Errorf("reason thiếu %q: %s", want, a.Reason())
	}
	if _, err := triage.Acknowledge(t.Context(), one, id); !errors.Is(err, alert.ErrNotFound) {
		t.Errorf("truc-1 sau khi thêm web = %v, muốn ErrNotFound", err)
	}
	if diff := cmp.Diff([]string{id, id + ":src:web"}, messages()); diff != "" {
		t.Errorf("tin (-muốn +nhận):\n%s", diff)
	}
	var by, added string
	if err := super.QueryRow(t.Context(), `SELECT payload->>'acknowledged_by', payload->>'added_sources' FROM siem.outbox
WHERE ref_id = $1`, id+":src:web").Scan(&by, &added); err != nil || by != "truc-1" || added != `["web"]` {
		t.Errorf("tin quay về = %q %q, %v", by, added, err)
	}

	// Tính lại cửa sổ đó: không đổi gì, không thêm tin (INV-05).
	if got := run(web); len(got.Alerts) != 0 {
		t.Errorf("chạy lại = %+v, muốn không đổi", got)
	}
	// Người khác nhận, rồi nguồn thứ ba: quay về lần nữa, thêm đúng một tin.
	if _, err := triage.Acknowledge(t.Context(), caller("truc-2", contract.AllSources()), id); err != nil {
		t.Fatal(err)
	}
	if got := run(seen(10*time.Minute, "db")); len(got.Alerts) != 1 || got.Alerts[0].Outcome != alert.Returned {
		t.Errorf("thêm db = %+v, muốn Returned", got)
	}
	if diff := cmp.Diff([]string{id, id + ":src:db", id + ":src:web"}, messages()); diff != "" {
		t.Errorf("tin sau lần hai (-muốn +nhận):\n%s", diff)
	}
}
