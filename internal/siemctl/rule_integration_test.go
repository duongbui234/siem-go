//go:build integration

package siemctl

import (
	"bytes"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// TestRuleStatus: bảng luật đúng từng cột, khoảng hở mới nhất đứng trước, và chuỗi trong database
// không đưa được ký tự điều khiển ra terminal (T-42).
func TestRuleStatus(t *testing.T) {
	t.Parallel()
	dsn := testkit.MigratedPostgres(t)
	env := []string{"SIEM_POSTGRES_ADMIN_DSN=" + dsn.Reveal()}
	status := func() string {
		t.Helper()
		var out, errOut bytes.Buffer
		if err := Run(t.Context(), []string{"rule", "status"}, env, Stdin{}, &out, &errOut); err != nil {
			t.Fatalf("rule status: %v (%s)", err, errOut.String())
		}
		return out.String()
	}
	if got, want := status(), "no rule has been registered: is the jobs target running?\n"; got != want {
		t.Errorf("bảng rỗng = %q, muốn %q", got, want)
	}

	conn, err := pgx.Connect(t.Context(), dsn.Reveal())
	if err != nil {
		t.Fatalf("nối: %v", err)
	}
	defer func() { _ = conn.Close(t.Context()) }()
	if _, err := conn.Exec(t.Context(), `
		INSERT INTO siem.rule_state (rule_id, rule_version, covered_until, last_ok_at, lease_owner)
		VALUES ('do-mat-khau', 2, '2026-12-24T09:00:00Z', '2026-12-24T09:01:00Z', E'may-1\u001b[2J');
		INSERT INTO siem.rule_state (rule_id, rule_version, covered_until, last_error, disabled_at)
		VALUES ('quet-cong', 1, '2026-12-24T08:00:00Z', 'error', '2026-12-24T08:30:00Z');
		INSERT INTO siem.rule_gaps (rule_id, kind, from_time, to_time, reason, created_at)
		VALUES ('quet-cong', 'ingest_range', '2026-12-20T00:00:00Z', '2026-12-21T00:00:00Z', 'catch_up_limit', '2026-12-24T01:00:00Z'),
		       ('do-mat-khau', 'event_window', '2026-12-24T07:00:00Z', '2026-12-24T07:05:00Z', 'limit', '2026-12-24T02:00:00Z');`); err != nil {
		t.Fatalf("chèn dữ liệu: %v", err)
	}
	// Tuổi mốc đổi theo giờ chạy bài, nên bỏ cột đó trước khi so.
	var rows []string
	for line := range strings.SplitSeq(strings.TrimSuffix(status(), "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 8 && fields[0] != "RULE" {
			fields[3] = "AGE"
		}
		rows = append(rows, strings.Join(fields, " "))
	}
	want := []string{
		"RULE VERSION COVERED_UNTIL AGE LAST_OK ERROR DISABLED_AT OWNER",
		`do-mat-khau 2 2026-12-24T09:00:00Z AGE 2026-12-24T09:01:00Z - - may-1\x1b[2J`,
		"quet-cong 1 2026-12-24T08:00:00Z AGE - error 2026-12-24T08:30:00Z -",
		"",
		"newest gaps (at most 20):",
		"RULE KIND FROM TO REASON",
		"do-mat-khau event_window 2026-12-24T07:00:00Z 2026-12-24T07:05:00Z limit",
		"quet-cong ingest_range 2026-12-20T00:00:00Z 2026-12-21T00:00:00Z catch_up_limit",
	}
	if got := strings.Join(rows, "\n"); got != strings.Join(want, "\n") {
		t.Errorf("rule status:\n%s\nmuốn:\n%s", got, strings.Join(want, "\n"))
	}
}
