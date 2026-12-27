//go:build integration

package siemctl

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/recovery"
)

// Hai chỗ ghi mà lab không chạy được từ đầu tới cuối: `backup run` cần PostgreSQL đang đẩy WAL ra ngoài, và
// phần đóng cảnh báo của `smoke` cần cả đường ống. Bài ở đây gọi đúng hàm mà hai lệnh đó gọi.

// TestAudit_BackupAndSmokeRecorded: kết quả sao lưu, tốt hay hỏng, và mỗi cảnh báo thử bị đóng đều để lại dòng;
// không còn gì để đóng thì không có dòng.
func TestAudit_BackupAndSmokeRecorded(t *testing.T) {
	t.Parallel()
	pg := testkit.MigratedPostgres(t)
	conn, err := pgx.Connect(t.Context(), pg.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	env := []string{"SIEM_OPERATOR=test-op"}

	if err := recordBackup(t.Context(), conn, env, recovery.Backup{Label: "20261228-010000F"}, nil); err != nil {
		t.Fatalf("ghi bản tốt: %v", err)
	}
	if err := recordBackup(t.Context(), conn, env, recovery.Backup{}, errors.New("pgbackrest hỏng")); err != nil {
		t.Fatalf("ghi lượt hỏng: %v", err)
	}

	at := time.Date(2026, 12, 28, 1, 0, 0, 0, time.UTC)
	id, _, err := alert.NewStore(conn).Record(t.Context(), uuid.New(), alert.Firing{
		RuleID: smokeRule, RuleVersion: 1, RuleName: "đường đi", Severity: alert.SeverityInfo, RuleQuery: "source_id=smoke",
		Entity: []ids.EntityField{{Name: "device.hostname", Value: "thu-1"}}, WindowStart: at, WindowEnd: at.Add(time.Minute),
		EventCount: 1, FirstEventTime: at, LastEventTime: at, SourceIDs: []string{"smoke"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := closeSmokeAlerts(t.Context(), conn, env); err != nil {
			t.Fatalf("closeSmokeAlerts: %v", err)
		}
	}

	rows, err := audit.List(t.Context(), conn, 10)
	if err != nil {
		t.Fatal(err)
	}
	want := []struct{ action, object, detail string }{
		{"backup.run", "", `{"label":"20261228-010000F","ok":true}`},
		{"backup.run", "", `{"label":"","ok":false}`},
		{"alert.close", id.String(), `{"by":"siemctl smoke","verdict":"benign"}`},
	}
	if len(rows) != len(want) {
		t.Fatalf("có %d dòng, muốn %d: %+v", len(rows), len(want), rows)
	}
	for i, w := range want {
		if r := rows[i]; r.Actor != "cli:test-op" || r.Action != w.action || r.Object != w.object || r.Detail != w.detail {
			t.Errorf("dòng %d = %+v, muốn %+v", i+1, r, w)
		}
	}
}
