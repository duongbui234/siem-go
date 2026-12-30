//go:build integration

package siemctl

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/lookup"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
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

// TestAudit_FeedKeyRecorded_T11: "feed key" niêm khoá bằng khoá bản cài rồi cất, ghi đúng một dòng feed.key; chuỗi khoá
// không nằm trong cột đã cất, trong dòng kiểm toán hay trong lời in ra. Không danh sách đi kèm nào đòi khoá, nên bài gọi
// thẳng hàm mà lệnh gọi.
func TestAudit_FeedKeyRecorded_T11(t *testing.T) {
	t.Parallel()
	pg := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, pg)
	conn, err := pgx.Connect(t.Context(), pg.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	raw := secretbox.NewKey()
	key, err := secretbox.ParseKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := install.BindKey(t.Context(), conn, identity.ID, key); err != nil {
		t.Fatal(err)
	}
	env := []string{"SIEM_OPERATOR=test-op", "SIEM_INSTALL_KEY=" + raw.Reveal()}

	const typed = "KHOA-BI-MAT-42"
	var out bytes.Buffer
	in := Stdin{Reader: strings.NewReader(typed + "\n")}
	if err := setFeedKey(t.Context(), conn, env, "co_khoa", in, &out); err != nil {
		t.Fatalf("setFeedKey: %v", err)
	}
	var sealed []byte
	if err := conn.QueryRow(t.Context(), "SELECT key_sealed FROM siem.feeds WHERE name = 'co_khoa'").Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	plain, err := key.Open(sealed, lookup.FeedKeyBinding("co_khoa")...)
	if err != nil || string(plain) != typed || bytes.Contains(sealed, []byte(typed)) {
		t.Errorf("khoá đã cất không mở lại đúng, hay còn nguyên chữ: %v", err)
	}
	rows, err := audit.List(t.Context(), conn, 10)
	if err != nil {
		t.Fatal(err)
	}
	all := fmt.Sprintf("%+v", rows)
	if len(rows) != 1 || rows[0].Action != lookup.ActionFeedKey || rows[0].Object != "co_khoa" {
		t.Errorf("kiểm toán = %s", all)
	}
	if strings.Contains(all, typed) || strings.Contains(out.String(), typed) {
		t.Errorf("khoá lọt ra kiểm toán hay đầu ra")
	}
}
