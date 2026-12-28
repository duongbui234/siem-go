//go:build integration

package siemctl

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// TestSmoke_OverlappingWindows: cửa sổ của luật gối nhau nên cảnh báo thử có thể mang đầu cửa sổ bất kỳ trong số cửa sổ
// chứa dòng thử. Chặng "luật" phải tìm ra nó theo luật và tên máy; tính trước mã từ giờ của dòng log thì hụt. Ở đây
// cảnh báo nằm ở cửa sổ sớm nhất, lệch nửa cửa sổ, và tên máy khác thì chưa thấy gì.
func TestSmoke_OverlappingWindows(t *testing.T) {
	t.Parallel()
	pg := testkit.MigratedPostgres(t)
	conn, err := pgx.Connect(t.Context(), pg.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })

	at := time.Date(2026, 12, 28, 9, 6, 0, 0, time.UTC)
	start := at.Truncate(5 * time.Minute).Add(-150 * time.Second) // 09:02:30, không phải 09:05
	id, _, err := alert.NewStore(conn).Record(t.Context(), uuid.New(), alert.Firing{
		RuleID: smokeRule, RuleVersion: 1, RuleName: "đường đi", Severity: alert.SeverityInfo, RuleQuery: "source_id=smoke",
		Entity:      []ids.EntityField{{Name: "device.hostname", Value: "thu-1"}},
		WindowStart: start, WindowEnd: start.Add(5 * time.Minute),
		EventCount: 1, FirstEventTime: at, LastEventTime: at, SourceIDs: []string{"smoke"},
	})
	if err != nil {
		t.Fatal(err)
	}

	r := &smokeRun{conn: conn, host: "thu-1"}
	a, err := r.fired(t.Context())
	if err != nil || a.state != passed || r.alert != id.String() {
		t.Errorf("fired = %+v, %v, cảnh báo %q; muốn đạt với %s", a, err, r.alert, id)
	}
	other := &smokeRun{conn: conn, host: "thu-2"}
	if a, err := other.fired(t.Context()); err != nil || a.state != waiting || other.alert != "" {
		t.Errorf("tên máy khác: fired = %+v, %v; muốn còn chờ", a, err)
	}
}
