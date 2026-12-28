//go:build integration

package app_test

import (
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/reconcile"
)

// Một sự kiện vào kho hai lần thì việc nền duplicate-scan của jobs thật đánh dấu đúng giờ của nó.
func TestJobs_MarksDuplicateHours_INV11(t *testing.T) {
	p := startJobs(t, "")
	hour := time.Now().UTC().Truncate(time.Hour).Add(-3 * time.Hour)
	at := hour.Add(time.Minute).Format("2006-01-02 15:04:05")
	for range 2 {
		// Câu của test, mọi mảnh do test đặt: không có giá trị người dùng nào để tiêm.
		testkit.ClickHouseExec(t, "INSERT INTO "+p.store+".events (event_id, time, received_at, expires_at, source_id)"+
			" VALUES (reinterpretAsFixedString(toUInt128(1)), '"+at+"', now64(3), now() + INTERVAL 3 DAY, 'bastion')")
	}
	// Lượt chạy lúc khởi động có thể đã xong trước khi dòng vào kho: nhờ chạy lại. Việc chưa đăng ký thì chờ.
	waitUntil(t, "duplicate-scan được đăng ký", func() bool {
		_, err := lease.ReadStatus(t.Context(), p.conn, reconcile.DuplicateJobName)
		return err == nil
	})
	if err := lease.Ask(t.Context(), p.conn, reconcile.DuplicateJobName, struct{}{}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "giờ có trùng được đánh dấu", func() bool {
		var found bool
		if err := p.conn.QueryRow(t.Context(), "SELECT EXISTS (SELECT FROM siem.duplicate_hours WHERE hour = $1)", hour).Scan(&found); err != nil {
			t.Fatal(err)
		}
		return found
	})
}
