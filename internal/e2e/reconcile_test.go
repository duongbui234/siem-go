//go:build integration

package e2e_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/reconcile"
)

// Đối soát trên cả chương trình: log vào bằng cửa thật, qua Kafka và ClickHouse thật, người vận hành đọc
// kết quả bằng siemctl (LLD 05 mục 3.3).

// reconcileNow nhờ jobs đối soát ngay, chờ lượt đó xong, và trả thứ `siemctl reconcile status` in ra.
func (in *install) reconcileNow(t *testing.T) string {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), in.pg.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(t.Context()) }()
	before, err := lease.ReadStatus(t.Context(), conn, reconcile.JobName)
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.Ask(t.Context(), conn, reconcile.JobName, struct{}{}); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(200 * time.Millisecond) {
		s, err := lease.ReadStatus(t.Context(), conn, reconcile.JobName)
		if err != nil {
			t.Fatal(err)
		}
		if s.LastOK.After(before.LastOK) {
			out, _ := in.siemctl(t, "reconcile", "status")
			return out
		}
		if time.Now().After(deadline) {
			t.Fatalf("đối soát không xong lượt nào trong một phút: %+v", s)
		}
	}
}

// TestReconcile_StatusShowsDroppedPart_INV12: kho đủ thì status nói thiếu 0. Xoá tay một khối thì ngay
// lượt sau nó nói đúng số sự kiện của khối đó và đúng những dải offset đã mất.
func TestReconcile_StatusShowsDroppedPart_INV12(t *testing.T) {
	t.Parallel()
	const n = 200
	in := newInstall(t)
	run := in.start(t)
	run.send(t, 0, n)
	run.waitStored(t, n)

	out := in.reconcileNow(t)
	if !strings.Contains(out, "events.norm: 12 partition, đã kiểm tới ") || !strings.Contains(out, "đang thiếu 0, có lý do 0") ||
		!strings.Contains(out, fmt.Sprintf("Lượt cuối xét %d sự kiện", n)) {
		t.Fatalf("kho đủ mà status in:\n%s", out)
	}

	part := run.rows(t, "SELECT _part FROM events GROUP BY _part ORDER BY count() DESC, _part LIMIT 1")[0]
	// Mỗi partition của Kafka trong khối đó: các offset liền nhau gộp lại thành dải, như status in.
	gone := run.rows(t, `SELECT concat('partition ', toString(p), ' thiếu [', toString(min(o)), ', ', toString(max(o) + 1), '), ', toString(count()), ' sự kiện')
		FROM (SELECT partition AS p, offset AS o, o - row_number() OVER (PARTITION BY p ORDER BY o) AS island FROM events WHERE _part = '`+part+`')
		GROUP BY p, island ORDER BY p, min(o)`)
	total := run.rows(t, "SELECT toString(count()) FROM events WHERE _part = '"+part+"'")[0]
	testkit.ClickHouseExec(t, "ALTER TABLE "+in.chDB+".events DROP PART '"+part+"'")

	out = in.reconcileNow(t)
	if !strings.Contains(out, "đang thiếu "+total+",") {
		t.Errorf("mất %s sự kiện mà status in:\n%s", total, out)
	}
	for _, want := range gone {
		if !strings.Contains(out, want) {
			t.Errorf("status thiếu dòng %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "thấy 1 sự cố") {
		t.Errorf("status không nói có sự cố:\n%s", out)
	}
}
