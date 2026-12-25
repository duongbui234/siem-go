//go:build integration

package monitor_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
)

// told trả mọi tin đang chờ, dạng "kênh khoá:vì sao", thêm "!" khi gấp, xếp theo chữ.
func (b *bench) told(t *testing.T) []string {
	t.Helper()
	rows, err := b.admin.Query(t.Context(), `SELECT c.name || ' ' || (o.payload->>'key') || ':' || split_part(o.ref_id, ':', 2) || CASE WHEN (o.payload->>'urgent')::boolean THEN '!' ELSE '' END
FROM siem.outbox AS o JOIN siem.notify_channels AS c ON c.id = o.channel_id WHERE o.payload->>'why' = split_part(o.ref_id, ':', 2) AND o.payload->>'opened_at' IS NOT NULL ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestIssues_EscalationReachesUrgentOnly: mỗi chuyện đúng một tin cho mỗi kênh, dù thấy lại bao nhiêu lượt. Kênh chỉ nhận chuyện gấp không nghe gì lúc sự cố còn nhẹ, và được báo đúng lúc nó thành gấp. Còn mở sau 24 giờ thì nhắc một lần. Kênh đã tắt thì không nhận gì, và đóng thì không ai được báo.
func TestIssues_EscalationReachesUrgentOnly(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.exec(t, `INSERT INTO siem.notify_channels (name, kind, target, urgent_only, enabled) VALUES ('mail', 'email', 'x', false, true), ('phone', 'telegram', 'x', true, true), ('off', 'email', 'x', false, false)`)
	check := func(what string, want ...string) {
		t.Helper()
		b.open(t)
		if diff := cmp.Diff(want, b.told(t)); diff != "" {
			t.Errorf("%s (-muốn +được):\n%s", what, diff)
		}
	}

	b.ran(t, "archive", nil, late)
	check("mở nhẹ", "mail archive-late:open")
	b.ran(t, "archive", nil, late)
	check("thấy lại", "mail archive-late:open")
	b.ran(t, "archive", nil, lateUp)
	all := []string{"mail archive-late:open", "mail archive-late:urgent!", "phone archive-late:urgent!"}
	check("thành gấp", all...)
	check("lượt sau", all...)

	b.exec(t, "UPDATE siem.health_issues SET opened_at = opened_at - interval '25 hours'")
	all = []string{"mail archive-late:open", "mail archive-late:remind!", "mail archive-late:urgent!", "phone archive-late:remind!", "phone archive-late:urgent!"}
	check("sau 25 giờ", all...)
	check("chỉ nhắc một lần", all...)

	b.ran(t, "archive", nil)
	check("hết", all...)
	b.ran(t, "archive", nil, full)
	check("một sự cố khác, gấp từ đầu", append([]string{"mail archive-full:open!"}, "mail archive-late:open", "mail archive-late:remind!", "mail archive-late:urgent!", "phone archive-full:open!", "phone archive-late:remind!", "phone archive-late:urgent!")...)
}

// TestIssues_SameTxAsMessage_INV05: sự cố và tin của nó cùng có hoặc cùng không. Ở đây hộp thư chờ từ chối ghi, nên sự cố cũng không được mở: mở mà không có tin thì từ đó không gì báo nó nữa, vì lượt sau nó không còn là mới.
func TestIssues_SameTxAsMessage_INV05(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.exec(t, "INSERT INTO siem.notify_channels (name, kind, target) VALUES ('mail', 'email', 'x')")
	b.ran(t, "archive", nil, late)
	b.exec(t, "REVOKE INSERT ON siem.outbox FROM siem_app")
	if err := b.pass(t); err == nil {
		t.Error("lượt issues vẫn tốt khi không ghi được tin")
	}
	var open int
	if err := b.admin.QueryRow(t.Context(), "SELECT count(*) FROM siem.health_issues").Scan(&open); err != nil || open != 0 {
		t.Errorf("có %d sự cố mà không có tin nào, %v", open, err)
	}
	b.exec(t, "GRANT INSERT ON siem.outbox TO siem_app")
	b.open(t)
	if diff := cmp.Diff([]string{"mail archive-late:open"}, b.told(t)); diff != "" {
		t.Errorf("ghi lại được (-muốn +được):\n%s", diff)
	}
}

// TestIssues_RedChannelIsReplaced: kênh nhận mọi thứ đang đỏ thì kênh chỉ nhận chuyện gấp nhận thay cả chuyện nhẹ. Kênh đỏ mà vốn cũng chỉ nhận chuyện gấp thì chuyện nhẹ không phải của nó, nên không ai phải nhận thay.
func TestIssues_RedChannelIsReplaced(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.exec(t, `INSERT INTO siem.notify_channels (name, kind, target, urgent_only, failures) VALUES ('mail', 'email', 'x', false, 3), ('phone', 'telegram', 'x', true, 0)`)
	b.ran(t, "archive", nil, late)
	b.open(t)
	if diff := cmp.Diff([]string{"mail archive-late:open", "phone archive-late:open"}, b.told(t)); diff != "" {
		t.Errorf("mail đang đỏ (-muốn +được):\n%s", diff)
	}
	b.exec(t, "UPDATE siem.notify_channels SET urgent_only = true WHERE name = 'mail'")
	b.ran(t, "wal-check", nil, wal)
	b.open(t)
	if diff := cmp.Diff([]string{"mail archive-late:open", "phone archive-late:open"}, b.told(t)); diff != "" {
		t.Errorf("mail đỏ mà chỉ nhận chuyện gấp (-muốn +được):\n%s", diff)
	}
}
