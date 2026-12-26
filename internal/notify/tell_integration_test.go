//go:build integration

package notify

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Seam: TellIssues và TellAlerts trên PostgreSQL thật, đăng nhập bằng siem_app. Ai nhận tin nào là việc của một câu SQL, và cả hai bên ghi dùng chung nó.

// tellIssue gọi TellIssues cho một sự cố trong một giao dịch của siem_app.
func (p *post) tellIssue(t *testing.T, i Issue) {
	t.Helper()
	if err := pgx.BeginFunc(t.Context(), p.app, func(tx pgx.Tx) error { return TellIssues(t.Context(), tx, []Issue{i}) }); err != nil {
		t.Fatal(err)
	}
}

// owe trả mọi tin trong hộp chờ, dạng "kênh khoá", xếp theo chữ.
func (p *post) owe(t *testing.T) []string {
	t.Helper()
	rows, err := p.admin.Query(t.Context(), `SELECT c.name || ' ' || coalesce(o.payload->>'key', o.payload->>'alert_id') || CASE WHEN o.kind = 'issue' THEN ':' || split_part(o.ref_id, ':', 2) ELSE '' END
FROM siem.outbox AS o JOIN siem.notify_channels AS c ON c.id = o.channel_id ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestTell_WhoGetsWhat: kênh nhận theo loại và mức nó chọn; kể lại cùng một chuyện thì không ai nhận thêm. Kênh đỏ mà đáng lẽ nhận thì kênh khác nhận thay, nhưng một tin kênh đỏ đã gửi xong từ trước lúc hỏng thì không: đó là chuyện cũ, không phải tin bị kẹt.
func TestTell_WhoGetsWhat(t *testing.T) {
	t.Parallel()
	p := newPost(t)
	p.exec(t, `INSERT INTO siem.notify_channels (name, kind, target, urgent_only, min_severity, enabled) VALUES ('phone', 'telegram', 'x', true, 4, true), ('off', 'email', 'x', false, 1, false)`)
	want := func(what string, list ...string) {
		t.Helper()
		if diff := cmp.Diff(list, p.owe(t)); diff != "" {
			t.Errorf("%s (-muốn +được):\n%s", what, diff)
		}
	}
	old := Issue{ID: uuid.New(), Key: "wal-late", Why: WhyOpen}
	p.tellIssue(t, old)
	p.tellIssue(t, old)
	want("chuyện nhẹ, kể hai lần", "mail wal-late:open")
	p.tellIssue(t, Issue{ID: uuid.New(), Key: "disk-low", Urgent: true, Why: WhyOpen})
	want("chuyện gấp", "mail disk-low:open", "mail wal-late:open", "phone disk-low:open")

	// mail gửi xong tin cũ, rồi hỏng. Kể lại tin cũ thì phone không nhận; chuyện mới thì có.
	p.exec(t, "UPDATE siem.outbox SET sent_at = now()")
	p.exec(t, "UPDATE siem.notify_channels SET failures = 3 WHERE name = 'mail'")
	p.tellIssue(t, old)
	want("kể lại chuyện mail đã gửi", "mail disk-low:open", "mail wal-late:open", "phone disk-low:open")
	p.tellIssue(t, Issue{ID: uuid.New(), Key: "kit-unchecked", Why: WhyOpen})
	want("chuyện mới lúc mail đỏ", "mail disk-low:open", "mail kit-unchecked:open", "mail wal-late:open", "phone disk-low:open", "phone kit-unchecked:open")

	p.exec(t, "TRUNCATE siem.outbox")
	p.exec(t, "UPDATE siem.notify_channels SET failures = 0")
	tell := func(alerts ...Alert) {
		t.Helper()
		if err := pgx.BeginFunc(t.Context(), p.app, func(tx pgx.Tx) error { return TellAlerts(t.Context(), tx, alerts) }); err != nil {
			t.Fatal(err)
		}
	}
	tell()
	tell(Alert{ID: "thap", Severity: 2}, Alert{ID: "cao", Severity: 4})
	want("cảnh báo theo mức", "mail cao", "mail thap", "phone cao")
	p.exec(t, "UPDATE siem.notify_channels SET failures = 3 WHERE name = 'mail'")
	tell(Alert{ID: "thap-2", Severity: 2})
	want("cảnh báo thấp lúc mail đỏ", "mail cao", "mail thap", "mail thap-2", "phone cao", "phone thap-2")
}
