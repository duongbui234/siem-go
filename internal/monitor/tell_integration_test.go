//go:build integration

package monitor_test

import (
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/lease"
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

	b.exec(t, "UPDATE siem.health_issues SET opened_at = opened_at - interval '25 hours', urgent_at = urgent_at - interval '24 hours'")
	all = []string{"mail archive-late:open", "mail archive-late:remind!", "mail archive-late:urgent!", "phone archive-late:remind!", "phone archive-late:urgent!"}
	check("sau 25 giờ", all...)
	check("chỉ nhắc một lần", all...)

	b.ran(t, "archive", nil)
	check("hết", all...)
	b.ran(t, "archive", nil, full)
	check("một sự cố khác, gấp từ đầu", append([]string{"mail archive-full:open!"}, "mail archive-late:open", "mail archive-late:remind!", "mail archive-late:urgent!", "phone archive-full:open!", "phone archive-late:remind!", "phone archive-late:urgent!")...)
}

// TestIssues_SameTxAsMessage_INV05: sự cố và tin của nó cùng có hoặc cùng không. Ở đây hộp thư chờ từ chối ghi, nên sự cố cũng không được mở.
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

// TestIssues_OneCauseOneMessage: ClickHouse chết thì mười phút sau có năm sự cố, và người đang ngủ chỉ cần một tin. Hệ quả đợi sáu phút xem nguyên nhân có lộ ra không, im suốt lúc nguyên nhân còn mở và mười phút sau đó; quá nữa mà vẫn hỏng thì là chuyện riêng của nó. Việc không đụng tới
// ClickHouse mà trễ thì báo ngay, và lời nhắc 24 giờ không bị che.
func TestIssues_OneCauseOneMessage(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.onStore = []string{"reconcile"}
	b.exec(t, "INSERT INTO siem.notify_channels (name, kind, target) VALUES ('mail', 'email', 'x')")
	ages := func(where, ago string) {
		t.Helper()
		b.exec(t, "UPDATE siem.health_issues SET opened_at = opened_at - $1::interval, urgent_at = urgent_at - $1::interval WHERE "+where, ago)
	}
	check := func(what string, list ...string) {
		t.Helper()
		b.open(t)
		if diff := cmp.Diff(append([]string{}, list...), append([]string{}, b.told(t)...)); diff != "" {
			t.Errorf("%s (-muốn +được):\n%s", what, diff)
		}
	}
	slowRule := lease.Problem{Key: "rule-late:do-mat-khau", Text: "luật chậm"}

	b.ran(t, "archive", nil, slowRule)
	check("luật trễ, chưa biết vì sao")
	b.ran(t, "wal-check", nil, lease.Problem{Key: "store-late", Urgent: true, Text: "log chưa vào kho"})
	ages("issue_key = 'rule-late:do-mat-khau'", "7 minutes")
	b.exec(t, "INSERT INTO siem.job_state (job, period, registered_at) VALUES ('reconcile', '1 minute', now() - interval '1 hour')")
	b.exec(t, "INSERT INTO siem.run_spans VALUES (now() - interval '1 day', now())")
	want(t, "ba sự cố đang mở", b.open(t), "store-late/wal-check!", "job-late:reconcile/issues!", "rule-late:do-mat-khau/archive")
	ages("issue_key = 'job-late:reconcile'", "7 minutes")
	one := []string{"mail store-late:open!"}
	check("kho chết: chỉ nguyên nhân", one...)

	b.ran(t, "wal-check", nil)
	check("kho vừa sống lại, luật đang đuổi", one...)
	b.exec(t, "UPDATE siem.health_issues SET closed_at = closed_at - interval '11 minutes' WHERE closed_at IS NOT NULL")
	own := []string{"mail job-late:reconcile:open!", "mail rule-late:do-mat-khau:open", "mail store-late:open!"}
	check("mười một phút sau mà vẫn hỏng: chuyện riêng", own...)

	// Việc archive không khai là cần kho, nên nó trễ thì báo ngay, dù kho lại đang chết.
	b.ran(t, "wal-check", nil, lease.Problem{Key: "store-late", Urgent: true, Text: "log chưa vào kho"})
	b.exec(t, "UPDATE siem.job_state SET last_ok_at = now() - interval '1 hour' WHERE job = 'archive'")
	b.exec(t, "TRUNCATE siem.outbox")
	b.open(t)
	if got := b.told(t); !slices.Contains(got, "mail job-late:archive:open!") {
		t.Errorf("việc không cần kho mà trễ: %v", got)
	}
	ages("issue_key = 'job-late:reconcile'", "25 hours")
	b.open(t)
	if got := b.told(t); !slices.Contains(got, "mail job-late:reconcile:remind!") {
		t.Errorf("hệ quả mở quá 24 giờ thì phải nhắc, dù nguyên nhân còn mở: %v", got)
	}
}

// TestIssues_SearchLateOutlivesItsCause: đo thật thì ClickHouse chết hai phút là search-late mở, sáu phút store-late mới mở; và kho sống lại rồi search-late còn mở nửa giờ, vì cửa sổ của nó vẫn chứa đoạn hỏng. Cả hai đầu đều không được thành tin thứ hai. Còn mở lâu hơn thế thì kho chậm thật.
func TestIssues_SearchLateOutlivesItsCause(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.exec(t, "INSERT INTO siem.notify_channels (name, kind, target) VALUES ('mail', 'email', 'x')")
	slow := lease.Problem{Key: "search-late", Urgent: true, Text: "log vào kho trễ"}
	check := func(what, age string, list ...string) {
		t.Helper()
		b.exec(t, "UPDATE siem.health_issues SET opened_at = opened_at - $1::interval, urgent_at = urgent_at - $1::interval, closed_at = closed_at - $1::interval", age)
		b.open(t)
		if diff := cmp.Diff(append([]string{}, list...), append([]string{}, b.told(t)...)); diff != "" {
			t.Errorf("%s (-muốn +được):\n%s", what, diff)
		}
	}
	b.ran(t, "archive", nil, slow)
	check("vừa mở", "0 minutes")
	check("bốn phút rưỡi, store-late chưa kịp mở", "4 minutes 30 seconds")
	b.ran(t, "wal-check", nil, lease.Problem{Key: "store-late", Urgent: true, Text: "log chưa vào kho"})
	one := []string{"mail store-late:open!"}
	check("store-late mở", "10 minutes", one...)
	b.ran(t, "wal-check", nil)
	check("kho sống lại", "0 minutes", one...)
	check("ba mươi lăm phút sau", "35 minutes", one...)
	check("gần một giờ sau mà vẫn trễ", "20 minutes", "mail search-late:open!", "mail store-late:open!")
}

// TestIssues_NewChannelHearsOnce: kênh khai lúc đang có sự cố thì nhận đúng một tin về mỗi cái, với lý do gần nhất. Việc hỏng, nên không ai biết gì mới về sự cố của nó, thì lời nhắc vẫn tới.
func TestIssues_NewChannelHearsOnce(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.ran(t, "archive", nil, late)
	b.open(t)
	b.ran(t, "archive", nil, lateUp)
	b.ran(t, "wal-check", nil, wal)
	b.open(t)
	b.exec(t, "INSERT INTO siem.notify_channels (name, kind, target) VALUES ('mail', 'email', 'x')")
	b.open(t)
	if diff := cmp.Diff([]string{"mail archive-late:urgent!", "mail wal-late:open"}, b.told(t)); diff != "" {
		t.Errorf("kênh vừa khai (-muốn +được):\n%s", diff)
	}
	b.ran(t, "wal-check", errBroken)
	b.exec(t, "UPDATE siem.health_issues SET opened_at = opened_at - interval '25 hours' WHERE issue_key = 'wal-late'")
	b.open(t)
	if diff := cmp.Diff([]string{"mail archive-late:urgent!", "mail wal-late:open", "mail wal-late:remind"}, b.told(t)); diff != "" {
		t.Errorf("việc hỏng mà sự cố của nó đã mở 25 giờ (-muốn +được):\n%s", diff)
	}
}
