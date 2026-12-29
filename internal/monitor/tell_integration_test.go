//go:build integration

package monitor_test

import (
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/reconcile"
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
	check("mở nhẹ", "mail backup-late:open")
	b.ran(t, "archive", nil, late)
	check("thấy lại", "mail backup-late:open")
	b.ran(t, "archive", nil, lateUp)
	all := []string{"mail backup-late:open", "mail backup-late:urgent!", "phone backup-late:urgent!"}
	check("thành gấp", all...)
	check("lượt sau", all...)

	b.exec(t, "UPDATE siem.health_issues SET opened_at = opened_at - interval '25 hours', urgent_at = urgent_at - interval '24 hours'")
	all = []string{"mail backup-late:open", "mail backup-late:remind!", "mail backup-late:urgent!", "phone backup-late:remind!", "phone backup-late:urgent!"}
	check("sau 25 giờ", all...)
	check("chỉ nhắc một lần", all...)

	b.ran(t, "archive", nil)
	check("hết", all...)
	b.ran(t, "archive", nil, full)
	check("một sự cố khác, gấp từ đầu", append([]string{"mail archive-full:open!"}, "mail backup-late:open", "mail backup-late:remind!", "mail backup-late:urgent!", "phone archive-full:open!", "phone backup-late:remind!", "phone backup-late:urgent!")...)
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
	if diff := cmp.Diff([]string{"mail backup-late:open"}, b.told(t)); diff != "" {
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
	if diff := cmp.Diff([]string{"mail backup-late:open", "phone backup-late:open"}, b.told(t)); diff != "" {
		t.Errorf("mail đang đỏ (-muốn +được):\n%s", diff)
	}
	b.exec(t, "UPDATE siem.notify_channels SET urgent_only = true WHERE name = 'mail'")
	b.ran(t, "wal-check", nil, wal)
	b.open(t)
	if diff := cmp.Diff([]string{"mail backup-late:open", "phone backup-late:open"}, b.told(t)); diff != "" {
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

// TestIssues_AuditCopyWaitsForKafka: Kafka chết thì cửa nhận đã nói, nên "bản sao kiểm toán trễ" không thành tin thứ hai;
// không gì khác giải thích thì chính nó là tin. TestAudit_ExportStuck_INV06 giữ cho gói audit dùng đúng khoá này.
func TestIssues_AuditCopyWaitsForKafka(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		cause []lease.Problem
		want  []string
	}{
		{"không ai giải thích", nil, []string{"mail audit-copy-late:open"}},
		{"cửa nhận đang hỏng", []lease.Problem{{Key: "ingest-failing", Urgent: true, Text: "x"}}, []string{"mail ingest-failing:open!"}},
		{"không đo được hàng đợi", []lease.Problem{{Key: "queue-unmeasured", Urgent: true, Text: "x"}}, []string{"mail queue-unmeasured:open!"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := newBench(t)
			b.exec(t, "INSERT INTO siem.notify_channels (name, kind, target) VALUES ('mail', 'email', 'x')")
			b.jobs = append(b.jobs, audit.ExportJobName)
			b.ran(t, "wal-check", nil, tt.cause...)
			b.ran(t, audit.ExportJobName, nil, lease.Problem{Key: "audit-copy-late", Text: "bản sao trễ"})
			b.open(t)
			b.exec(t, "UPDATE siem.health_issues SET opened_at = opened_at - interval '7 minutes', urgent_at = urgent_at - interval '7 minutes'")
			b.open(t)
			if diff := cmp.Diff(tt.want, b.told(t)); diff != "" {
				t.Errorf("tin (-muốn +được):\n%s", diff)
			}
		})
	}
}

// TestIssues_StalledWatermarkIsOneMessage: mốc đối soát đứng vì kho thiếu, hay vì việc đối soát không chạy, thì nguyên nhân đã có
// tin. Mốc đứng mà không gì khác giải thích thì chính nó là tin, và bản lưu trễ theo nó không thành tin thứ hai.
func TestIssues_StalledWatermarkIsOneMessage(t *testing.T) {
	t.Parallel()
	stalled := lease.Problem{Key: "reconcile-late", Text: "mốc đứng"}
	behind := lease.Problem{Key: "archive-late", Text: "bản lưu trễ"}
	for _, tt := range []struct {
		name  string
		cause func(t *testing.T, b *bench)
		want  []string
	}{
		{name: "không ai giải thích", cause: func(*testing.T, *bench) {}, want: []string{"mail reconcile-late:open"}},
		{name: "kho thiếu không bù được", cause: func(t *testing.T, b *bench) {
			t.Helper()
			b.ran(t, reconcile.JobName, nil, lease.Problem{Key: "reconcile-stuck", Urgent: true, Text: "kho thiếu"})
		}, want: []string{"mail reconcile-stuck:open!"}},
		{name: "việc đối soát không chạy", cause: func(t *testing.T, b *bench) {
			t.Helper()
			b.exec(t, "INSERT INTO siem.job_state (job, period, registered_at) VALUES ($1, '1 minute', now() - interval '1 hour')", reconcile.JobName)
			b.exec(t, "INSERT INTO siem.run_spans VALUES (now() - interval '1 day', now())")
		}, want: []string{"mail job-late:reconcile:open!"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := newBench(t)
			b.jobs = append(b.jobs, reconcile.WatermarkJobName)
			b.exec(t, "INSERT INTO siem.notify_channels (name, kind, target) VALUES ('mail', 'email', 'x')")
			tt.cause(t, b)
			b.ran(t, reconcile.WatermarkJobName, nil, stalled)
			b.ran(t, "archive", nil, behind)
			b.open(t)
			b.exec(t, "UPDATE siem.health_issues SET opened_at = opened_at - interval '7 minutes', urgent_at = urgent_at - interval '7 minutes'")
			b.open(t)
			if diff := cmp.Diff(tt.want, b.told(t)); diff != "" {
				t.Errorf("tin (-muốn +được):\n%s", diff)
			}
		})
	}
}

// TestIssues_ArchiveCatchesUpAfterWatermark: mốc chạy lại rồi thì bản lưu còn trễ tới lượt xuất kế. Quãng đó, cộng mười phút,
// không được thành một tin về chuyện đang tự khỏi; quá nữa mà còn trễ thì bản lưu hỏng vì chuyện riêng.
func TestIssues_ArchiveCatchesUpAfterWatermark(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.jobs = append(b.jobs, reconcile.WatermarkJobName)
	b.exec(t, "INSERT INTO siem.notify_channels (name, kind, target) VALUES ('mail', 'email', 'x')")
	// check lùi giờ đóng của reconcile-late thêm age, chạy một lượt, rồi so tin.
	check := func(what, age string, list ...string) {
		t.Helper()
		b.exec(t, "UPDATE siem.health_issues SET closed_at = closed_at - $1::interval", age)
		b.open(t)
		if diff := cmp.Diff(list, b.told(t)); diff != "" {
			t.Errorf("%s (-muốn +được):\n%s", what, diff)
		}
	}
	b.ran(t, reconcile.WatermarkJobName, nil, lease.Problem{Key: "reconcile-late", Text: "mốc đứng"})
	b.ran(t, "archive", nil, lease.Problem{Key: "archive-late", Text: "bản lưu trễ"})
	b.open(t)
	b.exec(t, "UPDATE siem.health_issues SET opened_at = opened_at - interval '7 minutes'")
	one := []string{"mail reconcile-late:open"}
	check("mốc đứng", "0 minutes", one...)
	b.ran(t, reconcile.WatermarkJobName, nil)
	check("mốc vừa chạy lại", "0 minutes", one...)
	check("ba mươi lăm phút sau, lượt xuất chưa tới", "35 minutes", one...)
	check("gần một giờ sau mà bản lưu vẫn trễ", "15 minutes", "mail archive-late:open", "mail reconcile-late:open")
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
	if diff := cmp.Diff([]string{"mail backup-late:urgent!", "mail wal-late:open"}, b.told(t)); diff != "" {
		t.Errorf("kênh vừa khai (-muốn +được):\n%s", diff)
	}
	b.ran(t, "wal-check", errBroken)
	b.exec(t, "UPDATE siem.health_issues SET opened_at = opened_at - interval '25 hours' WHERE issue_key = 'wal-late'")
	b.open(t)
	if diff := cmp.Diff([]string{"mail backup-late:urgent!", "mail wal-late:open", "mail wal-late:remind"}, b.told(t)); diff != "" {
		t.Errorf("việc hỏng mà sự cố của nó đã mở 25 giờ (-muốn +được):\n%s", diff)
	}
}
