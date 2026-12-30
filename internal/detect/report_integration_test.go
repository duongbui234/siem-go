//go:build integration

package detect_test

import (
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/detect"
)

// Seam: detect.Realtime.Report, Lost và việc rule-check trên PostgreSQL thật bằng tài khoản siem_app.

// report dựng một bản tin của luật rule bản 1, khoảng [from, from+span].
func report(rule string, state detect.ReportState, reason string, from time.Time, span time.Duration) detect.Report {
	return detect.Report{RuleID: rule, Version: 1, State: state, Reason: reason, From: from, To: from.Add(span)}
}

// gaps trả mỗi khoảng hở thành một dòng "luật lý-do số-giây số-đã-bỏ", xếp theo luật rồi lý do.
func gaps(t *testing.T, admin *pgxpool.Pool) []string {
	t.Helper()
	rows, err := admin.Query(t.Context(), `SELECT format('%s %s %s %s', rule_id, reason,
    round(extract(epoch FROM to_time - from_time))::int, coalesce(dropped::text, '-')) FROM siem.rule_gaps ORDER BY rule_id, reason, from_time`)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return append([]string{}, out...)
}

// ruleHealth đọc trạng thái và lỗi của một luật như trang sức khoẻ đọc.
func ruleHealth(t *testing.T, admin *pgxpool.Pool, rule string) (detect.HealthState, string) {
	t.Helper()
	all, err := detect.ReadHealth(t.Context(), admin)
	if err != nil {
		t.Fatalf("ReadHealth: %v", err)
	}
	return all[rule].State, all[rule].Error
}

// TestRealtime_Report_T16: bản tin ngắt thành một khoảng hở nới dần theo nhịp và làm luật "hỏng"; bật lại thì hết lỗi.
// Gửi lại không đổi gì; bản tin của phiên bản cũ ghi khoảng hở mà không đánh dấu hỏng; luật lạ hay đã gỡ thì đếm và bỏ.
func TestRealtime_Report_T16(t *testing.T) {
	t.Parallel()
	l := liveJobs(t, nil, liveYAML("a"), liveYAML("b"), liveYAML("go"))
	exec(t, l.admin, "UPDATE siem.rules SET removed_at = now() WHERE rule_id = 'go'")
	from := windowStart()
	send := func(reports ...detect.Report) detect.Applied {
		t.Helper()
		out, err := l.realtime.Report(t.Context(), reports)
		if err != nil {
			t.Fatalf("Report: %v", err)
		}
		return out
	}
	if state, _ := ruleHealth(t, l.admin, "a"); state != detect.HealthOK {
		t.Errorf("luật tức thời chưa khớp gì = %s, muốn ok chứ không phải chưa chạy", state)
	}

	disabled := report("a", detect.RuleDisabled, contract.ReasonMatcherPanic, from, time.Minute)
	send(disabled)
	send(report("a", detect.RuleDisabled, contract.ReasonMatcherPanic, from, 3*time.Minute), disabled)
	if state, last := ruleHealth(t, l.admin, "a"); state != detect.HealthBroken || last != contract.ReasonMatcherPanic {
		t.Errorf("đang bị ngắt = %s %q", state, last)
	}
	send(report("a", detect.RuleResumed, contract.ReasonMatcherPanic, from, 5*time.Minute))
	if state, last := ruleHealth(t, l.admin, "a"); state != detect.HealthOK || last != "" {
		t.Errorf("bật lại = %s %q, muốn ok", state, last)
	}

	stale := report("b", detect.RuleDisabled, contract.ReasonMatcherCPU, from, time.Minute)
	stale.Version = 2
	got := send(stale, report("la", detect.RuleDisabled, contract.ReasonMatcherCPU, from, time.Minute),
		report("go", detect.RuleDisabled, contract.ReasonMatcherCPU, from, time.Minute))
	if diff := cmp.Diff(detect.Applied{Unknown: 1, Removed: 1}, got); diff != "" {
		t.Errorf("Applied (-muốn +nhận):\n%s", diff)
	}
	if state, last := ruleHealth(t, l.admin, "b"); state != detect.HealthOK || last != "" {
		t.Errorf("bản tin của phiên bản khác làm b = %s %q", state, last)
	}
	want := []string{"a matcher_panic 300 -", "b matcher_cpu 60 -"}
	if diff := cmp.Diff(want, gaps(t, l.admin)); diff != "" {
		t.Errorf("khoảng hở (-muốn +nhận):\n%s", diff)
	}
}

// TestRealtime_Truncated_INV10: phần bị bỏ vì trần thành khoảng hở mang số đã bỏ cộng dồn, và luật "chạy thiếu". Khoảng
// rỗng (đầu bằng cuối, dưới một micro giây) vẫn ghi được.
func TestRealtime_Truncated_INV10(t *testing.T) {
	t.Parallel()
	l := liveJobs(t, nil, liveYAML("a"), liveYAML("b"))
	from := windowStart()
	cut := func(rule string, span time.Duration, dropped uint64) detect.Report {
		r := report(rule, detect.RuleTruncated, contract.ReasonRateLimit, from, span)
		r.Dropped = dropped
		return r
	}
	if _, err := l.realtime.Report(t.Context(), []detect.Report{cut("a", time.Second, 100), cut("a", 2*time.Second, 300), cut("a", time.Second, 100), cut("b", 500, 1)}); err != nil {
		t.Fatalf("Report: %v", err)
	}
	want := []string{"a rate_limit 2 300", "b rate_limit 0 1"}
	if diff := cmp.Diff(want, gaps(t, l.admin)); diff != "" {
		t.Errorf("khoảng hở (-muốn +nhận):\n%s", diff)
	}
	if state, _ := ruleHealth(t, l.admin, "a"); state != detect.HealthPartial {
		t.Errorf("luật bị cắt = %s, muốn partial", state)
	}
}

// TestRealtime_Lost_INV06: bản ghi của alert bị xoá trước khi đọc thành khoảng hở của mọi luật tức thời đang bật, không
// phải của luật nháp; gọi lại không thêm dòng.
func TestRealtime_Lost_INV06(t *testing.T) {
	t.Parallel()
	l := liveJobs(t, nil, liveYAML("a"), liveYAML("b"), liveYAML("nhap"))
	exec(t, l.admin, "UPDATE siem.rules SET mode = 'draft' WHERE rule_id = 'nhap'")
	from := windowStart()
	for range 2 {
		if err := l.realtime.Lost(t.Context(), from, from.Add(time.Minute)); err != nil {
			t.Fatalf("Lost: %v", err)
		}
	}
	want := []string{"a alert_lost 60 -", "b alert_lost 60 -"}
	if diff := cmp.Diff(want, gaps(t, l.admin)); diff != "" {
		t.Errorf("khoảng hở (-muốn +nhận):\n%s", diff)
	}
}

// TestRuleCheck_Realtime_INV06: rule-check giữ mốc của luật tức thời, ghi quãng tạm dừng khi bật lại, báo gấp khi matcher
// ngắt luật và quên lỗi đã im nhịp quá năm phút.
func TestRuleCheck_Realtime_INV06(t *testing.T) {
	t.Parallel()
	admin, cfg := database(t)
	seed(t, admin, liveYAML("a"))
	app := connect(t, cfg.PostgresDSN)
	run := func() []string {
		t.Helper()
		out, err := detect.CheckJob(app, slog.New(slog.DiscardHandler), nil).Run(t.Context(), nil)
		if err != nil {
			t.Fatalf("CheckJob: %v", err)
		}
		keys := []string{}
		for _, p := range out.Problems {
			if p.Urgent {
				p.Key += "!"
			}
			keys = append(keys, p.Key)
		}
		return keys
	}
	exec(t, admin, "INSERT INTO siem.run_spans VALUES (now() - interval '3 hours', now())")
	if got := run(); len(got) != 0 {
		t.Errorf("luật vừa bật = %v, muốn không sự cố", got)
	}

	// Tạm dừng một giờ rồi bật lại: mốc cũ tới lúc bật lại là quãng không xét.
	exec(t, admin, "UPDATE siem.rule_state SET covered_until = now() - interval '1 hour' WHERE rule_id = 'a'")
	exec(t, admin, "UPDATE siem.rules SET resumed_at = now() - interval '1 minute' WHERE rule_id = 'a'")
	if diff := cmp.Diff([]string{"rule-gap:a"}, run()); diff != "" {
		t.Errorf("vừa bật lại (-muốn +nhận):\n%s", diff)
	}
	run()
	if got := gaps(t, admin); len(got) != 1 || !strings.HasPrefix(got[0], "a paused 3540") {
		t.Errorf("khoảng hở = %v, muốn đúng một khoảng tạm dừng 59 phút", got)
	}

	exec(t, admin, "UPDATE siem.rule_state SET last_error = 'matcher_cpu', error_since = now(), last_run_at = now() WHERE rule_id = 'a'")
	if diff := cmp.Diff([]string{"rule-matcher:a!", "rule-gap:a"}, run()); diff != "" {
		t.Errorf("đang bị ngắt (-muốn +nhận):\n%s", diff)
	}
	exec(t, admin, "UPDATE siem.rule_state SET last_run_at = now() - interval '6 minutes' WHERE rule_id = 'a'")
	exec(t, admin, "UPDATE siem.rule_gaps SET created_at = now() - interval '25 hours'")
	if got := run(); len(got) != 0 {
		t.Errorf("nhịp đã im 6 phút = %v, muốn lỗi được quên", got)
	}

	exec(t, admin, `INSERT INTO siem.rule_gaps (rule_id, kind, from_time, to_time, reason) VALUES ('a', 'ingest_range', now() - interval '1 minute', now(), 'rate_limit')`)
	if diff := cmp.Diff([]string{"rule-uncovered:a!", "rule-gap:a"}, run()); diff != "" {
		t.Errorf("chạm trần tín hiệu (-muốn +nhận):\n%s", diff)
	}
}
