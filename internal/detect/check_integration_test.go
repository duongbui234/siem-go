//go:build integration

package detect_test

import (
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/detect"
)

// TestRuleCheck: mốc cũ hơn chu kỳ năm phút là nhẹ, một giờ là gấp, chỉ tính lúc siem-go chạy; luật bị ngắt là gấp và không bị báo thêm là trễ; khoảng hở mới là nhẹ và hết sau 24 giờ. Luật đã gỡ khỏi tệp hay đang tạm dừng thì mốc đứng yên là đúng. Từ bốn luật cùng một chuyện thì gom một.
func TestRuleCheck(t *testing.T) {
	t.Parallel()
	admin, cfg := database(t, "a", "b", "c", "d", "e", "tam-dung")
	for i := range cfg.Rules {
		cfg.Rules[i].Every = time.Minute
		cfg.Rules[i].Paused = cfg.Rules[i].ID == "tam-dung"
	}
	app := connect(t, cfg.PostgresDSN)
	problems := func(what string, want ...string) string {
		t.Helper()
		out, err := detect.CheckJob(app, cfg.Rules).Run(t.Context(), nil)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		got, text := []string{}, ""
		for _, p := range out.Problems {
			if p.Urgent {
				p.Key += "!"
			}
			got, text = append(got, p.Key), text+p.Text+"\n"
		}
		if diff := cmp.Diff(append([]string{}, want...), got); diff != "" {
			t.Errorf("%s (-muốn +được):\n%s", what, diff)
		}
		return text
	}

	exec(t, admin, "INSERT INTO siem.run_spans VALUES (now() - interval '3 hours', now())")
	exec(t, admin, `INSERT INTO siem.rule_state (rule_id, rule_version, covered_until)
		SELECT id, 1, now() - age FROM (VALUES ('a', interval '1 minute'), ('b', interval '5 minutes'), ('c', interval '2 minutes'), ('d', interval '1 minute'), ('e', interval '0'),
			('tam-dung', interval '3 hours'), ('da-go', interval '3 hours')) AS v(id, age)`)
	problems("mọi luật kịp, hai luật không chạy nữa thì không xét")

	exec(t, admin, "UPDATE siem.rule_state SET covered_until = now() - interval '7 minutes' WHERE rule_id = 'a'")
	exec(t, admin, "UPDATE siem.rule_state SET covered_until = now() - interval '62 minutes' WHERE rule_id = 'b'")
	exec(t, admin, "UPDATE siem.rule_state SET disabled_at = now(), last_error = 'timeout', covered_until = now() - interval '2 hours' WHERE rule_id = 'c'")
	exec(t, admin, `INSERT INTO siem.rule_gaps (rule_id, kind, from_time, to_time, reason, created_at) VALUES
		('d', 'event_window', '2026-12-26 01:00Z', '2026-12-26 01:05Z', 'limit', now()), ('d', 'event_window', '2026-12-26 03:00Z', '2026-12-26 03:05Z', 'too_old', now()),
		('e', 'event_window', '2026-12-25 01:00Z', '2026-12-25 01:05Z', 'limit', now() - interval '25 hours'),
		('da-go', 'event_window', '2026-12-26 01:00Z', '2026-12-26 01:05Z', 'limit', now()), ('tam-dung', 'event_window', '2026-12-26 01:00Z', '2026-12-26 01:05Z', 'limit', now())`)
	text := problems("mỗi chuyện một luật", "rule-disabled:c!", "rule-late:a", "rule-late:b!", "rule-gap:d")
	for _, part := range []string{"(timeout)", "chậm 7m", "bỏ 2 quãng trong khoảng 2026-12-26T01:00:00Z tới 2026-12-26T03:05:00Z (limit, too_old)"} {
		if !strings.Contains(text, part) {
			t.Errorf("câu báo thiếu %q:\n%s", part, text)
		}
	}

	exec(t, admin, "UPDATE siem.run_spans SET started_at = now() - interval '2 minutes'")
	problems("cùng số đó, nhưng máy vừa bật hai phút", "rule-disabled:c!", "rule-gap:d")
	exec(t, admin, "UPDATE siem.run_spans SET started_at = now() - interval '3 hours'")

	exec(t, admin, "UPDATE siem.rule_state SET covered_until = now() - interval '10 minutes' WHERE rule_id IN ('d', 'e')")
	if text := problems("bốn luật cùng trễ", "rule-disabled:c!", "rule-late:many!", "rule-gap:d"); !strings.Contains(text, "4 luật") {
		t.Errorf("câu gom:\n%s", text)
	}
}
