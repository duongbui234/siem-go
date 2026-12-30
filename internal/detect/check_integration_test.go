//go:build integration

package detect_test

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/detect"
)

// TestRuleCheck: mốc cũ hơn chu kỳ năm phút là nhẹ, một giờ là gấp, chỉ tính lúc siem-go chạy; luật bị ngắt là gấp và không bị báo thêm là trễ; khoảng hở mới là nhẹ và hết sau 24 giờ. Luật đã gỡ khỏi tệp hay đang tạm dừng thì mốc đứng yên là đúng. Từ bốn luật cùng một chuyện thì gom một.
func TestRuleCheck(t *testing.T) {
	t.Parallel()
	admin, cfg := database(t, "a", "b", "c", "d", "e", "tam-dung")
	exec(t, admin, "UPDATE siem.rules SET mode = 'paused' WHERE rule_id = 'tam-dung'")
	app := connect(t, cfg.PostgresDSN)
	problems := func(what string, want ...string) string {
		t.Helper()
		out, err := detect.CheckJob(app, slog.New(slog.DiscardHandler), nil).Run(t.Context(), nil)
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

// TestRuleCheck_Resumed_INV06: quãng tạm dừng được bỏ qua có chủ ý, nên luật vừa bật lại mà chưa ghi mốc mới (kho đang
// hỏng, hay lần chạy đầu chưa xong) không phải luật chạy trễ cả quãng đó. Trễ đếm từ lúc bật lại, và câu báo nói đúng
// mốc đó.
func TestRuleCheck_Resumed_INV06(t *testing.T) {
	t.Parallel()
	admin, cfg := database(t, "a")
	app := connect(t, cfg.PostgresDSN)
	exec(t, admin, "INSERT INTO siem.run_spans VALUES (now() - interval '5 days', now())")
	exec(t, admin, "INSERT INTO siem.rule_state (rule_id, rule_version, covered_until) VALUES ('a', 1, now() - interval '3 days')")
	for _, tt := range []struct {
		since string
		want  string // chuỗi phải có trong câu báo; rỗng là không báo gì
	}{
		{"1 minute", ""},
		{"20 minutes", "chậm 20m"},
	} {
		exec(t, admin, "UPDATE siem.rules SET resumed_at = now() - interval '"+tt.since+"'")
		out, err := detect.CheckJob(app, slog.New(slog.DiscardHandler), nil).Run(t.Context(), nil)
		if err != nil {
			t.Fatalf("CheckJob: %v", err)
		}
		text := ""
		for _, p := range out.Problems {
			text += p.Key + ": " + p.Text + "\n"
		}
		if tt.want == "" && text != "" || !strings.Contains(text, tt.want) {
			t.Errorf("bật lại %s trước: sự cố = %q, muốn %q", tt.since, text, tt.want)
		}
	}
}

// TestRuleCheck_CleanupFails_INV06: dọn dòng tín hiệu cũ hỏng thì chuông của luật vẫn phải kêu. Việc trả lỗi là không
// sự cố nào được ghi, nên một câu DELETE hỏng mà thành lỗi của việc sẽ làm câm mọi chuông "luật trễ", "luật bị ngắt".
// Hỏng được ghi log để người vận hành thấy vì sao bảng phình.
func TestRuleCheck_CleanupFails_INV06(t *testing.T) {
	t.Parallel()
	admin, cfg := database(t, "a")
	app := connect(t, cfg.PostgresDSN)
	exec(t, admin, "INSERT INTO siem.run_spans VALUES (now() - interval '3 hours', now())")
	exec(t, admin, "INSERT INTO siem.rule_state (rule_id, rule_version, covered_until) VALUES ('a', 1, now() - interval '20 minutes')")
	exec(t, admin, "REVOKE DELETE ON siem.rule_signals FROM siem_app")
	var logs strings.Builder
	out, err := detect.CheckJob(app, slog.New(slog.NewTextHandler(&logs, nil)), nil).Run(t.Context(), nil)
	if err != nil {
		t.Fatalf("CheckJob = %v, muốn việc vẫn xong", err)
	}
	got := []string{}
	for _, p := range out.Problems {
		got = append(got, p.Key)
	}
	if diff := cmp.Diff([]string{"rule-late:a"}, got); diff != "" {
		t.Errorf("sự cố (-muốn +được):\n%s", diff)
	}
	if !strings.Contains(logs.String(), "could not delete old rule signals") {
		t.Errorf("không có dòng log nào nói dọn hỏng:\n%s", logs.String())
	}
}
