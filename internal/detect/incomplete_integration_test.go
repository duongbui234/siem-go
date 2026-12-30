//go:build integration

package detect_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/detect"
)

// Seam: detect.Realtime.Apply và Report trên PostgreSQL thật bằng tài khoản siem_app: cảnh báo của luật chạm trần tín
// hiệu mang dấu "đếm thiếu" dù bản tin hay tín hiệu tới trước (ADR-0055, LLD 12 mục 3.7).

// truncated là bản tin "bị cắt" của luật rule bản 1: một sự kiện bị bỏ, giờ sự kiện trong [from, to]. Quãng giờ nhận là
// một phút gần đây, khoá của khoảng hở: hai bản tin dựng trong cùng một bài dùng cùng received để thành một khoảng.
func truncated(rule string, received, from, to time.Time) detect.Report {
	r := report(rule, detect.RuleTruncated, contract.ReasonRateLimit, received, time.Second)
	r.Dropped, r.EventFrom, r.EventTo = 1, from, to
	return r
}

// send đưa reports qua đường sức khoẻ và đòi nó thành công.
func (l *live) send(t *testing.T, reports ...detect.Report) {
	t.Helper()
	if _, err := l.realtime.Report(t.Context(), reports); err != nil {
		t.Fatalf("Report: %v", err)
	}
}

// marks là mỗi cảnh báo thành "luật thực-thể" nếu nó mang dấu, xếp theo chữ.
func (l *live) marks(t *testing.T) []string {
	t.Helper()
	list, err := alert.NewStore(l.admin).List(t.Context(), contract.AllSources(), "", alert.Position{}, 100)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	out := []string{}
	for _, a := range list {
		if a.CountIncomplete {
			out = append(out, a.RuleID+" "+a.Entity[0].Value)
		}
	}
	slices.Sort(out)
	return out
}

// wantMarks đòi đúng những cảnh báo want mang dấu.
func (l *live) wantMarks(t *testing.T, when string, want ...string) {
	t.Helper()
	if want == nil {
		want = []string{}
	}
	if diff := cmp.Diff(want, l.marks(t)); diff != "" {
		t.Errorf("%s: cảnh báo mang dấu (-muốn +nhận):\n%s", when, diff)
	}
}

// TestRealtime_CountIncomplete_INV10: bản tin "bị cắt" tới trước tín hiệu và tới sau tín hiệu đều ra cảnh báo có dấu;
// cảnh báo ngoài quãng và cảnh báo của luật khác thì không. Tin báo của cảnh báo dựng sau bản tin cũng mang dấu. Quãng
// trong bản tin nới ra thì cảnh báo mới được phủ tới được đánh dấu, và gửi lại không đổi gì.
func TestRealtime_CountIncomplete_INV10(t *testing.T) {
	t.Parallel()
	at := windowStart()
	// Ba giờ trước: xa hơn thời gian nguội mặc định một giờ.
	far := at.Add(-3 * time.Hour)
	batch := []detect.Match{
		hit("a", 1, "an", "web01", at), hit("a", 2, "xa", "web01", far), hit("b", 3, "an", "web01", at),
	}
	received := time.Now().Add(-time.Minute)

	t.Run("bản tin tới trước", func(t *testing.T) {
		t.Parallel()
		l := liveJobs(t, nil, liveYAML("a"), liveYAML("b"))
		l.send(t, truncated("a", received, at, at.Add(time.Minute)))
		l.wantMarks(t, "chưa có cảnh báo")
		l.apply(t, batch...)
		l.wantMarks(t, "sau tín hiệu", "a an")
		if diff := cmp.Diff([]string{"an"}, l.flagged); diff != "" {
			t.Errorf("tin mang dấu (-muốn +nhận):\n%s", diff)
		}
		if state, _ := ruleHealth(t, l.admin, "a"); state != detect.HealthPartial {
			t.Errorf("luật = %s, muốn partial như trước", state)
		}
	})

	t.Run("bản tin tới sau", func(t *testing.T) {
		t.Parallel()
		l := liveJobs(t, nil, liveYAML("a"), liveYAML("b"))
		l.apply(t, batch...)
		l.wantMarks(t, "trước bản tin")
		if len(l.flagged) != 0 {
			t.Errorf("tin mang dấu khi chưa bị cắt: %q", l.flagged)
		}
		r := truncated("a", received, at, at.Add(time.Minute))
		l.send(t, r)
		l.wantMarks(t, "sau bản tin", "a an")
		stamp := func() (n int) { return l.count(t, "SELECT count(*) FROM siem.alerts WHERE updated_at > created_at") }
		before := stamp()
		l.send(t, r)
		l.wantMarks(t, "gửi lại", "a an")
		if got := stamp(); got != before {
			t.Errorf("gửi lại bản tin đổi %d cảnh báo nữa", got-before)
		}
		// Cùng phút nhận, matcher bỏ thêm một sự kiện cũ: cùng khoảng hở, quãng giờ sự kiện nới ra.
		l.send(t, truncated("a", received, far, at.Add(time.Minute)))
		l.wantMarks(t, "quãng nới ra", "a an", "a xa")
		if got := l.count(t, "SELECT count(*) FROM siem.rule_gaps"); got != 1 {
			t.Errorf("số khoảng hở = %d, muốn 1", got)
		}
		// Một bản tin cũ hơn tới lại không thu hẹp quãng đã cất: cảnh báo mới ở giờ xa vẫn bị đánh dấu.
		l.send(t, r)
		l.apply(t, hit("a", 4, "moi", "web01", far.Add(time.Second)))
		l.wantMarks(t, "cảnh báo mở trong quãng đã nới", "a an", "a moi", "a xa")
	})

	t.Run("matcher cũ không gửi quãng giờ sự kiện", func(t *testing.T) {
		t.Parallel()
		l := liveJobs(t, nil, liveYAML("a"))
		l.apply(t, hit("a", 1, "an", "web01", at))
		old := truncated("a", received, time.Time{}, time.Time{})
		l.send(t, old)
		l.apply(t, hit("a", 2, "an", "web01", at.Add(time.Second)))
		l.wantMarks(t, "không biết quãng")
		if got := l.count(t, "SELECT count(*) FROM siem.rule_gaps WHERE event_from IS NULL AND event_to IS NULL AND dropped = 1"); got != 1 {
			t.Errorf("khoảng hở không quãng = %d, muốn 1", got)
		}
	})
}

// TestRealtime_CountIncompleteRace_INV10: hai bản jobs cầm hai partition của alert. Một bản đang ghi cảnh báo (đã xét
// khoảng hở, chưa COMMIT) thì bản kia xử lý bản tin "bị cắt": bản tin phải chờ, nếu không thì không bên nào thấy bên
// kia và cảnh báo mất dấu. Bản tin hiện chờ nhờ hai chỗ (khoá tường minh và ON CONFLICT trên dòng đang bị sửa), nên bài
// đỏ khi cả hai cùng mất, không phải khi mất một.
func TestRealtime_CountIncompleteRace_INV10(t *testing.T) {
	t.Parallel()
	admin, cfg := database(t)
	seed(t, admin, liveYAML("a"))
	l := &live{admin: admin, lake: &lake{t: t}}
	l.realtime = l.instance(t, cfg, nil)
	other := l.instance(t, cfg, nil)
	at := windowStart()
	// Dòng rule_state có sẵn như trên bản cài đã chạy (rule-check tạo nó), không để giao dịch đang mở là bên chèn nó.
	l.apply(t, hit("a", 1, "xa", "web01", at.Add(-3*time.Hour)))

	done := make(chan error, 1)
	started := false
	l.during = func() {
		started = true
		ctx := context.WithoutCancel(t.Context())
		go func() {
			_, err := other.Report(ctx, []detect.Report{truncated("a", time.Now().Add(-time.Minute), at, at.Add(time.Minute))})
			done <- err
		}()
		select {
		case err := <-done:
			done <- err
			t.Error("bản tin ghi xong trong lúc giao dịch ghi cảnh báo còn mở")
		case <-time.After(500 * time.Millisecond):
		}
	}
	l.apply(t, hit("a", 2, "an", "web01", at))
	if !started {
		t.Fatal("cảnh báo không được báo tin, bài không dựng được cảnh chen nhau")
	}
	if err := <-done; err != nil {
		t.Fatalf("Report: %v", err)
	}
	l.wantMarks(t, "sau cả hai", "a an")
}
