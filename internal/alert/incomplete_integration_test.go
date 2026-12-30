//go:build integration

package alert_test

import (
	"slices"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/alert"
)

// Seam: alert.Store.MarkIncomplete và MarkFromGaps bằng siem_app trên PostgreSQL thật: cả công thức "quãng phủ" của một
// cảnh báo nằm trong SQL của hai câu đó (ADR-0055, LLD 12 mục 3.7).

// windowed là một lần khớp đầu tiên của thực thể mặc định trong cửa sổ window rộng 5 phút, luật nguội cooldown: nó tạo
// một cảnh báo mà FirstEventTime và LastEventTime nằm trong cửa sổ.
func windowed(cooldown time.Duration) alert.Firing {
	f := firing(1, "bastion")
	f.Cooldown, f.Additive = cooldown, true
	return f
}

// TestAlert_MarkIncompleteReach_INV10: quãng phủ của một cảnh báo là cửa sổ của nó nới thêm thời gian nguội (làm tròn
// lên số nguyên cửa sổ) về hai phía, nửa mở ở đầu trên. Quãng giờ sự kiện bị bỏ giao với nó, kể cả chạm đúng đầu, thì
// cảnh báo mang dấu; nằm ngoài thì không. Mỗi ca một database: dấu chỉ bật, không tắt được giữa hai ca.
func TestAlert_MarkIncompleteReach_INV10(t *testing.T) {
	t.Parallel()
	at := window.Add
	ms := time.Millisecond
	for _, tt := range []struct {
		name     string
		cooldown time.Duration
		from, to time.Time
		marked   bool
	}{
		{"không nguội, sự kiện cuối của cửa sổ", 0, at(5*time.Minute - ms), at(time.Hour), true},
		{"không nguội, bắt đầu đúng lúc cửa sổ hết", 0, at(5 * time.Minute), at(6 * time.Minute), false},
		{"không nguội, kết thúc đúng lúc cửa sổ bắt đầu", 0, at(-time.Hour), at(0), true},
		{"không nguội, ngay trước cửa sổ", 0, at(-time.Hour), at(-ms), false},
		{"nguội 1 giờ, cuối quãng gộp", time.Hour, at(65*time.Minute - ms), at(65*time.Minute - ms), true},
		{"nguội 1 giờ, sau quãng gộp", time.Hour, at(65 * time.Minute), at(66 * time.Minute), false},
		{"nguội 1 giờ, log tới muộn mở cửa sổ sớm hơn một giờ", time.Hour, at(-time.Hour), at(-time.Hour), true},
		{"nguội 1 giờ, sớm hơn nữa", time.Hour, at(-time.Hour - ms), at(-time.Hour - ms), false},
		// 7 phút nguội là 2 cửa sổ: cửa sổ 09:10 bắt đầu trước 09:12 nên còn gộp được, cả 5 phút của nó.
		{"nguội không tròn cửa sổ, trong cửa sổ cuối còn gộp", 7 * time.Minute, at(15*time.Minute - ms), at(15*time.Minute - ms), true},
		{"nguội không tròn cửa sổ, sau đó", 7 * time.Minute, at(15 * time.Minute), at(16 * time.Minute), false},
		{"nguội không tròn cửa sổ, cửa sổ sớm nhất còn gộp", 7 * time.Minute, at(-10 * time.Minute), at(-10 * time.Minute), true},
		{"nguội không tròn cửa sổ, sớm hơn", 7 * time.Minute, at(-10*time.Minute - ms), at(-10*time.Minute - ms), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s, _, _ := openStore(t)
			id, _ := record(t, s, windowed(tt.cooldown))
			got, err := s.MarkIncomplete(t.Context(), "do-mat-khau", tt.from, tt.to)
			if err != nil {
				t.Fatalf("MarkIncomplete: %v", err)
			}
			var want []string
			if tt.marked {
				want = []string{id.String()}
			}
			if !slices.Equal(got, want) || only(t, s).CountIncomplete != tt.marked {
				t.Errorf("MarkIncomplete = %q, dấu %v; muốn %q", got, only(t, s).CountIncomplete, want)
			}
		})
	}
}

// TestAlert_MarkIncomplete: chỉ cảnh báo của đúng luật; bật một lần rồi thì lần sau không đổi gì (dấu chỉ bật, không
// tắt, và updated_at không đổi vô cớ); một cảnh báo đã nhập sự kiện ra ngoài quãng tính được (cửa sổ của luật bị sửa
// rộng ra) vẫn được tính tới sự kiện cuối của nó.
func TestAlert_MarkIncomplete(t *testing.T) {
	t.Parallel()
	s, _, _ := openStore(t)
	id, _ := record(t, s, windowed(0))
	other := windowed(0)
	other.RuleID = "luat-khac"
	record(t, s, other)

	wide := windowed(0)
	wide.WindowEnd = window.Add(30 * time.Minute)
	wide.FirstEventTime, wide.LastEventTime = window.Add(25*time.Minute), window.Add(25*time.Minute)
	if merged, outcome := record(t, s, wide); merged != id || outcome != alert.Updated {
		t.Fatalf("lần khớp của cửa sổ rộng = %s %v, muốn nhập vào %s", merged, outcome, id)
	}
	from, to := window.Add(20*time.Minute), window.Add(21*time.Minute)
	got, err := s.MarkIncomplete(t.Context(), "do-mat-khau", from, to)
	if err != nil || !slices.Equal(got, []string{id.String()}) {
		t.Fatalf("MarkIncomplete = %q, %v; muốn [%s]", got, err, id)
	}
	stamp := func() map[string]time.Time {
		out := map[string]time.Time{}
		for _, a := range list(t, s) {
			out[a.RuleID] = a.UpdatedAt
		}
		return out
	}
	marked := stamp()
	if again, err := s.MarkIncomplete(t.Context(), "do-mat-khau", from, to); err != nil || len(again) != 0 {
		t.Errorf("bật lại = %q, %v; muốn không đổi gì", again, err)
	}
	if diff := cmp.Diff(marked, stamp()); diff != "" {
		t.Errorf("updated_at đổi khi không có gì mới (-muốn +nhận):\n%s", diff)
	}
	flags := map[string]bool{}
	for _, a := range list(t, s) {
		flags[a.RuleID] = a.CountIncomplete
	}
	if diff := cmp.Diff(map[string]bool{"do-mat-khau": true, "luat-khac": false}, flags); diff != "" {
		t.Errorf("dấu (-muốn +nhận):\n%s", diff)
	}
}

// TestAlert_MarkFromGaps_INV10: phía còn lại của ADR-0055: khoảng hở đã cất trước thì cảnh báo vừa ghi được đánh dấu.
// Chỉ khoảng hở có quãng giờ sự kiện của đúng luật được tính; khoảng hở khác loại (không có quãng) thì không.
func TestAlert_MarkFromGaps_INV10(t *testing.T) {
	t.Parallel()
	s, app, _ := openStore(t)
	gap := func(rule, reason string, from, to any) {
		t.Helper()
		_, err := app.Exec(t.Context(), `INSERT INTO siem.rule_gaps (rule_id, kind, from_time, to_time, reason, event_from, event_to)
VALUES ($1, 'ingest_range', now() - interval '1 minute', now(), $2, $3, $4)`, rule, reason, from, to)
		if err != nil {
			t.Fatalf("ghi khoảng hở: %v", err)
		}
	}
	id, _ := record(t, s, windowed(0))
	mark := func() []string {
		t.Helper()
		got, err := s.MarkFromGaps(t.Context(), []string{id.String()})
		if err != nil {
			t.Fatalf("MarkFromGaps: %v", err)
		}
		return got
	}
	gap("luat-khac", "rate_limit", window, window)                                   // luật khác
	gap("do-mat-khau", "matcher_cpu", nil, nil)                                      // không có quãng giờ sự kiện
	gap("do-mat-khau", "rate_limit", window.Add(time.Hour), window.Add(2*time.Hour)) // ngoài quãng phủ
	if got := mark(); len(got) != 0 || only(t, s).CountIncomplete {
		t.Fatalf("chưa khoảng hở nào dính = %q", got)
	}
	gap("do-mat-khau", "rate_limit", window.Add(time.Minute), window.Add(2*time.Minute))
	if got := mark(); !slices.Equal(got, []string{id.String()}) || !only(t, s).CountIncomplete {
		t.Errorf("khoảng hở dính = %q, muốn [%s]", got, id)
	}
	if got, err := s.MarkFromGaps(t.Context(), nil); err != nil || len(got) != 0 {
		t.Errorf("danh sách rỗng = %q, %v", got, err)
	}
}
